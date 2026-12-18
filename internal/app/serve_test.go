package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

type stalledLog struct {
	message string
	blocked chan struct{}
	release chan struct{}
}

func (w *stalledLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"msg":"`+w.message+`"`)) {
		close(w.blocked)
		<-w.release
	}
	return len(p), nil
}

func TestRun(t *testing.T) {
	for _, scenario := range []string{"normal", "deadline", "listener_failure", "control_failure", "listener_failure_blocked_storage", "block_started", "block_stopping"} {
		t.Run(scenario, func(t *testing.T) {
			a, c := newTestAdapter(t)
			sim := simulator.New("fake", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"unit_system":{"temperature":"°C"}}`)
			}))
			drop := make(chan struct{})
			sim.Reset([]simulator.Session{
				{Frames: []simulator.Frame{simulator.ThermostatSnapshot("climate.test", 21)}, Close: drop},
				{Frames: []simulator.Frame{simulator.ThermostatSnapshot("climate.test", 20)}},
			})
			ha := httptest.NewTLSServer(sim)
			defer ha.Close()
			defer sim.Reset(nil)
			c.HomeAssistant.URL = ha.URL
			c.HomeAssistant.Roots = x509.NewCertPool()
			c.HomeAssistant.Roots.AddCert(ha.Certificate())
			var err error
			if a.ha, err = homeassistant.New(c.HomeAssistant, a.reg); err != nil {
				t.Fatal(err)
			}
			c.TLS.Certificate = ha.TLS.Certificates[0]
			c.TLS.Certificate.Leaf = ha.Certificate()
			var logs bytes.Buffer
			var out io.Writer = &logs
			message, stall := strings.CutPrefix(scenario, "block_")
			w := &stalledLog{message, make(chan struct{}), make(chan struct{})}
			if stall {
				defer close(w.release)
				out = w
			}
			public, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer public.Close()
			runtimeDir(t)
			lock, err := lockControl()
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			private, err := lock.listen(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer private.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- a.run(ctx, c, public, private, out, time.Second) }()
			wait := func(ready bool) {
				t.Helper()
				var buf bytes.Buffer
				for until := time.Now().Add(4 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
					buf.Reset()
					ok, err := Health(&buf)
					var h report
					if err == nil && ok == ready && json.Unmarshal(buf.Bytes(), &h) == nil && h.Snapshot == ready && (ready || len(h.Sources) == 0) {
						return
					}
				}
				t.Fatalf("health did not converge: %s", buf.String())
			}
			wait(true)
			var wantFault string
			switch scenario {
			case "normal":
				close(drop)
				wait(false)
				wait(true)
				if a.status.Load() == nil {
					t.Fatal("missing HA observation")
				}
				if err := a.public.ReloadCertificate(); err == nil {
					t.Fatal("missing replacement accepted")
				}
				if h := a.health(t.Context()); h.Ready || h.Fault != "tls_reload_failed" {
					t.Fatal("TLS fault missing")
				}
				cancel()
			case "block_started", "block_stopping":
				if message == "stopping" {
					cancel()
				}
				select {
				case <-w.blocked:
				case <-time.After(time.Second):
					t.Fatal("log writer did not stall")
				}
				cancel()
			case "deadline":
				started, release := make(chan struct{}), make(chan struct{})
				defer close(release)
				go func() {
					_ = a.store.Do(t.Context(), func(context.Context) error { close(started); <-release; return nil })
				}()
				<-started
				cancel()
			case "listener_failure":
				wantFault = "public_listener_failed"
				_ = public.Close()
			case "control_failure":
				wantFault = "control_listener_failed"
				_ = private.Close()
			case "listener_failure_blocked_storage":
				started, release := make(chan struct{}), make(chan struct{})
				defer close(release)
				go func() {
					_ = a.store.Do(t.Context(), func(context.Context) error { close(started); <-release; return nil })
				}()
				<-started
				_ = public.Close()
			}
			select {
			case err := <-done:
				if (err == nil) != (scenario == "normal" || stall) {
					t.Fatalf("shutdown: %v", err)
				}
				if wantFault != "" {
					if err.Error() != errStopped.Error()+"\n"+wantFault {
						t.Errorf("unexpected CLI diagnostic: %v", err)
					}
					if !strings.Contains(logs.String(), `"msg":"stopping","terminal_failure":true,"fault":"`+wantFault+`"`) ||
						strings.Contains(logs.String(), public.Addr().String()) || strings.Contains(logs.String(), private.Addr().String()) {
						t.Errorf("incorrect or unsafe listener log: %s", logs.String())
					}
				}
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown exceeded deadline")
			}
			record, err := os.ReadFile(filepath.Join(c.InstallationDir, "installation.json"))
			if err != nil || !bytes.Contains(record, []byte(`"marker":"clean"`)) {
				t.Fatal("expected clean marker when no revocation was interrupted")
			}
			if scenario == "normal" {
				restarted, err := storage.Open(c)
				if err != nil {
					t.Fatal(err)
				}
				defer restarted.Close()
				v, err := restarted.Read(t.Context())
				if err != nil || v.Data.Approvals["heat"].Range.Min != "15" {
					t.Fatal("lost approval")
				}
			}
		})
	}
}

func TestHealthStatusFields(t *testing.T) {
	a, c := newTestAdapter(t)
	now := time.Now()
	c.TLS.Certificate.Leaf = &x509.Certificate{NotAfter: now.Add(-time.Minute)}
	a.public = yandex.NewServer(c, http.NotFoundHandler(), a.log)

	// Expired serving certificate must report tls_expired and not ready.
	h := a.health(t.Context())
	if h.Ready || h.Fault != "tls_expired" {
		t.Fatalf("expired cert health = %+v, want fault=tls_expired ready=false", h)
	}

	// Valid cert + linked grant + callback backlog must surface accurately.
	c.TLS.Certificate.Leaf = &x509.Certificate{NotAfter: now.Add(time.Hour)}
	a.public = yandex.NewServer(c, http.NotFoundHandler(), a.log)
	v, err := a.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	d, err := a.reg.Lookup("heat")
	if err != nil {
		t.Fatal(err)
	}
	g := &storage.Grant{
		Binding: binding(c, v.InstallationID), Generation: storage.Digest{1},
		Access: storage.Digest{2}, Refresh: storage.Digest{3}, ConsumedCode: storage.Digest{4},
		AccessExpires: now.Unix() + 100, RefreshExpires: now.Unix() + 1000,
	}
	if err := a.store.Update(t.Context(), func(data *storage.Data) error {
		data.Grant = g
		data.Notifications.Queue = []storage.Notification{
			storage.NewNotification(d, 10, storage.Projection{Online: true}),
			storage.NewNotification(d, 11, storage.Projection{Online: false}),
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h = a.health(t.Context())
	if !h.Linked || h.Backlog != 2 {
		t.Fatalf("expected linked=true backlog=2, got linked=%v backlog=%d", h.Linked, h.Backlog)
	}

	// Expired grant must report Linked=false.
	g.RefreshExpires = now.Unix() - 10
	if err := a.store.Update(t.Context(), func(data *storage.Data) error {
		data.Grant = g
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h = a.health(t.Context())
	if h.Linked {
		t.Fatal("expired grant reported linked=true")
	}

	// unit_pending must not clobber a previously recorded LastFault.
	a.status.Store(&observation{
		generation: 0,
		report:     report{Fault: "unit_pending", LastFault: "ha_timeout"},
	})
	h = a.health(t.Context())
	if h.LastFault != "ha_timeout" {
		t.Fatalf("unit_pending clobbered LastFault: got %q, want ha_timeout", h.LastFault)
	}
}

func TestServeStartupErrors(t *testing.T) {
	if err := Serve(t.Context(), filepath.Join(t.TempDir(), "missing.yaml"), io.Discard); err == nil {
		t.Fatal("expected error for missing config")
	}

	// Build a valid local config with initialized storage, then occupy its listen port
	// to exercise Serve's full local preflight and abandonStartup clean drain path.
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	instDir := filepath.Join(dir, "installation")
	for _, d := range []string{stateDir, instDir} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	certPath := write("fullchain.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPath := write("privkey.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	haTok := write("ha_token", []byte("ha-secret-token"))
	notifyTok := write("notify_token", []byte("notify-secret-token"))
	oauthSec := write("oauth_secret", []byte("oauth-secret-token"))

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()

	cfgDoc := fmt.Sprintf(`listen: %q
tls:
  cert_file: %q
  key_file: %q
state_dir: %q
installation_dir: %q
home_assistant:
  url: https://127.0.0.1:8123
  token_file: %q
yandex:
  skill_id: test-skill
  notify_token_file: %q
  oauth_client_id: test-client
  oauth_client_secret_file: %q
devices:
  - id: heat
    type: thermostat
    name: Heat
    room: Room
    entity: climate.test
    min: 16
    max: 24
`, busy.Addr().String(), certPath, keyPath, stateDir, instDir, haTok, notifyTok, oauthSec)
	cfgPath := write("adapter.yaml", []byte(cfgDoc))

	// Missing storage initialization fails before listening.
	runtimeDir(t)
	if err := Serve(t.Context(), cfgPath, io.Discard); err == nil {
		t.Fatal("expected error for uninitialized storage")
	}

	// Initialize storage, then hit port conflict: abandonStartup must keep storage clean.
	c, err := storageConfig(t, stateDir, instDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.Init(c); err != nil {
		t.Fatal(err)
	}
	if err := Serve(t.Context(), cfgPath, io.Discard); err == nil {
		t.Fatal("expected port conflict error")
	}
	reopened, err := storage.Open(c)
	if err != nil {
		t.Fatalf("port conflict dirtied storage: %v", err)
	}
	reopened.Close()
}

func storageConfig(t *testing.T, stateDir, instDir string) (*config.Config, error) {
	t.Helper()
	return &config.Config{StateDir: stateDir, InstallationDir: instDir}, nil
}

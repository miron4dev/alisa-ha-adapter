package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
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
	for _, scenario := range []string{"normal", "deadline", "listener_failure", "block_started", "block_stopping"} {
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
			a.ha, err = homeassistant.New(c.HomeAssistant, a.reg)
			if err != nil {
				t.Fatal(err)
			}
			c.TLS.Certificate = ha.TLS.Certificates[0]
			c.TLS.Certificate.Leaf = ha.Certificate()
			var out io.Writer = io.Discard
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
			private, err := lock.listen()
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
				if h := a.health(); h.Ready || h.Fault != "tls_reload_failed" {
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
					_ = a.store.Do(func(context.Context) error { close(started); <-release; return nil })
				}()
				<-started
				cancel()
			case "listener_failure":
				public.Close()
			}
			select {
			case err := <-done:
				if (err == nil) != (scenario == "normal" || stall) {
					t.Fatalf("shutdown: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown exceeded deadline")
			}
			record, err := os.ReadFile(filepath.Join(c.InstallationDir, "installation.json"))
			if err != nil || bytes.Contains(record, []byte(`"marker":"clean"`)) != (scenario == "normal" || stall) {
				t.Fatal("wrong final marker")
			}
			if scenario == "normal" {
				restarted, err := storage.Open(c)
				if err != nil {
					t.Fatal(err)
				}
				defer restarted.Close()
				v, err := restarted.Read()
				if err != nil || v.Data.Approvals["heat"].Range.Min != "15" {
					t.Fatal("lost approval")
				}
			}
		})
	}
}

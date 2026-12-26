package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
	"go.yaml.in/yaml/v3"
)

type yandexHarness struct {
	t         *testing.T
	a         *adapter
	cfg       *config.Config
	ha        *simulator.Server
	haServer  *httptest.Server
	restCalls atomic.Int32
	service   atomic.Pointer[http.HandlerFunc]
	unit      atomic.Value
	pubClient *http.Client
	pubAddr   string
	refresh   string
	logs      *safeBuffer
	signals   chan storage.Digest
	cancel    context.CancelFunc
	done      chan error
}

type liveSess struct {
	live    chan simulator.Frame
	closeCh chan struct{}
	once    sync.Once
	initial []simulator.Frame
}

func newLiveSess(initial ...simulator.Frame) *liveSess {
	return &liveSess{
		live:    make(chan simulator.Frame, 32),
		closeCh: make(chan struct{}),
		initial: initial,
	}
}

func (l *liveSess) Session() simulator.Session {
	return simulator.Session{Frames: l.initial, Live: l.live, Close: l.closeCh}
}

func (l *liveSess) Push(f simulator.Frame) { l.live <- f }

func (l *liveSess) Close() { l.once.Do(func() { close(l.closeCh) }) }

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func loadExampleDevices(t *testing.T, name string) []config.Device {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", name+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Devices []config.Device `yaml:"devices"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Devices
}

func randomAccessToken() string {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func seedGrant(t *testing.T, store *storage.Store, c *config.Config, access string) string {
	t.Helper()
	v, err := store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	var gen, code storage.Digest
	_, _ = rand.Read(gen[:])
	refresh := randomAccessToken()
	_, _ = rand.Read(code[:])
	g := &storage.Grant{
		Binding:        binding(c, v.InstallationID),
		Generation:     gen,
		Access:         sha256.Sum256([]byte(access)),
		AccessExpires:  now + 3600,
		Refresh:        sha256.Sum256([]byte(refresh)),
		RefreshExpires: now + 86400,
		ConsumedCode:   code,
	}
	if err := store.Update(t.Context(), func(data *storage.Data) error {
		data.Grant = g
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return refresh
}

func newYandexHarness(t *testing.T, devices []config.Device, stateDir, instDir string, initStorage bool, linkAccess string, haUnit string) *yandexHarness {
	t.Helper()
	if stateDir == "" {
		stateDir = t.TempDir()
		if err := os.Chmod(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if instDir == "" {
		instDir = t.TempDir()
		if err := os.Chmod(instDir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h := &yandexHarness{
		t:       t,
		logs:    &safeBuffer{},
		signals: make(chan storage.Digest, 16),
	}
	if haUnit == "" {
		haUnit = "°C"
	}
	h.unit.Store(haUnit)
	h.ha = simulator.New("ha-secret", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.restCalls.Add(1)
		if handler := h.service.Load(); handler != nil && r.URL.Path != "/api/config" {
			(*handler)(w, r)
			return
		}
		if r.URL.Path == "/api/config" {
			fmt.Fprintf(w, `{"unit_system":{"temperature":%q}}`, h.unit.Load().(string))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	h.haServer = httptest.NewTLSServer(h.ha)
	t.Cleanup(func() {
		h.ha.Reset(nil)
		h.haServer.Close()
	})

	c := &config.Config{
		Listen:          "127.0.0.1:0",
		StateDir:        stateDir,
		InstallationDir: instDir,
		HomeAssistant: config.HomeAssistant{
			URL:   h.haServer.URL,
			Token: "ha-secret",
			Roots: x509.NewCertPool(),
		},
		Yandex: config.Yandex{
			SkillID:           "synthetic-skill",
			NotifyToken:       "notify-secret",
			OAuthClientID:     "synthetic-client",
			OAuthClientSecret: "oauth-secret",
		},
		Devices: devices,
	}
	c.HomeAssistant.Roots.AddCert(h.haServer.Certificate())
	c.TLS.Certificate = h.haServer.TLS.Certificates[0]
	c.TLS.Certificate.Leaf = h.haServer.Certificate()
	h.cfg = c

	reg, err := device.Compile(devices)
	if err != nil {
		t.Fatal(err)
	}
	haClient, err := homeassistant.New(c.HomeAssistant, reg)
	if err != nil {
		t.Fatal(err)
	}
	if initStorage {
		if err := storage.Init(c); err != nil {
			t.Fatal(err)
		}
	}
	store, err := storage.Open(c)
	if err != nil {
		t.Fatal(err)
	}
	if linkAccess != "" {
		h.refresh = seedGrant(t, store, c, linkAccess)
	}

	h.a = &adapter{
		reg:   reg,
		ha:    haClient,
		store: store,
		onDiscoveryChange: func(fp storage.Digest) {
			select {
			case h.signals <- fp:
			default:
			}
		},
	}
	h.a.initBackend()
	if err := h.a.restore(t.Context(), c); err != nil {
		store.Close()
		t.Fatal(err)
	}

	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	h.pubAddr = pubLn.Addr().String()
	runtimeDir(t)
	lock, err := lockControl()
	if err != nil {
		_ = pubLn.Close()
		store.Close()
		t.Fatal(err)
	}
	privLn, err := lock.listen(t.Context())
	if err != nil {
		_ = pubLn.Close()
		_ = lock.Close()
		store.Close()
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(h.haServer.Certificate())
	h.pubClient = &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	ctx, cancel := context.WithCancel(t.Context())
	h.cancel = cancel
	h.done = make(chan error, 1)
	go func() {
		h.done <- h.a.run(ctx, c, pubLn, privLn, h.logs, 2*time.Second)
	}()
	t.Cleanup(func() {
		h.stop()
		_ = privLn.Close()
		_ = lock.Close()
		store.Close()
	})
	return h
}

func (h *yandexHarness) stop() {
	if h.cancel == nil {
		return
	}
	h.pubClient.CloseIdleConnections()
	h.cancel()
	h.cancel = nil
	select {
	case err := <-h.done:
		if err != nil {
			h.t.Errorf("adapter shutdown error: %v", err)
		}
	case <-time.After(4 * time.Second):
		h.t.Error("adapter shutdown timed out")
	}
}

func (h *yandexHarness) waitReady() {
	h.t.Helper()
	var buf bytes.Buffer
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		buf.Reset()
		ok, err := Health(&buf)
		var rep report
		if err == nil && ok && json.Unmarshal(buf.Bytes(), &rep) == nil && rep.Ready {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatalf("adapter did not become ready: %s", buf.String())
}

func (h *yandexHarness) waitLive() {
	h.t.Helper()
	var buf bytes.Buffer
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		buf.Reset()
		_, err := Health(&buf)
		var rep report
		if err == nil && json.Unmarshal(buf.Bytes(), &rep) == nil && rep.Live {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatalf("adapter did not become live: %s", buf.String())
}

func (h *yandexHarness) waitSnapshotGen(want int64) {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap, _ := h.a.ha.LiveSnapshot()
		if snap.Generation() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap, unit := h.a.ha.LiveSnapshot()
	h.t.Fatalf("snapshot gen = %d (unit %q), want %d", snap.Generation(), unit, want)
}

func (h *yandexHarness) request(method, path, body, reqID, token string) *http.Request {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.t.Context(), method, "https://"+h.pubAddr+path, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	if reqID != "" {
		req.Header.Set("X-Request-Id", reqID)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func (h *yandexHarness) do(method, path, body, reqID, token string) (int, http.Header, []byte) {
	h.t.Helper()
	resp, err := h.pubClient.Do(h.request(method, path, body, reqID, token))
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, data
}

func householdFrame() simulator.Frame {
	return simulator.CompactAddFrame(map[string]map[string]any{
		"climate.living_room": {
			"s": "heat",
			"a": map[string]any{
				"hvac_modes":          []string{"off", "heat"},
				"min_temp":            5,
				"max_temp":            25,
				"target_temp_step":    0.5,
				"current_temperature": 20.4,
				"temperature":         21,
				"current_humidity":    52,
				"humidity":            60,
				"friendly_name":       "Living room",
				"supported_features":  385,
			},
		},
		"sensor.tado_humidity": {
			"s": "45",
			"a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"},
		},
		"sensor.switchbot_temperature": {
			"s": "19.8",
			"a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"},
		},
		"sensor.switchbot_humidity": {
			"s": "46",
			"a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"},
		},
		"sensor.switchbot_co2": {
			"s": "735",
			"a": map[string]any{"unit_of_measurement": "ppm", "device_class": "carbon_dioxide"},
		},
	})
}

func studioFrame() simulator.Frame {
	return simulator.CompactAddFrame(map[string]map[string]any{
		"climate.zone_7": {
			"s": "heat",
			"a": map[string]any{
				"hvac_modes":          []string{"off", "heat"},
				"min_temp":            5,
				"max_temp":            30,
				"current_temperature": 18,
				"temperature":         22,
				"current_humidity":    "38.5",
				"humidity":            50,
				"supported_features":  385,
			},
		},
		"sensor.wall_probe": {
			"s": "-2.25",
			"a": map[string]any{"unit_of_measurement": "°C"},
		},
	})
}

func assertNoHALeak(t *testing.T, data []byte) {
	t.Helper()
	for _, forbidden := range []string{
		"climate.", "sensor.s", "sensor.t", "sensor.w", "current_temperature", "current_humidity",
		"friendly_name", "min_temp", "max_temp", "supported_features",
		"hvac_modes", "unit_of_measurement", "device_class", "custom_data",
		"switchbot", "tado", "zone_7", "wall_probe",
	} {
		if bytes.Contains(data, []byte(forbidden)) {
			t.Errorf("response leaked %q: %s", forbidden, data)
		}
	}
}

func TestDiscoveryAndQueryFixturesAndSoloDevices(t *testing.T) {
	for _, tc := range []struct {
		name      string
		frame     simulator.Frame
		queryReq  string
		wantQuery string
	}{
		{
			name:  "household",
			frame: householdFrame(),
			queryReq: `{"devices":[` +
				`{"id":"living-air","custom_data":{"id":"living-heat","entity_id":"climate.living_room"}},` +
				`{"id":"unknown-device"},` +
				`{"id":"living-heat","custom_data":{"override":true}}` +
				`]}`,
			wantQuery: `{"request_id":"example-42","payload":{"devices":[` +
				`{"id":"living-air","properties":[` +
				`{"type":"devices.properties.float","state":{"instance":"temperature","value":20.4}},` +
				`{"type":"devices.properties.float","state":{"instance":"humidity","value":45}},` +
				`{"type":"devices.properties.float","state":{"instance":"co2_level","value":735}}` +
				`]},` +
				`{"id":"unknown-device","error_code":"DEVICE_NOT_FOUND"},` +
				`{"id":"living-heat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]}` +
				`]}}`,
		},
		{
			name:  "studio",
			frame: studioFrame(),
			queryReq: `{"devices":[` +
				`{"id":"studio-control","custom_data":{"entity_id":"climate.other"}},` +
				`{"id":"studio-air"},` +
				`{"id":"missing-id"}` +
				`]}`,
			wantQuery: `{"request_id":"example-42","payload":{"devices":[` +
				`{"id":"studio-control","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":22}}]},` +
				`{"id":"studio-air","properties":[` +
				`{"type":"devices.properties.float","state":{"instance":"temperature","value":-2.3}},` +
				`{"type":"devices.properties.float","state":{"instance":"humidity","value":39}}` +
				`]},` +
				`{"id":"missing-id","error_code":"DEVICE_NOT_FOUND"}` +
				`]}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			devices := loadExampleDevices(t, tc.name)
			access := randomAccessToken()
			h := newYandexHarness(t, devices, "", "", true, access, "°C")
			h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{tc.frame}}})
			h.waitReady()

			restBefore := h.restCalls.Load()
			status, hdr, data := h.do("GET", "/v1.0/user/devices", "", "example-42", access)
			if status != http.StatusOK || hdr.Get("Content-Type") != "application/json" || hdr.Get("Cache-Control") != "no-store" {
				t.Fatalf("discovery status=%d headers=%v body=%s", status, hdr, data)
			}
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, data, "", "  "); err != nil {
				t.Fatal(err)
			}
			pretty.WriteByte('\n')
			wantGolden, err := os.ReadFile(filepath.Join("..", "device", "testdata", tc.name+".discovery.json"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pretty.Bytes(), wantGolden) {
				t.Fatalf("discovery differs from golden fixture:\ngot:\n%s\nwant:\n%s", pretty.String(), wantGolden)
			}
			assertNoHALeak(t, data)

			// Ordered mixed query with misleading custom_data and unknown ID.
			status, hdr, qdata := h.do("POST", "/v1.0/user/devices/query", tc.queryReq, "example-42", access)
			if status != http.StatusOK || hdr.Get("Content-Type") != "application/json" || hdr.Get("Cache-Control") != "no-store" {
				t.Fatalf("query status=%d headers=%v body=%s", status, hdr, qdata)
			}
			if string(qdata) != tc.wantQuery {
				t.Fatalf("query mismatch:\ngot:  %s\nwant: %s", qdata, tc.wantQuery)
			}
			assertNoHALeak(t, qdata)
			if h.restCalls.Load() != restBefore {
				t.Fatalf("discovery/query issued unexpected HA REST calls: before=%d after=%d", restBefore, h.restCalls.Load())
			}

			// Each device alone must also produce valid discovery and query.
			for i := range devices {
				solo := devices[i : i+1]
				t.Run("solo-"+solo[0].ID, func(t *testing.T) {
					soloAccess := randomAccessToken()
					sh := newYandexHarness(t, solo, "", "", true, soloAccess, "°C")
					sh.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{tc.frame}}})
					sh.waitReady()

					dStatus, _, dBody := sh.do("GET", "/v1.0/user/devices", "", "solo-1", soloAccess)
					if dStatus != http.StatusOK {
						t.Fatalf("solo discovery status=%d body=%s", dStatus, dBody)
					}
					var disc struct {
						RequestID string `json:"request_id"`
						Payload   struct {
							UserID  string              `json:"user_id"`
							Devices []device.Descriptor `json:"devices"`
						} `json:"payload"`
					}
					if err := json.Unmarshal(dBody, &disc); err != nil || disc.RequestID != "solo-1" || disc.Payload.UserID != "owner" || len(disc.Payload.Devices) != 1 || disc.Payload.Devices[0].ID != solo[0].ID {
						t.Fatalf("unexpected solo discovery: %s (%v)", dBody, err)
					}
					assertNoHALeak(t, dBody)

					otherID := devices[1-i].ID
					qBodyReq := fmt.Sprintf(`{"devices":[{"id":%q},{"id":%q}]}`, solo[0].ID, otherID)
					qStatus, _, qBody := sh.do("POST", "/v1.0/user/devices/query", qBodyReq, "solo-2", soloAccess)
					if qStatus != http.StatusOK {
						t.Fatalf("solo query status=%d body=%s", qStatus, qBody)
					}
					var qr struct {
						RequestID string `json:"request_id"`
						Payload   struct {
							Devices []queryDevice `json:"devices"`
						} `json:"payload"`
					}
					if err := json.Unmarshal(qBody, &qr); err != nil || len(qr.Payload.Devices) != 2 ||
						qr.Payload.Devices[0].ID != solo[0].ID || qr.Payload.Devices[0].ErrorCode != "" ||
						qr.Payload.Devices[1].ID != otherID || qr.Payload.Devices[1].ErrorCode != "DEVICE_NOT_FOUND" {
						t.Fatalf("unexpected solo query: %s (%v)", qBody, err)
					}
					assertNoHALeak(t, qBody)
				})
			}
		})
	}
}

func TestQueryAuthAndResponseSizeBoundaries(t *testing.T) {
	devices := loadExampleDevices(t, "household")
	access := randomAccessToken()
	h := newYandexHarness(t, devices, "", "", true, access, "°C")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	restBefore := h.restCalls.Load()

	// Auth rejections return 401 with Bearer challenge and zero HA calls.
	for _, tc := range []struct {
		method, path, body, token string
	}{
		{"GET", "/v1.0/user/devices", "", ""},
		{"GET", "/v1.0/user/devices", "", "invalid-token"},
		{"GET", "/v1.0/user/devices", "", randomAccessToken()},
		{"POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"}]}`, ""},
		{"POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"}]}`, randomAccessToken()},
		{"POST", "/v1.0/user/unlink", "", randomAccessToken()},
	} {
		status, hdr, body := h.do(tc.method, tc.path, tc.body, "auth-1", tc.token)
		if status != http.StatusUnauthorized || hdr.Get("WWW-Authenticate") != "Bearer" || len(body) != 0 {
			t.Errorf("%s %s token=%q: status=%d www=%q body=%q", tc.method, tc.path, tc.token, status, hdr.Get("WWW-Authenticate"), body)
		}
	}

	// Query parameter credential & duplicate parameter rejections -> 400.
	for _, suffix := range []string{"?access_token=abc", "?ACCESS_TOKEN=abc", "?%61ccess_token=abc", "?foo=1&%66oo=2"} {
		for _, tc := range []struct{ method, path, body string }{
			{"GET", "/v1.0/user/devices" + suffix, ""},
			{"POST", "/v1.0/user/devices/query" + suffix, `{"devices":[{"id":"living-heat"}]}`},
		} {
			status, _, _ := h.do(tc.method, tc.path, tc.body, "bad-q", access)
			if status != http.StatusBadRequest {
				t.Errorf("%s %s: status=%d, want 400", tc.method, tc.path, status)
			}
		}
	}

	// Missing X-Request-Id, wrong method, unknown path.
	if status, _, _ := h.do("GET", "/v1.0/user/devices", "", "", access); status != http.StatusBadRequest {
		t.Errorf("missing request id: %d, want 400", status)
	}
	if status, hdr, _ := h.do("POST", "/v1.0/user/devices", "", "r1", access); status != http.StatusMethodNotAllowed || hdr.Get("Allow") != "GET" {
		t.Errorf("wrong method: %d allow=%q", status, hdr.Get("Allow"))
	}
	if status, hdr, _ := h.do("GET", "/v1.0/user/devices/query", "", "r2", access); status != http.StatusMethodNotAllowed || hdr.Get("Allow") != "POST" {
		t.Errorf("wrong query method: %d allow=%q", status, hdr.Get("Allow"))
	}
	if status, _, _ := h.do("GET", "/v1.0/user/unknown", "", "r3", access); status != http.StatusNotFound {
		t.Errorf("unknown path: %d, want 404", status)
	}

	// Exact 5,000-byte response boundary (including request_id!).
	var items []string
	for i := range 90 {
		items = append(items, fmt.Sprintf(`{"id":"u%03d"}`, i))
	}
	reqBody := `{"devices":[` + strings.Join(items, ",") + `]}`
	status, _, probe := h.do("POST", "/v1.0/user/devices/query", reqBody, "a", access)
	if status != http.StatusOK {
		t.Fatalf("probe query failed: %d", status)
	}
	// Adjust the last unknown ID length so the response with request_id "a" is
	// 4,995 bytes, then push it to exactly 5,000 and 5,001 bytes via request_id.
	delta := device.MaxResponse - len(probe) - 5
	if delta < 0 {
		t.Fatalf("probe already too large: %d", len(probe))
	}
	items[len(items)-1] = fmt.Sprintf(`{"id":"%s"}`, "u089"+strings.Repeat("x", delta))
	reqBody = `{"devices":[` + strings.Join(items, ",") + `]}`
	exactID := strings.Repeat("r", 6) // +5 bytes over "a" -> exactly 5000 bytes
	status, _, exactBody := h.do("POST", "/v1.0/user/devices/query", reqBody, exactID, access)
	if status != http.StatusOK || len(exactBody) != device.MaxResponse || !json.Valid(exactBody) {
		t.Fatalf("exact 5000-byte query: status=%d len=%d valid=%v", status, len(exactBody), json.Valid(exactBody))
	}
	overID := strings.Repeat("r", 7) // 5001 bytes -> rejected without truncation
	status, _, overBody := h.do("POST", "/v1.0/user/devices/query", reqBody, overID, access)
	if status != http.StatusBadRequest || len(overBody) != 0 {
		t.Fatalf("5001-byte query: status=%d len=%d, want 400 with empty body", status, len(overBody))
	}
	// Escaped quote in request_id adds 1 byte on the wire and must also count.
	escapedID := strings.Repeat("r", 5) + `"` // raw len 6, JSON len 7 -> 5001 bytes
	status, _, escBody := h.do("POST", "/v1.0/user/devices/query", reqBody, escapedID, access)
	if status != http.StatusBadRequest || len(escBody) != 0 {
		t.Fatalf("escaped 5001-byte query: status=%d len=%d, want 400 with empty body", status, len(escBody))
	}
	if h.restCalls.Load() != restBefore {
		t.Fatalf("denied/boundary queries issued HA REST calls: before=%d after=%d", restBefore, h.restCalls.Load())
	}
}

func TestQueryIndependentFallbackAndBoundaries(t *testing.T) {
	devices := loadExampleDevices(t, "household")
	access := randomAccessToken()
	h := newYandexHarness(t, devices, "", "", true, access, "°C")
	sess := newLiveSess(householdFrame())
	h.ha.Reset([]simulator.Session{sess.Session()})
	h.waitReady()

	type wireProp struct {
		Type  string `json:"type"`
		State struct {
			Instance device.Property `json:"instance"`
			Value    json.Number     `json:"value"`
		} `json:"state"`
	}
	type wireRangeCap struct {
		Type  string          `json:"type"`
		State rangeQueryState `json:"state"`
	}
	type wireDevice struct {
		ID           string         `json:"id"`
		Capabilities []wireRangeCap `json:"capabilities"`
		Properties   []wireProp     `json:"properties"`
		ErrorCode    string         `json:"error_code"`
	}
	queryBoth := func(id string) (heat wireDevice, air wireDevice) {
		t.Helper()
		status, _, body := h.do("POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"},{"id":"living-air"}]}`, id, access)
		if status != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", id, status, body)
		}
		var doc struct {
			RequestID string `json:"request_id"`
			Payload   struct {
				Devices []wireDevice `json:"devices"`
			} `json:"payload"`
		}
		if err := json.Unmarshal(body, &doc); err != nil || doc.RequestID != id || len(doc.Payload.Devices) != 2 {
			t.Fatalf("%s: bad response %s (%v)", id, body, err)
		}
		return doc.Payload.Devices[0], doc.Payload.Devices[1]
	}
	pushAndSync := func(frame simulator.Frame, check func(heat, air wireDevice) bool) (wireDevice, wireDevice) {
		t.Helper()
		sess.Push(frame)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			heat, air := queryBoth("poll")
			if check(heat, air) {
				return heat, air
			}
			time.Sleep(10 * time.Millisecond)
		}
		heat, air := queryBoth("final")
		t.Fatalf("state did not converge: heat=%+v air=%+v", heat, air)
		return heat, air
	}
	propVal := func(d wireDevice, prop device.Property) (string, bool) {
		for _, p := range d.Properties {
			if p.Type == "devices.properties.float" && p.State.Instance == prop {
				return string(p.State.Value), true
			}
		}
		return "", false
	}

	// B12: initial 20.4, 45, 735, target 21.
	heat, air := queryBoth("b12-0")
	if len(heat.Capabilities) != 1 || heat.Capabilities[0].State.Value != "21" {
		t.Fatalf("initial heat = %+v", heat)
	}
	if v, ok := propVal(air, device.Temperature); !ok || v != "20.4" {
		t.Fatalf("initial temp = %q %v", v, ok)
	}
	if v, ok := propVal(air, device.Humidity); !ok || v != "45" {
		t.Fatalf("initial hum = %q %v", v, ok)
	}
	if v, ok := propVal(air, device.CO2); !ok || v != "735" {
		t.Fatalf("initial co2 = %q %v", v, ok)
	}

	// Primary temperature fails -> only temperature falls back to 19.8; target remains 21.
	heat, air = pushAndSync(
		simulator.CompactChangeFrame("climate.living_room", map[string]any{"a": map[string]any{"current_temperature": nil}}),
		func(_, a wireDevice) bool { v, _ := propVal(a, device.Temperature); return v == "19.8" },
	)
	if heat.Capabilities[0].State.Value != "21" {
		t.Fatalf("target changed on temp fallback: %+v", heat)
	}
	if v, _ := propVal(air, device.Humidity); v != "45" {
		t.Fatalf("humidity changed on temp fallback: %+v", air)
	}

	// Primary humidity fails -> humidity falls back to 46.
	heat, air = pushAndSync(
		simulator.CompactChangeFrame("sensor.tado_humidity", map[string]any{"s": "unavailable"}),
		func(_, a wireDevice) bool { v, _ := propVal(a, device.Humidity); return v == "46" },
	)
	if v, _ := propVal(air, device.Temperature); v != "19.8" || heat.Capabilities[0].State.Value != "21" {
		t.Fatalf("unexpected state after hum fallback: heat=%+v air=%+v", heat, air)
	}

	// Total sensor loss (including CO2=0 out-of-domain, humidity=101 out-of-domain) -> sensor DEVICE_UNREACHABLE while thermostat stays online at 21!
	sess.Push(simulator.CompactChangeFrame("sensor.switchbot_temperature", map[string]any{"s": "unavailable"}))
	sess.Push(simulator.CompactChangeFrame("sensor.switchbot_humidity", map[string]any{"s": "101"}))
	heat, air = pushAndSync(
		simulator.CompactChangeFrame("sensor.switchbot_co2", map[string]any{"s": "0"}),
		func(_, a wireDevice) bool { return a.ErrorCode == "DEVICE_UNREACHABLE" },
	)
	if len(air.Properties) != 0 || heat.ErrorCode != "" || heat.Capabilities[0].State.Value != "21" {
		t.Fatalf("total sensor loss affected thermostat or leaked props: heat=%+v air=%+v", heat, air)
	}

	// Restore in reverse order + boundary values (humidity=0, co2=1, temp=-2.25 -> -2.3, ties away from zero).
	sess.Push(simulator.CompactChangeFrame("sensor.tado_humidity", map[string]any{"s": "0"}))
	sess.Push(simulator.CompactChangeFrame("sensor.switchbot_co2", map[string]any{"s": "1"}))
	heat, air = pushAndSync(
		simulator.CompactChangeFrame("climate.living_room", map[string]any{"a": map[string]any{"current_temperature": -2.25}}),
		func(_, a wireDevice) bool {
			tv, _ := propVal(a, device.Temperature)
			hv, _ := propVal(a, device.Humidity)
			cv, _ := propVal(a, device.CO2)
			return tv == "-2.3" && hv == "0" && cv == "1"
		},
	)
	if heat.Capabilities[0].State.Value != "21" {
		t.Fatalf("target changed after restore: %+v", heat)
	}

	// Thermostat off -> DEVICE_OFF, room sensor stays online with measured temp.
	heat, air = pushAndSync(
		simulator.CompactChangeFrame("climate.living_room", map[string]any{"s": "off", "a": map[string]any{"temperature": nil}}),
		func(ht, _ wireDevice) bool { return ht.ErrorCode == "DEVICE_OFF" },
	)
	if len(heat.Capabilities) != 0 || air.ErrorCode != "" {
		t.Fatalf("off thermostat: heat=%+v air=%+v", heat, air)
	}

	// Unknown HVAC mode -> thermostat DEVICE_UNREACHABLE, room sensor STILL serves current_temperature.
	heat, air = pushAndSync(
		simulator.CompactChangeFrame("climate.living_room", map[string]any{"s": "unknown", "a": map[string]any{"current_temperature": 20.45}}),
		func(ht, a wireDevice) bool {
			v, _ := propVal(a, device.Temperature)
			return ht.ErrorCode == "DEVICE_UNREACHABLE" && v == "20.5"
		},
	)
	if air.ErrorCode != "" {
		t.Fatalf("unknown HVAC mode broke room sensor: %+v", air)
	}

	// Dual-target heat_cool -> thermostat DEVICE_UNREACHABLE.
	pushAndSync(
		simulator.CompactChangeFrame("climate.living_room", map[string]any{"s": "heat_cool", "a": map[string]any{"temperature": 21}}),
		func(ht, _ wireDevice) bool { return ht.ErrorCode == "DEVICE_UNREACHABLE" },
	)

	// Missing target while heating -> thermostat DEVICE_UNREACHABLE (never uses current_temperature!).
	pushAndSync(
		simulator.CompactChangeFrame("climate.living_room", map[string]any{"s": "heat", "a": map[string]any{"temperature": nil, "current_temperature": 20.4}}),
		func(ht, a wireDevice) bool {
			v, _ := propVal(a, device.Temperature)
			return ht.ErrorCode == "DEVICE_UNREACHABLE" && v == "20.4"
		},
	)

	// Quarantined metadata (supported_features bit 1 unset) -> thermostat DEVICE_UNREACHABLE while room sensor stays healthy.
	pushAndSync(
		simulator.CompactChangeFrame("climate.living_room", map[string]any{"s": "heat", "a": map[string]any{"temperature": 21, "supported_features": 2}}),
		func(ht, a wireDevice) bool {
			v, _ := propVal(a, device.Temperature)
			return ht.ErrorCode == "DEVICE_UNREACHABLE" && v == "20.4"
		},
	)

	// Missing supported_features metadata -> thermostat INTERNAL_ERROR while room sensor stays healthy.
	pushAndSync(
		simulator.CompactChangeFrame("climate.living_room", map[string]any{"s": "heat", "a": map[string]any{"temperature": 21}}, "supported_features"),
		func(ht, a wireDevice) bool {
			v, _ := propVal(a, device.Temperature)
			return ht.ErrorCode == "INTERNAL_ERROR" && v == "20.4"
		},
	)
}

func TestDiscoveryPersistenceNarrowingRestartAndSignals(t *testing.T) {
	stateDir := t.TempDir()
	instDir := t.TempDir()
	for _, d := range []string{stateDir, instDir} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	devices := loadExampleDevices(t, "household")
	access := randomAccessToken()

	// Run 1: Start with HA failing -> no validated descriptor yet -> 500 and zero Notifications.Descriptor.
	h := newYandexHarness(t, devices, stateDir, instDir, true, access, "°C")
	h.waitLive()
	status, _, body := h.do("GET", "/v1.0/user/devices", "", "pre-ha", access)
	if status != http.StatusInternalServerError || len(body) != 0 {
		t.Fatalf("unvalidated discovery = %d %q, want 500 empty", status, body)
	}
	if !strings.Contains(h.logs.String(), `"msg":"discovery_unavailable"`) {
		t.Fatalf("missing local discovery_unavailable log: %s", h.logs.String())
	}
	v, err := h.a.store.Read(t.Context())
	if err != nil || v.Data.Notifications.Descriptor != (storage.Digest{}) {
		t.Fatalf("unvalidated discovery wrote descriptor: %+v %v", v.Data.Notifications, err)
	}

	// Connect HA with wide range (5..25 -> approved 16..24), then perform initial discovery.
	sess1 := newLiveSess(householdFrame())
	h.ha.Reset([]simulator.Session{sess1.Session()})
	h.waitReady()

	status, _, disc1 := h.do("GET", "/v1.0/user/devices", "", "d-1", access)
	if status != http.StatusOK {
		t.Fatalf("initial discovery failed: %d %s", status, disc1)
	}
	if !strings.Contains(string(disc1), `"min":16,"max":24,"precision":0.5`) {
		t.Fatalf("unexpected initial range: %s", disc1)
	}
	v, err = h.a.store.Read(t.Context())
	if err != nil || v.Data.Notifications.Descriptor == (storage.Digest{}) {
		t.Fatalf("initial discovery did not persist descriptor fingerprint: %v", err)
	}
	initialFP := v.Data.Notifications.Descriptor

	// Narrow HA limits to 17..23 -> must signal discovery_changed immediately and update discovery.
	sess1.Push(simulator.CompactChangeFrame("climate.living_room", map[string]any{"a": map[string]any{"min_temp": 17, "max_temp": 23}}))
	select {
	case fp := <-h.signals:
		if fp == initialFP {
			t.Fatal("narrowing signaled unchanged fingerprint")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("narrowing did not signal discovery change")
	}
	status, _, disc2 := h.do("GET", "/v1.0/user/devices", "", "d-2", access)
	if status != http.StatusOK || !strings.Contains(string(disc2), `"min":17,"max":23,"precision":0.5`) {
		t.Fatalf("narrowed discovery = %d %s", status, disc2)
	}

	// Disconnect HA (outage): discovery STILL returns 200 with 17..23, query returns DEVICE_UNREACHABLE.
	h.ha.Reset(nil)
	sess1.Close()
	h.waitSnapshotGen(0)

	status, _, discOutage := h.do("GET", "/v1.0/user/devices", "", "d-outage", access)
	if status != http.StatusOK || !strings.Contains(string(discOutage), `"min":17,"max":23,"precision":0.5`) {
		t.Fatalf("outage discovery = %d %s", status, discOutage)
	}
	status, _, qOutage := h.do("POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"},{"id":"living-air"}]}`, "q-outage", access)
	if status != http.StatusOK || string(qOutage) != `{"request_id":"q-outage","payload":{"devices":[{"id":"living-heat","error_code":"DEVICE_UNREACHABLE"},{"id":"living-air","error_code":"DEVICE_UNREACHABLE"}]}}` {
		t.Fatalf("outage query = %d %s", status, qOutage)
	}
	h.stop()
}

func TestRestartPreservesLinkNarrowedRangeAndSignalsVisibleEdits(t *testing.T) {
	stateDir := t.TempDir()
	instDir := t.TempDir()
	for _, d := range []string{stateDir, instDir} {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ha := simulator.New("ha-secret", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"unit_system":{"temperature":"°C"}}`)
	}))
	haServer := httptest.NewTLSServer(ha)
	t.Cleanup(func() { ha.Reset(nil); haServer.Close() })

	access := randomAccessToken()
	start := func(devices []config.Device, initStore bool, seed bool) (*adapter, *http.Client, string, chan storage.Digest, func()) {
		t.Helper()
		c := &config.Config{
			Listen:          "127.0.0.1:0",
			StateDir:        stateDir,
			InstallationDir: instDir,
			HomeAssistant:   config.HomeAssistant{URL: haServer.URL, Token: "ha-secret", Roots: x509.NewCertPool()},
			Yandex:          config.Yandex{SkillID: "s", NotifyToken: "n", OAuthClientID: "c", OAuthClientSecret: "sec"},
			Devices:         devices,
		}
		c.HomeAssistant.Roots.AddCert(haServer.Certificate())
		c.TLS.Certificate = haServer.TLS.Certificates[0]
		c.TLS.Certificate.Leaf = haServer.Certificate()
		reg, err := device.Compile(devices)
		if err != nil {
			t.Fatal(err)
		}
		haClient, err := homeassistant.New(c.HomeAssistant, reg)
		if err != nil {
			t.Fatal(err)
		}
		if initStore {
			if err := storage.Init(c); err != nil {
				t.Fatal(err)
			}
		}
		store, err := storage.Open(c)
		if err != nil {
			t.Fatal(err)
		}
		if seed {
			seedGrant(t, store, c, access)
		}
		signals := make(chan storage.Digest, 8)
		a := &adapter{
			reg: reg, ha: haClient, store: store,
			onDiscoveryChange: func(fp storage.Digest) { signals <- fp },
		}
		a.initBackend()
		if err := a.restore(t.Context(), c); err != nil {
			store.Close()
			t.Fatal(err)
		}
		pubLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			store.Close()
			t.Fatal(err)
		}
		runtimeDir(t)
		lock, err := lockControl()
		if err != nil {
			_ = pubLn.Close()
			store.Close()
			t.Fatal(err)
		}
		privLn, err := lock.listen(t.Context())
		if err != nil {
			_ = pubLn.Close()
			_ = lock.Close()
			store.Close()
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(haServer.Certificate())
		client := &http.Client{
			Timeout:   3 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- a.run(ctx, c, pubLn, privLn, io.Discard, 2*time.Second) }()
		stop := func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("shutdown: %v", err)
			}
			_ = privLn.Close()
			_ = lock.Close()
			store.Close()
		}
		return a, client, pubLn.Addr().String(), signals, stop
	}
	doReq := func(client *http.Client, addr, method, path, body, reqID string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, "https://"+addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+access)
		req.Header.Set("X-Request-Id", reqID)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	waitReady := func() {
		t.Helper()
		var buf bytes.Buffer
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			buf.Reset()
			ok, err := Health(&buf)
			var rep report
			if err == nil && ok && json.Unmarshal(buf.Bytes(), &rep) == nil && rep.Ready {
				return
			}
		}
		t.Fatalf("not ready: %s", buf.String())
	}
	waitLive := func() {
		t.Helper()
		var buf bytes.Buffer
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			buf.Reset()
			_, err := Health(&buf)
			var rep report
			if err == nil && json.Unmarshal(buf.Bytes(), &rep) == nil && rep.Live {
				return
			}
		}
		t.Fatalf("not live: %s", buf.String())
	}

	// Phase 1: Establish narrowed range 17..23 and discovery baseline.
	base := loadExampleDevices(t, "household")
	narrowFrame := simulator.CompactAddFrame(map[string]map[string]any{
		"climate.living_room": {
			"s": "heat",
			"a": map[string]any{
				"hvac_modes": []string{"off", "heat"}, "min_temp": 17, "max_temp": 23,
				"target_temp_step": 0.5, "current_temperature": 20.4, "temperature": 21, "supported_features": 385,
			},
		},
		"sensor.tado_humidity":         {"s": "45", "a": map[string]any{"unit_of_measurement": "%"}},
		"sensor.switchbot_temperature": {"s": "19.8", "a": map[string]any{"unit_of_measurement": "°C"}},
		"sensor.switchbot_humidity":    {"s": "46", "a": map[string]any{"unit_of_measurement": "%"}},
		"sensor.switchbot_co2":         {"s": "735", "a": map[string]any{"unit_of_measurement": "ppm"}},
	})
	ha.Reset([]simulator.Session{{Frames: []simulator.Frame{narrowFrame}}})
	_, cli1, addr1, sig1, stop1 := start(base, true, true)
	waitReady()
	if code, body := doReq(cli1, addr1, "GET", "/v1.0/user/devices", "", "p1"); code != 200 || !strings.Contains(string(body), `"min":17,"max":23,"precision":0.5`) {
		t.Fatalf("phase 1 discovery = %d %s", code, body)
	}
	if len(sig1) != 0 {
		t.Fatal("initial discovery should not trigger change signal")
	}
	stop1()

	// Phase 2: Clean restart with unchanged config & wide HA (5..25) -> link kept, range stays 17..23, NO signal!
	ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	_, cli2, addr2, sig2, stop2 := start(base, false, false)
	waitReady()
	if code, body := doReq(cli2, addr2, "GET", "/v1.0/user/devices", "", "p2"); code != 200 || !strings.Contains(string(body), `"min":17,"max":23,"precision":0.5`) {
		t.Fatalf("phase 2 widened range or lost link: %d %s", code, body)
	}
	if len(sig2) != 0 {
		t.Fatal("unchanged restart triggered spurious discovery signal")
	}
	stop2()

	// Phase 3: Replace HA entity behind same ID (non-visible change) -> link kept, range stays 17..23, NO signal!
	replaced := loadExampleDevices(t, "household")
	replaced[0].Entity = "climate.living_room_v2"
	replacedFrame := simulator.CompactAddFrame(map[string]map[string]any{
		"climate.living_room_v2": {
			"s": "heat",
			"a": map[string]any{
				"hvac_modes": []string{"off", "heat"}, "min_temp": 5, "max_temp": 30,
				"target_temp_step": 0.5, "temperature": 20, "supported_features": 385,
			},
		},
		"climate.living_room":          {"s": "heat", "a": map[string]any{"current_temperature": 20.4}},
		"sensor.tado_humidity":         {"s": "45", "a": map[string]any{"unit_of_measurement": "%"}},
		"sensor.switchbot_temperature": {"s": "19.8", "a": map[string]any{"unit_of_measurement": "°C"}},
		"sensor.switchbot_humidity":    {"s": "46", "a": map[string]any{"unit_of_measurement": "%"}},
		"sensor.switchbot_co2":         {"s": "735", "a": map[string]any{"unit_of_measurement": "ppm"}},
	})
	ha.Reset([]simulator.Session{{Frames: []simulator.Frame{replacedFrame}}})
	_, cli3, addr3, sig3, stop3 := start(replaced, false, false)
	waitReady()
	if code, body := doReq(cli3, addr3, "GET", "/v1.0/user/devices", "", "p3"); code != 200 || !strings.Contains(string(body), `"min":17,"max":23,"precision":0.5`) {
		t.Fatalf("phase 3 entity swap: %d %s", code, body)
	}
	if len(sig3) != 0 {
		t.Fatal("non-visible entity replacement triggered discovery signal")
	}
	if code, body := doReq(cli3, addr3, "POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"}]}`, "p3-q"); code != 200 || !strings.Contains(string(body), `"value":20`) {
		t.Fatalf("phase 3 query did not read replacement entity: %d %s", code, body)
	}
	stop3()

	// Phase 4: Visible edit (rename + remove living-air) -> link kept, signals discovery change once, removed ID immediately fails!
	edited := loadExampleDevices(t, "household")[:1]
	edited[0].Name = "Radiator"
	ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	_, cli4, addr4, sig4, stop4 := start(edited, false, false)
	waitReady()
	select {
	case <-sig4:
	case <-time.After(time.Second):
		t.Fatal("visible rename/removal did not signal discovery change on startup")
	}
	if code, body := doReq(cli4, addr4, "POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-air"},{"id":"living-heat"}]}`, "p4-q"); code != 200 ||
		string(body) != `{"request_id":"p4-q","payload":{"devices":[{"id":"living-air","error_code":"DEVICE_NOT_FOUND"},{"id":"living-heat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21}}]}]}}` {
		t.Fatalf("phase 4 query after removal: %d %s", code, body)
	}
	if code, body := doReq(cli4, addr4, "GET", "/v1.0/user/devices", "", "p4-d"); code != 200 || !strings.Contains(string(body), `"name":"Radiator"`) || strings.Contains(string(body), "living-air") {
		t.Fatalf("phase 4 discovery: %d %s", code, body)
	}
	stop4()

	// Phase 5: Explicit operator widening (max: 24 -> 25) -> fails 500 while HA disconnected, then validates 16..25 and signals discovery!
	widened := loadExampleDevices(t, "household")[:1]
	widened[0].Name = "Radiator"
	widened[0].Max = "25"
	ha.Reset(nil)
	_, cli5, addr5, sig5, stop5 := start(widened, false, false)
	waitLive()
	if code, _ := doReq(cli5, addr5, "GET", "/v1.0/user/devices", "", "p5-down"); code != http.StatusInternalServerError {
		t.Fatalf("explicit limits edit with HA down = %d, want 500", code)
	}
	ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	waitReady()
	select {
	case <-sig5:
	case <-time.After(2 * time.Second):
		t.Fatal("explicit range widening did not signal discovery change")
	}
	if code, body := doReq(cli5, addr5, "GET", "/v1.0/user/devices", "", "p5-up"); code != 200 || !strings.Contains(string(body), `"min":16,"max":25,"precision":0.5`) {
		t.Fatalf("phase 5 widened discovery: %d %s", code, body)
	}
	stop5()
}

func TestDiscoveryFinalAuthorization(t *testing.T) {
	for _, change := range []string{"unchanged", "unlink", "refresh"} {
		t.Run(change, func(t *testing.T) {
			access := randomAccessToken()
			h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, access, "°C")
			h.ha.Reset([]simulator.Session{newLiveSess(householdFrame()).Session()})
			h.waitReady()

			var pending *http.Request
			switch change {
			case "unlink":
				pending = h.request("POST", "/v1.0/user/unlink", "", "unlink", access)
			case "refresh":
				pending = h.request("POST", "/oauth/token", "grant_type=refresh_token&refresh_token="+h.refresh, "", "")
				pending.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				pending.SetBasicAuth(h.cfg.Yandex.OAuthClientID, string(h.cfg.Yandex.OAuthClientSecret))
			}

			// The first descriptor commit proves discovery passed RecordDescriptor.
			// Hold its next lock until the competing HTTP request has completed.
			h.a.discoveryMu.Lock()
			var wg sync.WaitGroup
			wg.Go(func() {
				defer h.a.discoveryMu.Unlock()
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				tick := time.NewTicker(time.Millisecond)
				defer tick.Stop()
				for range tick.C {
					v, err := h.a.store.Read(ctx)
					if err != nil {
						t.Errorf("waiting for discovery baseline: %v", err)
						return
					}
					if v.Data.Notifications.Descriptor != (storage.Digest{}) {
						break
					}
				}
				if pending == nil {
					return
				}
				resp, err := h.pubClient.Do(pending)
				if err != nil {
					t.Errorf("concurrent %s: %v", change, err)
					return
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("concurrent %s returned %d", change, resp.StatusCode)
				}
			})
			status, hdr, body := h.do("GET", "/v1.0/user/devices", "", "discovery", access)
			wg.Wait()
			v, err := h.a.store.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if change == "unchanged" {
				if status != http.StatusOK || !json.Valid(body) || v.Data.Grant == nil {
					t.Fatalf("authorized discovery returned %d with %d bytes", status, len(body))
				}
				return
			}
			if change == "unlink" && (v.Data.Grant != nil || v.Data.Notifications.Descriptor != (storage.Digest{})) {
				t.Fatal("unlink retained the grant or descriptor")
			}
			if change == "refresh" && (v.Data.Grant == nil || v.Data.Grant.Access == sha256.Sum256([]byte(access)) || v.Data.Notifications.Descriptor == (storage.Digest{})) {
				t.Fatal("refresh did not rotate access and preserve the descriptor")
			}
			if status != http.StatusUnauthorized || hdr.Get("WWW-Authenticate") != "Bearer" || len(body) != 0 {
				t.Fatalf("discovery after %s returned %d with %d bytes, want empty 401 with Bearer challenge", change, status, len(body))
			}
		})
	}
}

func TestDiscoveryAndQueryRevocationAndConcurrency(t *testing.T) {
	devices := loadExampleDevices(t, "household")
	access := randomAccessToken()
	h := newYandexHarness(t, devices, "", "", true, access, "°C")
	sess := newLiveSess(householdFrame())
	h.ha.Reset([]simulator.Session{sess.Session()})
	h.waitReady()

	// Concurrent queries and discovery while HA pushes updates under -race.
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for j := range 10 {
				if j%2 == 0 {
					status, _, body := h.do("GET", "/v1.0/user/devices", "", fmt.Sprintf("c-d-%d-%d", i, j), access)
					if status != 200 || !json.Valid(body) {
						t.Errorf("concurrent discovery: %d", status)
					}
				} else {
					status, _, body := h.do("POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"},{"id":"living-air"}]}`, fmt.Sprintf("c-q-%d-%d", i, j), access)
					if status != 200 || !json.Valid(body) {
						t.Errorf("concurrent query: %d", status)
					}
				}
			}
		})
	}
	for k := range 10 {
		sess.Push(simulator.CompactChangeFrame("climate.living_room", map[string]any{"a": map[string]any{"temperature": 20 + float64(k%3)*0.5}}))
	}
	wg.Wait()

	// Unlink immediately revokes both discovery and query with 401 and clears Notifications.Descriptor.
	status, _, body := h.do("POST", "/v1.0/user/unlink", "", "unlink-1", access)
	if status != 200 || string(body) != `{"request_id":"unlink-1"}` {
		t.Fatalf("unlink = %d %s", status, body)
	}
	if status, hdr, _ := h.do("GET", "/v1.0/user/devices", "", "post-unlink-d", access); status != 401 || hdr.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("post-unlink discovery = %d", status)
	}
	if status, hdr, _ := h.do("POST", "/v1.0/user/devices/query", `{"devices":[{"id":"living-heat"}]}`, "post-unlink-q", access); status != 401 || hdr.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("post-unlink query = %d", status)
	}
	v, err := h.a.store.Read(t.Context())
	if err != nil || v.Data.Grant != nil || v.Data.Notifications.Descriptor != (storage.Digest{}) {
		t.Fatalf("unlink left grant or descriptor: %+v %v", v.Data, err)
	}
}

func TestDirectHandlerDefensiveGuards(t *testing.T) {
	a, c := newTestAdapter(t)
	a.log = slog.New(slog.DiscardHandler)

	// Missing X-Request-Id -> 400.
	w := httptest.NewRecorder()
	a.discovery(w, httptest.NewRequest("GET", "/v1.0/user/devices", nil), oauth.Identity{})
	if w.Code != http.StatusBadRequest {
		t.Errorf("discovery missing reqID = %d, want 400", w.Code)
	}
	w = httptest.NewRecorder()
	a.query(w, httptest.NewRequest("POST", "/v1.0/user/devices/query", strings.NewReader(`{"devices":[{"id":"heat"}]}`)), oauth.Identity{})
	if w.Code != http.StatusBadRequest {
		t.Errorf("query missing reqID = %d, want 400", w.Code)
	}

	// Invalid query bodies directly -> 400.
	for _, body := range []string{
		"",
		`{"devices":[]}`,
		`{"devices":[{"id":"  "}]}`,
		`{"unknown":1}`,
		strings.Repeat(" ", maxQueryBody+1),
	} {
		req := httptest.NewRequest("POST", "/v1.0/user/devices/query", strings.NewReader(body))
		req.Header.Set("X-Request-Id", "req-1")
		w := httptest.NewRecorder()
		a.query(w, req, oauth.Identity{})
		if w.Code != http.StatusBadRequest {
			t.Errorf("query invalid body %d bytes = %d, want 400", len(body), w.Code)
		}
	}

	// Nil grants fails closed with 401 + Bearer challenge.
	req := httptest.NewRequest("POST", "/v1.0/user/devices/query", strings.NewReader(`{"devices":[{"id":"heat"}]}`))
	req.Header.Set("X-Request-Id", "req-2")
	w = httptest.NewRecorder()
	a.query(w, req, oauth.Identity{})
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("query nil grants = %d www=%q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// Incompatible HA temperature unit maps thermostat query to INTERNAL_ERROR.
	if got := queryErrorCode(fmt.Errorf("wrapped: %w", homeassistant.ErrResponse)); got != "INTERNAL_ERROR" {
		t.Errorf("queryErrorCode default = %q", got)
	}

	// Revoked identity passed to RecordDescriptor returns ErrDenied without mutating storage.
	pairing := oauth.NewPairing(c.Yandex.OAuthClientID, a.identity)
	a.grants = oauth.NewService(pairing, c.Yandex, a.store)
	if err := a.grants.RecordDescriptor(t.Context(), oauth.Identity{}, storage.Digest{1}); !errors.Is(err, oauth.ErrDenied) {
		t.Errorf("unlinked RecordDescriptor = %v, want ErrDenied", err)
	}

	// Request deadline timeout maps to 503 (never 401 with Bearer challenge), while
	// explicit revocation cancellation cause maps to 401 with Bearer challenge.
	dlCtx, dlCancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer dlCancel()
	req = httptest.NewRequest("POST", "/v1.0/user/devices/query", strings.NewReader(`{"devices":[{"id":"heat"}]}`)).WithContext(dlCtx)
	req.Header.Set("X-Request-Id", "req-timeout")
	w = httptest.NewRecorder()
	a.query(w, req, oauth.Identity{})
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("deadline exceeded query = %d www=%q, want 503 without Bearer challenge", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	revCtx, revCancel := context.WithCancelCause(t.Context())
	revCancel(oauth.ErrDenied)
	req = httptest.NewRequest("POST", "/v1.0/user/devices/query", strings.NewReader(`{"devices":[{"id":"heat"}]}`)).WithContext(revCtx)
	req.Header.Set("X-Request-Id", "req-revoked")
	w = httptest.NewRecorder()
	a.query(w, req, oauth.Identity{})
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("revoked cause query = %d www=%q, want 401 Bearer", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// Storage failure returns 503.
	if err := os.Chmod(c.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(c.StateDir, 0o700) })
	req = httptest.NewRequest("GET", "/v1.0/user/devices", nil)
	req.Header.Set("X-Request-Id", "req-3")
	w = httptest.NewRecorder()
	a.discovery(w, req, oauth.Identity{})
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("discovery on storage error = %d, want 503", w.Code)
	}
}

package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const actionPath = "/v1.0/user/devices/action"
const delta = `{"payload":{"devices":[{"id":"living-heat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","relative":true,"value":2}}]}]}}`

func TestActionReservation(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	before := h.restCalls.Load()
	for i := range 2 {
		status, _, body := h.do("POST", actionPath, delta, "retry", token)
		if status != 200 || !strings.Contains(string(body), "INTERNAL_ERROR") || h.restCalls.Load() != before+1 {
			t.Fatalf("attempt %d status %d result %s calls %d", i, status, body, h.restCalls.Load()-before)
		}
	}
	if status, _, _ := h.do("POST", actionPath, strings.Replace(delta, "value\":2", "value\":1", 1), "retry", token); status != 400 || h.restCalls.Load() != before+1 {
		t.Fatalf("changed delta status %d", status)
	}
}

func holdAction(t *testing.T, h *yandexHarness) (<-chan string, func()) {
	t.Helper()
	sent := make(chan string, 16)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	service := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" {
			t.Error("invalid service request")
		}
		sent <- string(data)
		select {
		case <-release:
			io.WriteString(w, `[{"entity_id":"climate.living_room","state":"heat","attributes":{"temperature":23}}]`)
		case <-r.Context().Done():
		}
	})
	h.service.Store(&service)
	return sent, unblock
}

func postAsync(h *yandexHarness, body, id, token string) <-chan string {
	done := make(chan string, 1)
	go func() {
		code, _, data := h.do("POST", actionPath, body, id, token)
		done <- fmt.Sprintf("%d %s", code, data)
	}()
	return done
}

func awaitAction(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(4 * time.Second):
		t.Fatal("action stalled")
		return ""
	}
}

func TestConcurrentActionBatch(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	sent, release := holdAction(t, h)
	body := strings.Replace(delta, `"devices":[`, `"devices":[{"id":"unknown","capabilities":[{"type":"x","state":{"instance":"y","value":2}}]},{"id":"living-air","capabilities":[{"type":"x","state":{"instance":"y","value":2}}]},`, 1)
	first := postAsync(h, body, "shared", token)
	if got := awaitAction(t, sent); got != `{"entity_id":"climate.living_room","temperature":23}` {
		t.Fatal(got)
	}
	v, err := h.a.store.Read(t.Context())
	if err != nil || len(v.Data.Requests) != 1 || !v.Data.Requests[0].Pending || len(v.Data.Requests[0].Results) != 3 {
		t.Fatal("missing pre-dispatch reservation", err)
	}
	second := postAsync(h, body, "shared", token)
	release()
	got := awaitAction(t, first)
	if !strings.HasPrefix(got, "200 ") || !strings.Contains(got, "DONE") || !strings.Contains(got, "INVALID_ACTION") || !strings.Contains(got, "DEVICE_NOT_FOUND") || awaitAction(t, second) != got || len(sent) != 0 {
		t.Fatal("mixed replay", got)
	}
	if code, _, _ := h.do("POST", actionPath, body, "shared", randomAccessToken()); code != 401 {
		t.Fatal(code)
	}
	if code, _, _ := h.do("POST", actionPath, strings.Replace(body, "unknown", strings.Repeat("x", 5000), 1), "large", token); code != 400 || len(sent) != 0 {
		t.Fatal("oversize", code)
	}
	h.stop()
	retryAfterRestart(t, h, token, "shared", body, 200, "DONE")
	h.cfg.Devices[0].Entity = "climate.replacement"
	retryAfterRestart(t, h, token, "shared", body, 400, "")
	h.cfg.Devices[0].Entity = "climate.living_room"
	retryAfterRestart(t, h, token, "shared", body, 400, "")
	if len(sent) != 0 {
		t.Fatal("duplicate service call")
	}
}

func retryAfterRestart(t *testing.T, h *yandexHarness, token, key, body string, want int, fragment string) {
	t.Helper()
	c := h.cfg
	reg, err := device.Compile(c.Devices)
	if err != nil {
		t.Fatal(err)
	}
	client, err := homeassistant.New(c.HomeAssistant, reg)
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(c)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	a := &adapter{reg: reg, ha: client, store: store}
	if err := a.restore(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	a.grants = oauth.NewService(oauth.NewPairing(c.Yandex.OAuthClientID, a.identity), c.Yandex, store)
	v, err := a.store.Read(t.Context())
	if err != nil || len(v.Data.Requests) != 1 {
		t.Fatal("lost reservation", err)
	}
	r := v.Data.Requests[0]
	if r.Pending || want == 400 && (!r.Discarded || r.Payload != (storage.Digest{}) || r.Mapping != (storage.Digest{}) || len(r.Results) != 0) {
		t.Fatal("incorrect restore")
	}
	w := httptest.NewRecorder()
	a.grants.User(a.action)(w, h.request("POST", actionPath, body, key, token))
	if w.Code != want || !strings.Contains(w.Body.String(), fragment) {
		t.Fatal(w.Code, w.Body.String())
	}
	after, err := a.store.Read(t.Context())
	if err != nil || v.Revision != after.Revision {
		t.Fatal("retry changed ledger", err)
	}
}

func TestInterruptAfterDispatch(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	sent, release := holdAction(t, h)
	result := postAsync(h, delta, "interrupt", token)
	awaitAction(t, sent)
	h.stop()
	release()
	if got := awaitAction(t, result); strings.Contains(got, "DONE") {
		t.Fatal(got)
	}
	for range 2 {
		retryAfterRestart(t, h, token, "interrupt", delta, 200, "DEVICE_UNREACHABLE")
	}
	if len(sent) != 0 {
		t.Fatal("resubmitted pending write")
	}
}

func TestActionRotationAfterDispatch(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	sent, release := holdAction(t, h)
	first := postAsync(h, delta, "rotate", token)
	awaitAction(t, sent)
	rotate := h.request("POST", "/oauth/token", "grant_type=refresh_token&refresh_token="+h.refresh, "", "")
	rotate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotate.SetBasicAuth(h.cfg.Yandex.OAuthClientID, string(h.cfg.Yandex.OAuthClientSecret))
	resp, err := h.pubClient.Do(rotate)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var grant struct {
		Access string `json:"access_token"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&grant) != nil || grant.Access == "" {
		t.Fatal("rotation failed")
	}
	release()
	if got := awaitAction(t, first); got != "401 " {
		t.Fatal("published old response", got)
	}
	if status, _, body := h.do("POST", actionPath, delta, "rotate", grant.Access); status != 200 || !strings.Contains(string(body), "DEVICE_UNREACHABLE") || len(sent) != 0 {
		t.Fatal(status, string(body))
	}
	// Replace the link while retaining the installation and request ID.
	next := randomAccessToken()
	seedGrant(t, h.a.store, h.cfg, next)
	if status, _, _ := h.do("POST", actionPath, delta, "rotate", grant.Access); status != 401 {
		t.Fatal("superseded link admitted")
	}
	if status, _, body := h.do("POST", actionPath, strings.Replace(delta, `"value":2`, `"value":0`, 1), "rotate", next); status != 200 || !strings.Contains(string(body), "DONE") {
		t.Fatal("new link inherited old ledger", status, string(body))
	}
}

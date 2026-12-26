package app

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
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
	req := h.request("POST", actionPath, body, id, token)
	go func() {
		resp, err := h.pubClient.Do(req)
		if err != nil {
			done <- "request failed"
			return
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			done <- "read failed"
			return
		}
		done <- fmt.Sprintf("%d %s", resp.StatusCode, data)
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
	a.initBackend()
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
	if got := awaitAction(t, result); got != "503 " {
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

func TestActionReadbackRevocationKeepsNarrowing(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(fmt.Sprintf("revoke=%t", revoke), func(t *testing.T) {
			token := randomAccessToken()
			h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
			h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
			h.waitReady()
			before := h.a.savedApproval("living-heat")
			read := make(chan string, 1)
			release := make(chan struct{})
			defer close(release)
			service := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					io.WriteString(w, `[{"entity_id":"climate.living_room","state":"heat","attributes":{"max_temp":23,"temperature":21}}]`)
					return
				}
				read <- r.URL.Path
				if revoke {
					select {
					case <-r.Context().Done():
					case <-release:
					}
					return
				}
				io.WriteString(w, `{"entity_id":"climate.living_room","state":"heat","attributes":{"temperature":23}}`)
			})
			h.service.Store(&service)
			result := postAsync(h, delta, "narrow", token)
			if got := awaitAction(t, read); got != "/api/states/climate.living_room" {
				t.Fatal(got)
			}
			if revoke {
				if err := h.a.grants.RevokeLocal(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			got := awaitAction(t, result)
			live, ok := h.a.ha.ThermostatApproval("living-heat")
			v, err := h.a.store.Read(t.Context())
			if err != nil || !ok || live == before || live != v.Data.Approvals["living-heat"] {
				t.Errorf("narrowing not durable: live %+v saved %+v err %v", live, v.Data.Approvals["living-heat"], err)
			}
			if revoke {
				if got != "401 " || v.Data.Grant != nil || len(v.Data.Requests) > 0 {
					t.Fatal("revoked action", got)
				}
			} else if !strings.Contains(got, "DONE") {
				t.Fatal(got)
			}
		})
	}
}

func TestInterruptBeforeDispatch(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	before := h.restCalls.Load()
	// End the admitted request at the durable boundary before starting
	// the HA workers. A clean restart cannot distinguish it from a sent POST.
	h.a.grants.User(func(_ http.ResponseWriter, r *http.Request, id oauth.Identity) {
		record := newReservation(h.a)
		if err := h.a.reserveAction(r.Context(), id, &record); err != nil {
			t.Fatal(err)
		}
	})(httptest.NewRecorder(), h.request("POST", actionPath, delta, "test", token))
	h.stop()
	retryAfterRestart(t, h, token, "test", delta, 200, "DEVICE_UNREACHABLE")
	if h.restCalls.Load() != before {
		t.Fatal("unexpected HA request")
	}
}

// A slow upload or authentication wait has already consumed part of the
// public deadline. A stalled HA call must still leave time for a scoped reply.
func TestActionRemainingDeadline(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	sent, _ := holdAction(t, h)
	// Wait for the public middleware to start reading before withholding
	// the upload. HA then stalls until the shared action deadline.
	transport := h.pubClient.Transport.(*http.Transport)
	transport.ExpectContinueTimeout = 2 * time.Second
	started := make(chan time.Time, 1)
	trace := &httptrace.ClientTrace{Got100Continue: func() {
		started <- time.Now()
		<-time.After(750 * time.Millisecond)
	}}
	req := h.request("POST", actionPath, delta, "slow", token)
	req.Header.Set("Expect", "100-continue")
	resp, err := h.pubClient.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || len(started) != 1 || time.Since(<-started) > 2*time.Second || resp.StatusCode != 200 || !strings.Contains(string(data), "DEVICE_UNREACHABLE") || len(sent) != 1 {
		t.Fatalf("status %d result %s posts %d err %v", resp.StatusCode, data, len(sent), err)
	}
	if status, _, body := h.do("POST", actionPath, delta, "slow", token); status != 200 || string(body) != string(data) || len(sent) != 1 {
		t.Fatal("uncertain write was not replayed safely")
	}
}

func TestPendingInvalidValue(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	body := strings.Replace(delta, `"value":2`, `"value":null`, 1)
	h.a.grants.User(func(_ http.ResponseWriter, r *http.Request, id oauth.Identity) {
		_, _, record := h.a.prepareActions("invalid", yandex.DecodeActions([]byte(body)))
		record.Payload = sha256.Sum256([]byte(body))
		if err := h.a.reserveAction(r.Context(), id, &record); err != nil {
			t.Fatal(err)
		}
	})(httptest.NewRecorder(), h.request("POST", actionPath, body, "invalid", token))
	h.stop()
	retryAfterRestart(t, h, token, "invalid", body, 200, "INVALID_VALUE")
}

// A writer stalls after a confirmed POST with narrower limits. The HTTP
// response must not wait for disk, the new installation limit must survive
// both deadlines, and the unfinalized reservation stays pending.
func TestActionDeadlineDuringNarrowing(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	before := h.a.savedApproval("living-heat")
	blocked, release := make(chan struct{}), make(chan struct{})
	unlock := sync.OnceFunc(func() { close(release) })
	defer unlock()
	var posts atomic.Int32
	service := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Error("unexpected HA call")
			return
		}
		posts.Add(1)
		go func() {
			_ = h.a.store.Update(t.Context(), func(*storage.Data) error { close(blocked); <-release; return errUnchangedActions })
		}()
		<-blocked
		io.WriteString(w, `[{"entity_id":"climate.living_room","state":"heat","attributes":{"max_temp":23,"temperature":23}}]`)
	})
	h.service.Store(&service)
	start := time.Now()
	result := postAsync(h, delta, "slow-store", token)
	select {
	case <-blocked:
	case <-time.After(time.Second):
		t.Fatal("POST did not reach HA")
	}
	select {
	case got := <-result:
		if got != "503 " {
			t.Errorf("unexpected timeout reply %q", got)
		}
	case <-time.After(time.Until(start.Add(2300 * time.Millisecond))):
		t.Error("public response blocked on writer")
	}
	// Keep the writer busy past both the public deadline and local save window.
	<-time.After(time.Until(start.Add(2200 * time.Millisecond)))
	unlock()
	if status, _, body := h.do("POST", actionPath, delta, "slow-store", token); status != 200 || !strings.Contains(string(body), "DEVICE_UNREACHABLE") {
		t.Fatal("unsafe repeat", status, string(body))
	}
	live, ok := h.a.ha.ThermostatApproval("living-heat")
	v, err := h.a.store.Read(t.Context())
	if !ok || err != nil || before == live || v.Data.Approvals["living-heat"] != live {
		t.Fatal("narrower approval missing from durable state", err)
	}
	if posts.Load() != 1 || len(v.Data.Requests) != 1 || !v.Data.Requests[0].Pending {
		t.Fatalf("expected 1 post and pending reservation, got posts=%d reqs=%+v", posts.Load(), v.Data.Requests)
	}
}

// stallWriter confirms one POST with a narrower limit while another store
// writer holds the lock until unlock.
func stallWriter(t *testing.T, h *yandexHarness) (<-chan struct{}, func()) {
	t.Helper()
	blocked, release := make(chan struct{}), make(chan struct{})
	unlock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unlock)
	service := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Error("unexpected HA call")
			return
		}
		go func() {
			_ = h.a.store.Update(t.Context(), func(*storage.Data) error { close(blocked); <-release; return errUnchangedActions })
		}()
		<-blocked
		io.WriteString(w, `[{"entity_id":"climate.living_room","state":"heat","attributes":{"max_temp":23,"temperature":23}}]`)
	})
	h.service.Store(&service)
	return blocked, unlock
}

// Store contention longer than actionSaveWindow but well within the public
// two-second deadline must still commit both narrower limits and DONE.
func TestActionContentionWithinPublicDeadline(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	before := h.a.savedApproval("living-heat")
	blocked, unlock := stallWriter(t, h)
	start := time.Now()
	result := postAsync(h, delta, "contended-store", token)
	select {
	case <-blocked:
	case <-time.After(time.Second):
		t.Fatal("POST did not reach HA")
	}
	<-time.After(650 * time.Millisecond)
	unlock()
	got := awaitAction(t, result)
	if time.Since(start) > 2*time.Second || !strings.HasPrefix(got, "200 ") || !strings.Contains(got, `"status":"DONE"`) {
		t.Fatalf("expected 200 DONE within deadline, got %q in %v", got, time.Since(start))
	}
	live, ok := h.a.ha.ThermostatApproval("living-heat")
	v, err := h.a.store.Read(t.Context())
	if !ok || err != nil || before == live || v.Data.Approvals["living-heat"] != live || len(v.Data.Requests) != 1 || v.Data.Requests[0].Pending {
		t.Fatalf("expected committed approval and DONE ledger: ok=%t err=%v reqs=%+v", ok, err, v.Data.Requests)
	}
}

// A second action for the same thermostat that exhausts its budget while the
// first write still holds the per-thermostat lock must return DEVICE_BUSY.
func TestActionBusy(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	sent, release := holdAction(t, h)
	transport := h.pubClient.Transport.(*http.Transport)
	transport.ExpectContinueTimeout = 2 * time.Second
	// Start the queued request first with a delayed upload so its HA budget
	// expires before the holder's budget while waiting on execLock.
	continued := make(chan struct{}, 1)
	trace := &httptrace.ClientTrace{Got100Continue: func() {
		continued <- struct{}{}
		<-time.After(400 * time.Millisecond)
	}}
	busyReq := h.request("POST", actionPath, strings.Replace(delta, `"value":2`, `"value":1`, 1), "busy-waiter", token)
	busyReq.Header.Set("Expect", "100-continue")
	busyDone := make(chan string, 1)
	go func() {
		resp, err := h.pubClient.Do(busyReq.WithContext(httptrace.WithClientTrace(busyReq.Context(), trace)))
		if err != nil {
			busyDone <- "request failed"
			return
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			busyDone <- "read failed"
			return
		}
		busyDone <- fmt.Sprintf("%d %s", resp.StatusCode, data)
	}()
	select {
	case <-continued:
	case <-time.After(time.Second):
		t.Fatal("queued request did not start upload")
	}
	<-time.After(150 * time.Millisecond)
	first := postAsync(h, delta, "busy-holder", token)
	awaitAction(t, sent)
	gotBusy := awaitAction(t, busyDone)
	release()
	gotFirst := awaitAction(t, first)
	if !strings.HasPrefix(gotBusy, "200 ") || !strings.Contains(gotBusy, `"error_code":"DEVICE_BUSY"`) {
		t.Fatalf("expected DEVICE_BUSY, got %q", gotBusy)
	}
	if !strings.HasPrefix(gotFirst, "200 ") || !strings.Contains(gotFirst, `"status":"DONE"`) || len(sent) != 0 {
		t.Fatalf("expected holder DONE with no second POST, got %q", gotFirst)
	}
}

type actionStatus struct {
	Message string `json:"msg"`
	Level   string `json:"level"`
	Request string `json:"request_id"`
	Results []actionLog
	Saved   bool
}

// logged returns the matching records in order. Call it after stop, which
// flushes the queue.
func logged(t *testing.T, h *yandexHarness, message string) []actionStatus {
	t.Helper()
	var records []actionStatus
	for line := range strings.Lines(h.logs.String()) {
		var r actionStatus
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		if r.Message == message {
			records = append(records, r)
		}
	}
	return records
}

// Every decoded batch reports its outcome without copying caller input.
func TestActionStatusLog(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	_, release := holdAction(t, h)
	release()
	body := strings.Replace(delta, `"devices":[`, `"devices":[{"id":"private-device","capabilities":[{"type":"x","state":{"instance":"y","value":2}}]},{"id":"living-air","capabilities":[{"type":"private-type","state":{"instance":"private-instance","value":2}}]},`, 1)
	for _, tc := range []struct {
		body   string
		status int
	}{{body, 200}, {body, 200}, {delta, 400}} {
		if status, _, data := h.do("POST", actionPath, tc.body, "private-request", token); status != tc.status {
			t.Fatalf("status %d result %s", status, data)
		}
	}
	h.stop()
	if strings.Contains(h.logs.String(), "private-") || strings.Contains(h.logs.String(), token) {
		t.Error("caller input reached the log")
	}
	done := []actionLog{{"living-air", "INVALID_ACTION"}, {"living-heat", "DONE"}}
	want := []actionStatus{
		{Level: "INFO", Results: done, Saved: true},
		{Level: "INFO", Results: done, Saved: true},
		{Level: "WARN", Results: []actionLog{{"living-heat", "NOT_STARTED"}}},
	}
	got, public := logged(t, h, "action_status"), logged(t, h, "public request")
	if len(got) != len(want) || len(public) != len(want) {
		t.Fatalf("logged %d actions for %d requests", len(got), len(public))
	}
	for i, w := range want {
		g := got[i]
		if g.Level != w.Level || g.Saved != w.Saved || !slices.Equal(g.Results, w.Results) {
			t.Errorf("record %d is %+v", i, g)
		}
		if !strings.HasPrefix(g.Request, "hmac-sha256:") || g.Request != public[i].Request {
			t.Errorf("record %d does not match its request", i)
		}
	}
}

// Yandex has already received 503 when the adapter stops. Shutdown must wait
// for the stalled save, keep the narrower limit and report the confirmed write.
func TestActionShutdownDuringSave(t *testing.T) {
	token := randomAccessToken()
	h := newYandexHarness(t, loadExampleDevices(t, "household"), "", "", true, token, "")
	h.ha.Reset([]simulator.Session{{Frames: []simulator.Frame{householdFrame()}}})
	h.waitReady()
	before := h.a.savedApproval("living-heat")
	_, unlock := stallWriter(t, h)
	if got := awaitAction(t, postAsync(h, delta, "stalled", token)); got != "503 " {
		t.Fatal(got)
	}
	stopped := make(chan struct{})
	go func() { defer close(stopped); h.stop() }()
	for !strings.Contains(h.logs.String(), `"msg":"stopping"`) {
		select {
		case <-stopped:
			t.Fatal("shutdown did not wait for the save")
		case <-time.After(5 * time.Millisecond):
		}
	}
	unlock()
	<-stopped
	live, ok := h.a.ha.ThermostatApproval("living-heat")
	store, err := storage.Open(h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	v, err := store.Read(t.Context())
	if err != nil || !ok || live == before || v.Data.Approvals["living-heat"] != live {
		t.Fatal("narrower approval missing after shutdown", err)
	}
	if len(v.Data.Requests) != 1 || !v.Data.Requests[0].Pending {
		t.Fatalf("expected a pending reservation, got %+v", v.Data.Requests)
	}
	got := logged(t, h, "action_status")
	if len(got) != 1 || got[0].Level != "WARN" || got[0].Saved || !slices.Equal(got[0].Results, []actionLog{{"living-heat", "DONE"}}) {
		t.Fatalf("confirmed but unsaved write logged as %+v", got)
	}
}

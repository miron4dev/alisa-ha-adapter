package simulator

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func TestControlledAuthAndRouting(t *testing.T) {
	c := NewControlled("sim-token")
	defer c.Close()
	client := c.Server.Client()

	c.SetDefault(http.MethodGet, "/api/config", JSONResponse(ConfigUnitJSON("°C")))
	c.Queue(http.MethodGet, "/api/states/climate.a", JSONResponse(ClimateStateJSON("climate.a", "heat", map[string]any{"temperature": 21})))
	c.Queue(http.MethodPost, "/api/services/climate/set_temperature", JSONResponse(ServiceChangesJSON(ClimateStateJSON("climate.a", "heat", map[string]any{"temperature": 22}))))

	// Missing or wrong Bearer token must return 401 and record BadAuth.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, c.URL()+"/api/config", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth: status=%d, want 401", resp.StatusCode)
	}
	if len(c.BadAuthRequests()) != 1 || len(c.UnexpectedREST()) != 1 {
		t.Fatalf("expected 1 bad-auth unexpected request, got bad=%d unexpected=%d", len(c.BadAuthRequests()), len(c.UnexpectedREST()))
	}
	c.ResetJournal()

	// Valid Bearer requests hit defaults, FIFO queues, and journal filters.
	do := func(method, path, body string) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, c.URL()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer sim-token")
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	r1 := do(http.MethodGet, "/api/config", "")
	r1.Body.Close()
	r2 := do(http.MethodGet, "/api/states/climate.a", "")
	b2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	r3 := do(http.MethodPost, "/api/services/climate/set_temperature", `{"entity_id":"climate.a","temperature":22}`)
	r3.Body.Close()
	r4 := do(http.MethodGet, "/api/other", "")
	r4.Body.Close()

	if r1.StatusCode != 200 || r2.StatusCode != 200 || r3.StatusCode != 200 || r4.StatusCode != 404 {
		t.Fatalf("statuses: %d %d %d %d", r1.StatusCode, r2.StatusCode, r3.StatusCode, r4.StatusCode)
	}
	if !strings.Contains(string(b2), `"last_changed"`) {
		t.Fatalf("expected realistic HA metadata in ClimateStateJSON: %s", b2)
	}
	if len(c.Configs()) != 1 || len(c.Gets("climate.a")) != 1 || len(c.Posts()) != 1 || len(c.UnexpectedREST()) != 1 {
		t.Fatalf("journal counts wrong: configs=%d gets=%d posts=%d unexpected=%d", len(c.Configs()), len(c.Gets("climate.a")), len(c.Posts()), len(c.UnexpectedREST()))
	}
}

func TestControlledHoldFaultsAndLiveWS(t *testing.T) {
	c := NewControlled("sim-token")
	defer c.Close()
	client := c.Server.Client()
	client.Transport.(*http.Transport).DisableKeepAlives = true
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	// HoldNext + client cancellation.
	heldCh := c.HoldNext(http.MethodGet, "/api/config")
	reqCtx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		r, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, c.URL()+"/api/config", nil)
		r.Header.Set("Authorization", "Bearer sim-token")
		resp, err := client.Do(r)
		if resp != nil {
			resp.Body.Close()
		}
		done <- err
	}()
	held := <-heldCh
	cancel()
	<-held.Canceled()
	if <-done == nil {
		t.Fatal("expected canceled error")
	}

	// Redirect, Delay, ResetConn, TruncateExtra, Hang.
	c.Queue(http.MethodGet, "/api/config",
		RedirectResponse(http.StatusFound, "https://evil.example/"),
		RESTResponse{Status: http.StatusOK, Body: []byte(`{}`), Delay: 10 * time.Millisecond},
		RESTResponse{ResetConn: true},
		RESTResponse{Status: http.StatusOK, Body: []byte(`{"a":1`), TruncateExtra: 10},
		RESTResponse{Hang: true},
	)
	call := func(ctx context.Context) (*http.Response, error) {
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.URL()+"/api/config", nil)
		r.Header.Set("Authorization", "Bearer sim-token")
		return client.Do(r)
	}
	resp, err := call(t.Context())
	if err != nil || resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://evil.example/" {
		t.Fatalf("redirect failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	resp, err = call(t.Context())
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("delay failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	if resp, err := call(t.Context()); err == nil {
		resp.Body.Close()
		t.Fatal("reset conn succeeded")
	}

	resp, err = call(t.Context())
	if err == nil {
		_, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr == nil {
			t.Fatal("truncated body read without error")
		}
	}

	hangCtx, hangCancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer hangCancel()
	if resp, err := call(hangCtx); err == nil {
		resp.Body.Close()
		t.Fatal("hang succeeded")
	}

	// Interactive LiveSession + compact frame builders.
	live := c.AddLiveSession(CompactAddFrame(map[string]map[string]any{"climate.a": {"s": "heat"}}))
	wsCtx, wsCancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer wsCancel()
	conn, wsResp, err := websocket.Dial(wsCtx, c.URL()+"/api/websocket", &websocket.DialOptions{HTTPClient: client})
	if wsResp != nil && wsResp.Body != nil {
		wsResp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()

	var msg map[string]any
	if err := wsjson.Read(wsCtx, conn, &msg); err != nil || msg["type"] != "auth_required" {
		t.Fatalf("auth_required: %v %v", msg, err)
	}
	if err := wsjson.Write(wsCtx, conn, map[string]any{"type": "auth", "access_token": "sim-token"}); err != nil {
		t.Fatal(err)
	}
	if err := wsjson.Read(wsCtx, conn, &msg); err != nil || msg["type"] != "auth_ok" {
		t.Fatalf("auth_ok: %v %v", msg, err)
	}
	if err := wsjson.Write(wsCtx, conn, map[string]any{"id": 1, "type": "subscribe_entities", "entity_ids": []string{"climate.a"}}); err != nil {
		t.Fatal(err)
	}
	if err := wsjson.Read(wsCtx, conn, &msg); err != nil || msg["type"] != "result" {
		t.Fatalf("result: %v %v", msg, err)
	}
	if <-live.Subscribed != 1 {
		t.Fatal("expected subscription id 1")
	}
	if err := wsjson.Read(wsCtx, conn, &msg); err != nil || msg["type"] != "event" {
		t.Fatalf("initial event: %v %v", msg, err)
	}
	live.Push(CompactChangeFrame("climate.a", map[string]any{"s": "off"}, "old_attr"))
	if err := wsjson.Read(wsCtx, conn, &msg); err != nil || msg["type"] != "event" {
		t.Fatalf("change event: %v %v", msg, err)
	}
	live.Push(CompactRemoveFrame("climate.a"))
	if err := wsjson.Read(wsCtx, conn, &msg); err != nil || msg["type"] != "event" {
		t.Fatalf("remove event: %v %v", msg, err)
	}
	live.Drop()

	// Verify helper JSON builders produce valid JSON.
	for _, raw := range []json.RawMessage{
		ThermostatSnapshot("climate.a", 21).Event,
		EntityChanges("climate.a")[0].Event,
		Recovery("climate.a")[0].Frames[0].Event,
	} {
		if !json.Valid(raw) {
			t.Fatalf("invalid helper JSON: %s", raw)
		}
	}
	if c.Roots() == nil {
		t.Fatal("expected non-nil roots")
	}
}

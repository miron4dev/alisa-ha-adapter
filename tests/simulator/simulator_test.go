package simulator

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func start(t *testing.T, sessions ...Session) (*Server, func() *websocket.Conn) {
	t.Helper()
	s := New("synthetic", http.NotFoundHandler())
	s.Reset(sessions)
	ts := httptest.NewTLSServer(s)
	t.Cleanup(ts.Close)
	t.Cleanup(func() { s.Reset(nil) })
	return s, func() *websocket.Conn {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		c, resp, err := websocket.Dial(ctx, ts.URL+"/api/websocket", &websocket.DialOptions{HTTPClient: ts.Client()})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.CloseNow() })
		receive(t, c, "auth_required")
		return c
	}
}

func send(t *testing.T, c *websocket.Conn, data string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, []byte(data)); err != nil {
		t.Fatal(err)
	}
}

func receive(t *testing.T, c *websocket.Conn, kind string) (int, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var msg struct {
		Type    string
		ID      int
		Success bool
	}
	if err := wsjson.Read(ctx, c, &msg); err != nil || msg.Type != kind {
		t.Fatalf("expected %s", kind)
	}
	return msg.ID, msg.Success
}

const auth = `{"type":"auth","access_token":"synthetic"}`
const subscribe = `{"type":"subscribe_entities","id":9,"entity_ids":["sensor.temp"]}`

func TestRefusals(t *testing.T) {
	_, dial := start(t, Session{}, Session{RejectAuth: true}, Session{RejectSubscription: true}, Session{}, Session{})
	for _, token := range []string{`{"type":"auth","access_token":"wrong"}`, auth} {
		c := dial()
		send(t, c, token)
		receive(t, c, "auth_invalid")
	}
	for _, request := range []string{subscribe, `{"type":"subscribe_entities","id":9,"entity_ids":[]}`,
		`{"type":"subscribe_entities","id":9,"entity_ids":["sensor.temp","sensor.temp"]}`} {
		c := dial()
		send(t, c, auth)
		receive(t, c, "auth_ok")
		send(t, c, request)
		if id, ok := receive(t, c, "result"); id != 9 || ok {
			t.Fatal("subscription should fail")
		}
	}
}

func TestFaultsAndReset(t *testing.T) {
	s, dial := start(t, Session{Frames: []Frame{{Event: json.RawMessage(`{"a":{}}`), ID: 42}, {Raw: "{"}}}, Session{StallHeartbeat: true})
	open := func() *websocket.Conn {
		c := dial()
		send(t, c, auth)
		receive(t, c, "auth_ok")
		send(t, c, subscribe)
		if id, ok := receive(t, c, "result"); id != 9 || !ok {
			t.Fatal("subscription failed")
		}
		return c
	}
	c := open()
	if id, _ := receive(t, c, "event"); id != 42 {
		t.Fatal("wrong ID fault lost")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, msg, err := c.Read(ctx); err != nil || string(msg) != "{" {
		t.Fatal("malformed frame lost")
	}
	send(t, c, `{"type":"ping","id":10}`)
	if id, _ := receive(t, c, "pong"); id != 10 {
		t.Fatal("wrong pong")
	}
	stalled := open()
	send(t, stalled, `{"type":"ping","id":11}`)
	// Wait until the stalled ping is observed, then reset both live sockets.
	for len(s.Journal()) != 2 || s.Journal()[1].Pings != 1 {
		if ctx.Err() != nil {
			t.Fatal("ping not observed")
		}
		time.Sleep(time.Millisecond)
	}
	s.Reset(nil)
	for _, socket := range []*websocket.Conn{c, stalled} {
		if _, _, err := socket.Read(ctx); err == nil || ctx.Err() != nil {
			t.Fatal("reset did not close active session")
		}
	}
	if len(s.Journal()) != 0 {
		t.Fatal("journal survived reset")
	}
}

func TestUpgradeAndAdminIsolation(t *testing.T) {
	s := New("synthetic", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusAccepted) }))
	const dest = "https://other.test/redirect"
	s.Reset([]Session{{Status: 307, Location: dest}, {Status: 403}})
	for _, tc := range []struct {
		path     string
		status   int
		location string
	}{
		{"/__admin/requests", 404, ""},
		{"/api/../__admin/reset", 404, ""},
		{"/api/states/sensor.temp", 202, ""},
		{"/api/websocket", 307, dest},
		{"/api/websocket", 403, ""},
		{"/api/websocket", 503, ""},
	} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
		if w.Code != tc.status || w.Header().Get("Location") != tc.location {
			t.Fatal("unexpected response")
		}
	}
	if journal := s.Journal(); len(journal) != 3 || !journal[2].Unexpected {
		t.Fatal("unscripted upgrade not recorded")
	}
	if s.BlockedAdmin() != 2 || s.AcknowledgeProbe() {
		t.Fatal("extra admin request was missed")
	}
}

func TestBlockedAdminSurvivesScriptReset(t *testing.T) {
	s := New("synthetic", http.NotFoundHandler())
	probe := func() {
		s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/__admin/requests", nil))
	}
	if s.AcknowledgeProbe() {
		t.Fatal("missing isolation probe accepted")
	}
	probe()
	if !s.AcknowledgeProbe() || s.BlockedAdmin() != 0 {
		t.Fatal("expected exactly one setup probe")
	}
	probe()
	s.Reset(nil)
	if s.BlockedAdmin() != 1 {
		t.Fatal("script reset erased a blocked request")
	}
}

func TestUpgradeCredentials(t *testing.T) {
	const marker = "synthetic-upgrade-marker"
	s := New(marker, http.NotFoundHandler())
	server := httptest.NewTLSServer(s)
	defer server.Close()
	for _, tc := range []struct {
		name, query, header, value string
		unexpected                 bool
	}{
		{"normal", "", "User-Agent", "test-client", false},
		{"token query", "?access_token=" + marker, "", "", true},
		{"other query", "?other=value", "", "", true},
		{"authorization", "", "Authorization", "Bearer other", true},
		{"proxy", "", "Proxy-Authorization", "Basic other", true},
		{"cookie", "", "Cookie", "session=other", true},
		{"api key", "", "X-Api-Key", "other", true},
		{"auth token", "", "X-Auth-Token", "other", true},
		{"access token", "", "X-Access-Token", "other", true},
		{"custom header", "", "X-Custom", marker, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.Reset([]Session{{}})
			defer s.Reset(nil)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			headers := make(http.Header)
			if tc.header != "" {
				headers.Set(tc.header, tc.value)
			}
			c, resp, err := websocket.Dial(ctx, server.URL+"/api/websocket"+tc.query, &websocket.DialOptions{HTTPClient: server.Client(), HTTPHeader: headers})
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if err != nil {
				t.Fatal("upgrade failed")
			}
			defer func() { _ = c.CloseNow() }()
			receive(t, c, "auth_required")
			send(t, c, `{"type":"auth","access_token":"`+marker+`"}`)
			receive(t, c, "auth_ok")
			send(t, c, subscribe)
			receive(t, c, "result")
			records := s.Journal()
			if len(records) != 1 || !records[0].Authorized || records[0].Unexpected != tc.unexpected {
				t.Error("wrong upgrade classification")
			}
			data, err := json.Marshal(records)
			if err != nil || bytes.Contains(data, []byte(marker)) || bytes.Contains(data, []byte("other")) {
				t.Fatal("expected a redacted journal")
			}
		})
	}
}

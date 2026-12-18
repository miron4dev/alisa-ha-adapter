// Package simulator serves the test-only Home Assistant origin.
package simulator

import (
	"context"
	"encoding/json"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// Sessions are consumed in connection order, including failed upgrades.
type Session struct {
	Status             int // HTTP failure or redirect before upgrade
	Location           string
	RejectAuth         bool
	RejectSubscription bool
	OmitResult         bool // send scripted frames without acknowledging
	EventBeforeResult  bool // send first frame before the matching result ack
	ResultID           int  // zero echoes the requested subscription ID
	StallHeartbeat     bool
	Frames             []Frame         // omit to withhold the snapshot
	Live               <-chan Frame    `json:"-"` // optional dynamic frames pushed after Frames
	Close              <-chan struct{} `json:"-"` // optional signal to drop the active session
	OnSubscribe        func(id int)    `json:"-"` // optional hook after subscribe_entities succeeds
}

// Event is the compact HA payload. Raw bypasses the envelope for malformed messages.
type Frame struct {
	Delay     time.Duration
	Event     json.RawMessage
	ID        int // zero echoes the subscription ID
	Raw       string
	Interrupt bool // drop the connection before the final fragment
	Stall     bool // withhold the final fragment while still answering pings
}

type Record struct {
	At         time.Time
	Authorized bool
	ID         int
	Entities   []string
	Pings      int
	Unexpected bool
}

type attempt struct {
	Record
	cancel context.CancelFunc
}

type Server struct {
	token        string
	rest         http.Handler
	mu           sync.Mutex
	sessions     []Session
	attempts     []*attempt
	blockedAdmin atomic.Uint64
}

func New(token string, rest http.Handler) *Server {
	return &Server{token: token, rest: rest}
}

// BlockedAdmin counts attempts across script resets without retaining requests.
func (s *Server) BlockedAdmin() uint64 {
	return s.blockedAdmin.Load()
}

// AcknowledgeProbe clears exactly one expected block during runner setup.
func (s *Server) AcknowledgeProbe() bool {
	return s.blockedAdmin.CompareAndSwap(1, 0)
}

// Reset detaches the old journal and cancels reads, writes and delayed frames.
// An old handler can only update its own detached record.
func (s *Server) Reset(sessions []Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.attempts {
		a.cancel()
	}
	s.attempts = nil
	s.sessions = sessions
}

// AddSession appends one scripted WebSocket session for a future connection.
func (s *Server) AddSession(session Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions = append(s.sessions, session)
}

func (s *Server) Journal() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	records := make([]Record, len(s.attempts))
	for i, a := range s.attempts {
		records[i] = a.Record
		records[i].Entities = slices.Clone(a.Entities)
	}
	return records
}

// The HA token belongs only in the auth message. Record the violation alone,
// even if a custom header carries the token or the query cannot be parsed.
func (s *Server) unexpectedUpgrade(r *http.Request) bool {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return true
	}
	for name, values := range r.Header {
		switch strings.ToLower(name) {
		case "authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token":
			return true
		}
		for _, value := range values {
			if s.token != "" && strings.Contains(value, s.token) {
				return true
			}
		}
	}
	return false
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/websocket" {
		// WireMock administration is only available directly on its private network.
		if strings.HasPrefix(path.Clean(r.URL.Path), "/__admin") {
			s.blockedAdmin.Add(1)
			http.NotFound(w, r)
			return
		}
		s.rest.ServeHTTP(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	a := &attempt{Record: Record{At: time.Now(), Unexpected: s.unexpectedUpgrade(r)}, cancel: cancel}
	s.mu.Lock()
	i := len(s.attempts)
	s.attempts = append(s.attempts, a)
	if i >= len(s.sessions) {
		a.Unexpected = true
		s.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	session := s.sessions[i]
	s.mu.Unlock()
	if session.Status != 0 {
		if session.Location != "" {
			w.Header().Set("Location", session.Location)
		}
		w.WriteHeader(session.Status)
		return
	}

	ping := func() bool {
		s.mu.Lock()
		a.Pings++
		s.mu.Unlock()
		return !session.StallHeartbeat
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{OnPingReceived: func(context.Context, []byte) bool { return ping() }})
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	c.SetReadLimit(64 << 10)
	id := s.subscribe(ctx, c, session, a)
	if id == 0 {
		return
	}

	// Continue processing both WebSocket and HA heartbeats during scripted delays.
	go func() {
		defer cancel()
		for {
			var msg struct {
				Type string
				ID   int
			}
			if wsjson.Read(ctx, c, &msg) != nil {
				return
			}
			if msg.Type != "ping" {
				s.mu.Lock()
				a.Unexpected = true
				s.mu.Unlock()
				return
			}
			if ping() && wsjson.Write(ctx, c, map[string]any{"type": "pong", "id": msg.ID}) != nil {
				return
			}
		}
	}()
	if session.OnSubscribe != nil {
		session.OnSubscribe(id)
	}
	startFrame := 0
	if session.EventBeforeResult && len(session.Frames) > 0 {
		startFrame = 1
	}
	for _, frame := range session.Frames[startFrame:] {
		if !frame.send(ctx, c, id) {
			return
		}
	}
	if session.Live != nil || session.Close != nil {
		for {
			select {
			case <-ctx.Done():
				return
			case <-session.Close:
				return
			case frame, ok := <-session.Live:
				if !ok || !frame.send(ctx, c, id) {
					return
				}
			}
		}
	}
	<-ctx.Done()
}

func (s *Server) subscribe(ctx context.Context, c *websocket.Conn, session Session, a *attempt) int {
	if c.Write(ctx, websocket.MessageText, []byte(`{"type":"auth_required","ha_version":"2026.1.0"}`)) != nil {
		return 0
	}
	var auth struct {
		Type  string
		Token string `json:"access_token"`
	}
	if wsjson.Read(ctx, c, &auth) != nil {
		return 0
	}
	valid := auth.Type == "auth" && auth.Token != "" && auth.Token == s.token
	s.mu.Lock()
	a.Authorized = valid && !session.RejectAuth
	s.mu.Unlock()
	if !valid || session.RejectAuth {
		_ = c.Write(ctx, websocket.MessageText, []byte(`{"type":"auth_invalid","message":"Invalid access token"}`))
		return 0
	}
	if c.Write(ctx, websocket.MessageText, []byte(`{"type":"auth_ok","ha_version":"2026.1.0"}`)) != nil {
		return 0
	}
	var sub struct {
		Type     string
		ID       int
		Entities []string `json:"entity_ids"`
	}
	if wsjson.Read(ctx, c, &sub) != nil {
		return 0
	}
	valid = sub.Type == "subscribe_entities" && sub.ID > 0 && validFilter(sub.Entities)
	s.mu.Lock()
	a.ID, a.Entities = sub.ID, sub.Entities
	a.Unexpected = a.Unexpected || !valid
	s.mu.Unlock()
	if !valid || session.RejectSubscription {
		_ = wsjson.Write(ctx, c, map[string]any{
			"type": "result", "id": sub.ID, "success": false,
			"error": map[string]string{"code": "unauthorized", "message": "Subscription refused"},
		})
		return 0
	}
	if session.OmitResult {
		return sub.ID
	}
	if session.EventBeforeResult && len(session.Frames) > 0 {
		if !session.Frames[0].send(ctx, c, sub.ID) {
			return 0
		}
	}
	id := session.ResultID
	if id == 0 {
		id = sub.ID
	}
	if wsjson.Write(ctx, c, map[string]any{"type": "result", "id": id, "success": true, "result": nil}) != nil {
		return 0
	}

	return sub.ID
}

func validFilter(ids []string) bool {
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			return false
		}
		seen[id] = true
	}
	return len(ids) > 0
}

func (f Frame) send(ctx context.Context, c *websocket.Conn, id int) bool {
	if f.Delay > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(f.Delay):
		}
	}
	if f.ID != 0 {
		id = f.ID
	}
	data := []byte(f.Raw)
	if f.Raw == "" {
		var err error
		data, err = json.Marshal(map[string]any{"type": "event", "id": id, "event": f.Event})
		if err != nil {
			return false
		}
	}
	if f.Interrupt || f.Stall {
		// Force a non-final fragment through the buffered writer.
		if writer, err := c.Writer(ctx, websocket.MessageText); err == nil {
			if _, err := writer.Write(append(data[:len(data)/2], strings.Repeat(" ", 8192)...)); err == nil && f.Stall {
				<-ctx.Done()
			}
		}
		return false
	}
	return c.Write(ctx, websocket.MessageText, data) == nil
}

package simulator

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RESTRequest records one REST call received by the controlled simulator.
type RESTRequest struct {
	At       time.Time
	Method   string
	Path     string
	Header   http.Header
	Body     []byte
	Canceled bool
	BadAuth  bool
}

// RESTResponse configures how the simulator answers one REST call.
type RESTResponse struct {
	Status        int
	Header        http.Header
	Body          []byte
	Delay         time.Duration
	ResetConn     bool // hijack and abruptly close the TCP connection
	Hang          bool // block until the client cancels the request
	TruncateExtra int  // advertise len(Body)+TruncateExtra bytes then close early
}

// JSONResponse builds a 200 OK JSON RESTResponse.
func JSONResponse(body string) RESTResponse {
	return RESTResponse{
		Status: http.StatusOK,
		Header: http.Header{"Content-Type": []string{"application/json"}},
		Body:   []byte(body),
	}
}

// StatusResponse builds a RESTResponse with a status code and optional body.
func StatusResponse(status int, body string) RESTResponse {
	return RESTResponse{
		Status: status,
		Body:   []byte(body),
	}
}

// RedirectResponse builds a 3xx redirect RESTResponse.
func RedirectResponse(status int, location string) RESTResponse {
	return RESTResponse{
		Status: status,
		Header: http.Header{"Location": []string{location}},
	}
}

// HeldRequest represents one in-flight REST call paused at the simulator.
// The test can inspect the request, push WebSocket frames, wait for client
// state changes, and then release a response or observe client cancellation.
type HeldRequest struct {
	Req      RESTRequest
	ctx      context.Context
	reply    chan RESTResponse
	canceled chan struct{}
	once     sync.Once
}

// Respond releases the held HTTP request with resp.
func (h *HeldRequest) Respond(resp RESTResponse) {
	h.once.Do(func() {
		h.reply <- resp
		close(h.reply)
	})
}

// Canceled returns a channel closed when the client cancels the held request.
func (h *HeldRequest) Canceled() <-chan struct{} {
	return h.canceled
}

// LiveSession controls one interactive WebSocket subscription on Controlled.
type LiveSession struct {
	Subscribed <-chan int
	live       chan Frame
	closeCh    chan struct{}
	closeOnce  sync.Once
}

// Push sends a WebSocket event frame on this live session.
func (l *LiveSession) Push(frame Frame) {
	select {
	case l.live <- frame:
	case <-l.closeCh:
	}
}

// Drop closes this WebSocket session to trigger a disconnect/reconnect.
func (l *LiveSession) Drop() {
	l.closeOnce.Do(func() {
		close(l.closeCh)
	})
}

type routeKey struct {
	method, path string
}

type heldGate struct {
	match   func(method, path string) bool
	arrived chan *HeldRequest
}

// Controlled combines one TLS origin with interactive WebSocket sessions,
// scripted or held REST responses, and a unified request journal.
type Controlled struct {
	WS     *Server
	Server *httptest.Server
	token  string

	mu       sync.Mutex
	requests []*RESTRequest
	queues   map[routeKey][]RESTResponse
	defaults map[routeKey]RESTResponse
	gates    []*heldGate
	active   *LiveSession
}

// NewControlled starts a TLS Home Assistant simulator on a single origin.
func NewControlled(token string) *Controlled {
	c := &Controlled{
		token:    token,
		queues:   make(map[routeKey][]RESTResponse),
		defaults: make(map[routeKey]RESTResponse),
	}
	c.WS = New(token, http.HandlerFunc(c.handleREST))
	c.Server = httptest.NewTLSServer(c.WS)
	return c
}

// Close shuts down the TLS test server and active WebSocket sessions.
func (c *Controlled) Close() {
	c.mu.Lock()
	active := c.active
	c.mu.Unlock()
	if active != nil {
		active.Drop()
	}
	c.WS.Reset(nil)
	c.Server.Close()
}

// URL returns the base HTTPS origin of the simulator.
func (c *Controlled) URL() string { return c.Server.URL }

// Roots returns a trust pool trusting only this simulator's TLS certificate.
func (c *Controlled) Roots() *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(c.Server.Certificate())
	return roots
}

// AddLiveSession queues a new interactive WebSocket session with optional
// initial frames and returns its handle.
func (c *Controlled) AddLiveSession(initial ...Frame) *LiveSession {
	sub := make(chan int, 1)
	live := &LiveSession{
		Subscribed: sub,
		live:       make(chan Frame, 64),
		closeCh:    make(chan struct{}),
	}
	c.WS.AddSession(Session{
		Frames: initial,
		Live:   live.live,
		Close:  live.closeCh,
		OnSubscribe: func(id int) {
			c.mu.Lock()
			c.active = live
			c.mu.Unlock()
			select {
			case sub <- id:
			default:
			}
		},
	})
	return live
}

// SetDefault sets the fallback REST response when no queued response or gate matches.
func (c *Controlled) SetDefault(method, path string, resp RESTResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.defaults[routeKey{method, path}] = resp
}

// Queue appends a FIFO REST response for method + path.
func (c *Controlled) Queue(method, path string, responses ...RESTResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := routeKey{method, path}
	c.queues[key] = append(c.queues[key], responses...)
}

// HoldNext intercepts the next REST request matching method and path and
// delivers it on the returned channel before any HTTP response is written.
func (c *Controlled) HoldNext(method, path string) <-chan *HeldRequest {
	ch := make(chan *HeldRequest, 1)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gates = append(c.gates, &heldGate{
		match:   func(m, p string) bool { return m == method && p == path },
		arrived: ch,
	})
	return ch
}

// Requests returns a snapshot of all recorded REST requests in receipt order.
func (c *Controlled) Requests() []RESTRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]RESTRequest, len(c.requests))
	for i, r := range c.requests {
		cp := *r
		cp.Body = bytes.Clone(r.Body)
		cp.Header = r.Header.Clone()
		out[i] = cp
	}
	return out
}

// Posts returns all recorded POST /api/services/climate/set_temperature calls.
func (c *Controlled) Posts() []RESTRequest {
	return c.filter(http.MethodPost, "/api/services/climate/set_temperature")
}

// Gets returns all recorded GET /api/states/{entity} calls.
func (c *Controlled) Gets(entity string) []RESTRequest {
	return c.filter(http.MethodGet, "/api/states/"+entity)
}

// Configs returns all recorded GET /api/config calls.
func (c *Controlled) Configs() []RESTRequest {
	return c.filter(http.MethodGet, "/api/config")
}

// UnexpectedREST returns requests outside /api/config, /api/states/*, and
// /api/services/climate/set_temperature, or any request failing Bearer auth.
func (c *Controlled) UnexpectedREST() []RESTRequest {
	var out []RESTRequest
	for _, r := range c.Requests() {
		if r.BadAuth {
			out = append(out, r)
			continue
		}
		switch {
		case r.Method == http.MethodGet && r.Path == "/api/config":
		case r.Method == http.MethodGet && strings.HasPrefix(r.Path, "/api/states/"):
		case r.Method == http.MethodPost && r.Path == "/api/services/climate/set_temperature":
		default:
			out = append(out, r)
		}
	}
	return out
}

// BadAuthRequests returns all REST calls that omitted or sent the wrong Bearer token.
func (c *Controlled) BadAuthRequests() []RESTRequest {
	var out []RESTRequest
	for _, r := range c.Requests() {
		if r.BadAuth {
			out = append(out, r)
		}
	}
	return out
}

func (c *Controlled) filter(method, path string) []RESTRequest {
	var out []RESTRequest
	for _, r := range c.Requests() {
		if r.Method == method && r.Path == path {
			out = append(out, r)
		}
	}
	return out
}

// ResetJournal clears the recorded REST request log without changing stubs.
func (c *Controlled) ResetJournal() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests = nil
}

func (c *Controlled) handleREST(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	rec := &RESTRequest{
		At:     time.Now(),
		Method: r.Method,
		Path:   r.URL.Path,
		Header: r.Header.Clone(),
		Body:   body,
	}
	if c.token != "" && r.Header.Get("Authorization") != "Bearer "+c.token {
		rec.BadAuth = true
		c.mu.Lock()
		c.requests = append(c.requests, rec)
		c.mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	c.mu.Lock()
	c.requests = append(c.requests, rec)

	var gate *heldGate
	for i, g := range c.gates {
		if g.match(r.Method, r.URL.Path) {
			gate = g
			c.gates = slices.Delete(c.gates, i, i+1)
			break
		}
	}
	var resp RESTResponse
	hasResp := false
	if gate == nil {
		key := routeKey{r.Method, r.URL.Path}
		if q := c.queues[key]; len(q) > 0 {
			resp = q[0]
			c.queues[key] = q[1:]
			hasResp = true
		} else if def, ok := c.defaults[key]; ok {
			resp = def
			hasResp = true
		}
	}
	c.mu.Unlock()

	if gate != nil {
		held := &HeldRequest{
			Req:      *rec,
			ctx:      r.Context(),
			reply:    make(chan RESTResponse, 1),
			canceled: make(chan struct{}),
		}
		held.Req.Body = bytes.Clone(body)
		held.Req.Header = r.Header.Clone()
		gate.arrived <- held
		select {
		case <-r.Context().Done():
			close(held.canceled)
			c.mu.Lock()
			rec.Canceled = true
			c.mu.Unlock()
			return
		case resp = <-held.reply:
			hasResp = true
		}
	}

	if !hasResp {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if resp.Hang {
		<-r.Context().Done()
		c.mu.Lock()
		rec.Canceled = true
		c.mu.Unlock()
		return
	}
	if resp.Delay > 0 {
		timer := time.NewTimer(resp.Delay)
		select {
		case <-r.Context().Done():
			timer.Stop()
			c.mu.Lock()
			rec.Canceled = true
			c.mu.Unlock()
			return
		case <-timer.C:
		}
	}
	if resp.ResetConn {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				conn.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	if resp.TruncateExtra > 0 {
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(resp.Body)+resp.TruncateExtra))
		status := resp.Status
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write(resp.Body)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				conn.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(resp.Body)
}

// ConfigUnitJSON returns a valid /api/config JSON payload with the given temperature unit.
func ConfigUnitJSON(unit string) string {
	return fmt.Sprintf(`{"unit_system":{"temperature":%q}}`, unit)
}

// ClimateStateJSON builds a realistic REST /api/states/{entity} JSON object.
func ClimateStateJSON(entity, state string, attrs map[string]any) string {
	raw, err := json.Marshal(map[string]any{
		"entity_id":    entity,
		"state":        state,
		"attributes":   attrs,
		"last_changed": "2026-12-18T10:00:00+00:00",
		"last_updated": "2026-12-18T10:00:00+00:00",
		"context":      map[string]any{"id": "01J00000000000000000000000", "parent_id": nil, "user_id": nil},
	})
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// ServiceChangesJSON builds a REST POST /api/services/... JSON array of state objects.
func ServiceChangesJSON(items ...string) string {
	return "[" + strings.Join(items, ",") + "]"
}

// CompactAddFrame builds a compact WebSocket "a" frame for one or more entities.
func CompactAddFrame(entities map[string]map[string]any) Frame {
	raw, err := json.Marshal(map[string]any{"a": entities})
	if err != nil {
		panic(err)
	}
	return Frame{Event: raw}
}

// CompactChangeFrame builds a compact WebSocket "c" frame for one entity.
func CompactChangeFrame(entity string, plus map[string]any, minusAttrs ...string) Frame {
	patch := make(map[string]any)
	if len(plus) > 0 {
		patch["+"] = plus
	}
	if len(minusAttrs) > 0 {
		patch["-"] = map[string]any{"a": minusAttrs}
	}
	raw, err := json.Marshal(map[string]any{"c": map[string]any{entity: patch}})
	if err != nil {
		panic(err)
	}
	return Frame{Event: raw}
}

// CompactRemoveFrame builds a compact WebSocket "r" frame removing entities.
func CompactRemoveFrame(entities ...string) Frame {
	raw, err := json.Marshal(map[string]any{"r": entities})
	if err != nil {
		panic(err)
	}
	return Frame{Event: raw}
}

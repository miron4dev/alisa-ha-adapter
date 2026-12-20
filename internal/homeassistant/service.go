package homeassistant

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

// Authorize orders a single in-memory handoff with grant changes. The
// caller binds it to the request's original bearer through oauth.Service.Dispatch.
type Authorize func(context.Context, func() error) error

// ServiceResult carries only the requested entity's reported change.
// Changed is nil when HA accepted the call without reporting this entity.
// The caller must confirm the target separately and never treat this result
// as an update to the live snapshot.
type ServiceResult struct {
	Changed   *climate.Entity
	handedOff bool
	rejected  bool
}

// setTemperature submits one planned write. Pass the snapshot used to plan
// it so a disconnect or a newer control-field observation invalidates the
// plan before dispatch, and preWire to recheck thermostat state immediately
// before the first HTTP write on the TLS socket (after dialing and TLS
// negotiation) without holding stream.dispatch across network I/O.
// It never retries or reads back. Only ExecuteThermostatAction calls it.
func (c *Client) setTemperature(ctx context.Context, deviceID string, plan thermostat.Plan, basis Snapshot, authorize Authorize, preWire func() error) (ServiceResult, error) {
	d, err := c.registry.Lookup(deviceID)
	if err != nil {
		return ServiceResult{}, ErrDenied
	}
	write, ok := plan.WriteFor(d)
	if !ok {
		return ServiceResult{}, ErrDenied
	}
	body, err := json.Marshal(write)
	if err != nil {
		return ServiceResult{}, ErrDenied
	}

	guard := &writeGuard{client: c, basis: basis, entity: write.EntityID, authorize: authorize, preWire: preWire}
	// Fail fast before opening a TCP/TLS connection when already stale,
	// canceled, or rejected.
	if err := guard.check(ctx.Err); err != nil {
		return ServiceResult{}, err
	}

	// A completed POST can narrow the range even on cancellation. The action
	// checks its shared deadline when finalizing the result.
	ctx, cancel := WithBudget(ctx)
	defer cancel()
	var changes []state
	if err := c.requestJSON(ctx, http.MethodPost, "/api/services/climate/set_temperature", bytes.NewReader(body), &changes, guard); err != nil {
		return ServiceResult{handedOff: guard.handedOff.Load(), rejected: guard.rejected}, err
	}
	if changes == nil {
		return ServiceResult{handedOff: true}, ErrResponse
	}
	var result ServiceResult
	result.handedOff = true
	for _, s := range changes {
		if !s.valid() {
			return ServiceResult{handedOff: true}, ErrResponse
		}
		if s.EntityID == write.EntityID {
			if result.Changed != nil {
				return ServiceResult{handedOff: true}, ErrResponse
			}
			e := s.entity()
			result.Changed = &e
		}
	}
	return result, nil
}

type writeGuard struct {
	client    *Client
	basis     Snapshot
	entity    string
	authorize Authorize
	preWire   func() error
	handedOff atomic.Bool
	rejected  bool
}

func (g *writeGuard) check(ctxErr func() error) error {
	g.client.stream.dispatch.RLock()
	defer g.client.stream.dispatch.RUnlock()
	if err := ctxErr(); err != nil {
		return err
	}
	if g.client.isRejected() {
		return ErrUnauthorized
	}
	if !g.client.Current(g.basis, g.entity) {
		return thermostat.ErrUnavailable
	}
	if g.preWire != nil {
		return g.preWire()
	}
	return nil
}

func (g *writeGuard) beginWrite(ctxErr func() error) error {
	g.client.stream.dispatch.RLock()
	defer g.client.stream.dispatch.RUnlock()
	if err := ctxErr(); err != nil {
		return err
	}
	if g.client.isRejected() {
		return ErrUnauthorized
	}
	if !g.client.Current(g.basis, g.entity) {
		return thermostat.ErrUnavailable
	}
	if g.preWire != nil {
		if err := g.preWire(); err != nil {
			return err
		}
	}
	// Cancellation can arrive while preWire waits for the thermostat lock.
	if err := ctxErr(); err != nil {
		return err
	}
	// Mark handoff immediately before releasing dispatch.RLock and writing
	// request bytes to the TLS socket. Any failure before this line proves
	// zero bytes reached HA (OutcomeNotSent), while releasing the lock keeps
	// slow socket writes from blocking WebSocket snapshot publication.
	g.handedOff.Store(true)
	return nil
}

// Each POST uses a fresh connection. Wrap the verified TLS connection so
// dialing, TLS negotiation, socket writes, and response reads never hold
// stream.dispatch, while rechecking eligibility and tracking handoff at the
// exact first HTTP write boundary.
func (g *writeGuard) transport(base *http.Transport, req *http.Request) *http.Transport {
	t := base.Clone()
	t.TLSClientConfig.ServerName = req.URL.Hostname()
	requestCtx := req.Context()
	t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := t.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, t.TLSClientConfig)
		if err := conn.HandshakeContext(requestCtx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		if deadline, ok := requestCtx.Deadline(); ok {
			if err := conn.SetWriteDeadline(deadline); err != nil {
				_ = raw.Close()
				return nil, err
			}
		}
		return &serviceConn{Conn: conn, begin: func() error {
			err := g.authorize(requestCtx, func() error { return g.beginWrite(requestCtx.Err) })
			if !g.handedOff.Load() && err == nil {
				return ErrDenied
			}
			return err
		}}, nil
	}
	return t
}

type serviceConn struct {
	net.Conn
	mu    sync.Mutex
	begin func() error
}

func (conn *serviceConn) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if conn.begin == nil {
		return conn.Conn.Write(data)
	}
	if err := conn.begin(); err != nil {
		return 0, err
	}
	conn.begin = nil
	return conn.Conn.Write(data)
}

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

// ServiceResult carries only the requested entity's reported change.
// Changed is nil when HA accepted the call without reporting this entity.
// The caller must confirm the target separately and never treat this result
// as an update to the live snapshot.
type ServiceResult struct {
	Changed   *climate.Entity
	handedOff bool
	rejected  bool
}

// SetTemperature submits one planned write. Pass the snapshot used to plan
// it so a disconnect or a newer control-field observation invalidates the
// plan before dispatch. It never retries or reads back.
func (c *Client) SetTemperature(ctx context.Context, deviceID string, plan thermostat.Plan, basis Snapshot) (ServiceResult, error) {
	return c.setTemperature(ctx, deviceID, plan, basis, nil)
}

func (c *Client) setTemperature(ctx context.Context, deviceID string, plan thermostat.Plan, basis Snapshot, preWire func() error) (ServiceResult, error) {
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
	var changes []state
	guard := &writeGuard{client: c, basis: basis, entity: write.EntityID, preWire: preWire}
	if err := c.request(ctx, http.MethodPost, "/api/services/climate/set_temperature", bytes.NewReader(body), &changes, guard); err != nil {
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
	preWire   func() error
	handedOff atomic.Bool
	rejected  bool
}

// Each POST uses a fresh connection. Wrap the verified TLS connection so
// dialing, TLS negotiation and response reads never hold the dispatch lock.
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
			raw.Close()
			return nil, err
		}
		// Bound the write while it holds the publication lock.
		deadline, _ := requestCtx.Deadline()
		if err := conn.SetWriteDeadline(deadline); err != nil {
			raw.Close()
			return nil, err
		}
		return &serviceConn{Conn: conn, guard: g, ctx: requestCtx}, nil
	}
	return t
}

type serviceConn struct {
	net.Conn
	mu    sync.Mutex
	guard *writeGuard
	ctx   context.Context
}

func (conn *serviceConn) Write(data []byte) (int, error) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	g := conn.guard
	if g == nil {
		return conn.Conn.Write(data)
	}
	g.client.stream.dispatch.RLock()
	defer g.client.stream.dispatch.RUnlock()
	if err := conn.ctx.Err(); err != nil {
		return 0, err
	}
	if !g.client.Current(g.basis, g.entity) {
		return 0, thermostat.ErrUnavailable
	}
	if g.preWire != nil {
		if err := g.preWire(); err != nil {
			return 0, err
		}
	}
	// Mark handoff before the final cancellation check so no bytes can reach
	// HA while the caller still believes nothing was sent.
	g.handedOff.Store(true)
	if err := conn.ctx.Err(); err != nil {
		return 0, err
	}
	conn.guard = nil
	return conn.Conn.Write(data)
}

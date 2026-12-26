package homeassistant

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/haentity"
)

// DispatchStage identifies which checkpoint of a thermostat action is being
// authorized. Direct v1 callers ignore it; the HA Broker maps it to wire
// permit_request stages.
type DispatchStage string

const (
	StageQueued    DispatchStage = "queued"
	StageG0Dial    DispatchStage = "g0_dial"
	StageG0Write   DispatchStage = "g0_write"
	StageNoOp      DispatchStage = "noop"
	StagePostDial  DispatchStage = "post_dial"
	StagePostWrite DispatchStage = "post_write"
	StageGDial     DispatchStage = "g_dial"
	StageGWrite    DispatchStage = "g_write"
)

// ActionHooks supplies optional cross-process guard callbacks used by the HA
// Broker. Zero-value ActionHooks preserves direct v1 behavior identically.
type ActionHooks struct {
	// AuthorizeStage, when non-nil, serializes each checkpoint with explicit
	// DispatchStage visibility instead of smuggling stages via context values.
	AuthorizeStage func(ctx context.Context, stage DispatchStage, check func() error) error
	// PreWrite runs while stream.dispatch.RLock() is held, after HA currency
	// and thermostat preWire checks and immediately before marking POST handoff.
	// It must not perform I/O or acquire locks that can conflict with dispatch.
	PreWrite func(DispatchStage) error
	// OnHandoff runs under stream.dispatch.RLock() right when StagePostWrite
	// commits handoff immediately prior to releasing the lock for socket write.
	OnHandoff func()
}

// Authorize orders a single in-memory handoff with grant changes. The
// caller binds it to the request's original bearer through oauth.Service.Dispatch.
type Authorize func(context.Context, func() error) error

// safeBoundaryError is implemented by sanitized caller-owned sentinels (such as
// oauth.ErrDenied and storage.ErrInvalid) that must survive net/http wrapping
// and context cancellation without coupling homeassistant to auth/storage packages.
type safeBoundaryError interface {
	error
	SafeTransportBoundary()
}

// Keep only known sanitized authorization/storage sentinels. Neither a wrapped
// transport error nor an arbitrary cancellation cause is safe to return.
func authorizationFailure(err error) error {
	var target safeBoundaryError
	if errors.As(err, &target) {
		return target
	}
	return nil
}

func authorizeStage(ctx context.Context, authorize Authorize, hooks ActionHooks, stage DispatchStage, check func() error) error {
	if hooks.AuthorizeStage != nil {
		return Authorize(func(c context.Context, fn func() error) error {
			return hooks.AuthorizeStage(c, stage, fn)
		}).check(ctx, check)
	}
	return authorize.check(ctx, check)
}

func (authorize Authorize) check(ctx context.Context, check func() error) error {
	if authorize == nil {
		return ErrDenied
	}
	// Fail closed if an authorizer skips the check or discards its result.
	decision := ErrDenied
	err := authorize(ctx, func() error {
		decision = check()
		return decision
	})
	if failure := authorizationFailure(err); failure != nil {
		return failure
	}
	if err != nil && decision == nil {
		return ErrDenied
	}
	return decision
}

// ServiceResult carries only the requested entity's reported change.
// Changed is nil when HA accepted the call without reporting this entity.
// The caller must confirm the target separately and never treat this result
// as an update to the live snapshot.
type ServiceResult struct {
	Changed   *haentity.Entity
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
	return c.setTemperatureWithHooks(ctx, deviceID, plan, basis, authorize, preWire, ActionHooks{})
}

func (c *Client) setTemperatureWithHooks(ctx context.Context, deviceID string, plan thermostat.Plan, basis Snapshot, authorize Authorize, preWire func() error, hooks ActionHooks) (ServiceResult, error) {
	d, err := c.registry.Lookup(deviceID)
	if err != nil || (authorize == nil && hooks.AuthorizeStage == nil) {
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

	guard := &actionGuard{
		client:     c,
		basis:      basis,
		entity:     write.EntityID,
		authorize:  authorize,
		hooks:      hooks,
		preWire:    preWire,
		dialStage:  StagePostDial,
		writeStage: StagePostWrite,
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

type actionGuard struct {
	client     *Client
	basis      Snapshot
	entity     string
	authorize  Authorize
	hooks      ActionHooks
	preWire    func() error
	dialStage  DispatchStage
	writeStage DispatchStage
	handedOff  atomic.Bool
	refusal    atomic.Pointer[error]
	rejected   bool
}

// Run once before dialing and again at the first HTTP write. Only POST
// depends on a planned snapshot. Reads validate the returned evidence
// against the live stream, retaining even late bounds that narrow approval.
func (g *actionGuard) check(ctx context.Context, stage DispatchStage, handoff bool) error {
	return authorizeStage(ctx, g.authorize, g.hooks, stage, func() error {
		g.client.stream.dispatch.RLock()
		defer g.client.stream.dispatch.RUnlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		if g.client.isRejected() {
			return ErrUnauthorized
		}
		if g.entity != "" && !g.client.Current(g.basis, g.entity) {
			return thermostat.ErrUnavailable
		}
		if g.preWire != nil {
			if err := g.preWire(); err != nil {
				return err
			}
		}
		if g.hooks.PreWrite != nil {
			if err := g.hooks.PreWrite(stage); err != nil {
				return err
			}
		}
		// Cancellation can arrive while preWire or hook runs.
		if err := ctx.Err(); err != nil {
			return err
		}
		if handoff {
			g.handedOff.Store(true)
			if g.hooks.OnHandoff != nil {
				g.hooks.OnHandoff()
			}
		}
		return nil
	})
}

// Each action request uses a fresh connection. Wrap the verified TLS connection so
// dialing, TLS negotiation, socket writes, and response reads never hold
// stream.dispatch, while rechecking eligibility and tracking handoff at the
// exact first HTTP write boundary.
func (g *actionGuard) transport(base *http.Transport, req *http.Request) *http.Transport {
	t := base.Clone()
	t.TLSClientConfig.ServerName = req.URL.Hostname()
	requestCtx := req.Context()
	t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		// net/http detaches the dial context from request cancellation.
		// Check the original request after waiting for a connection slot.
		if err := g.check(requestCtx, g.dialStage, false); err != nil {
			return nil, err
		}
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
		postWrite := g.writeStage == StagePostWrite || g.entity != ""
		return &serviceConn{Conn: conn, begin: func() error {
			if err := g.check(requestCtx, g.writeStage, postWrite); err != nil {
				// net/http may report a concurrent read error instead of
				// this refusal. Keep the decision on the request's guard.
				g.refusal.Store(&err)
				return err
			}
			return nil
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

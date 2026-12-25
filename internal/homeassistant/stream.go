package homeassistant

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

var (
	ErrStreamRunning = errors.New("HA stream already running")
	ErrHeartbeat     = errors.New("HA heartbeat failed")
)

// StreamUpdate is one atomic change. Remap Devices in order using Snapshot.
// On loss, Snapshot is empty and Devices lists all bindings. A connection
// attempt that never became current reports a fault with no devices.
type StreamUpdate struct {
	At       time.Time
	Snapshot Snapshot
	Devices  []string
	Fault    error
}

type stream struct {
	running       atomic.Bool
	connected     atomic.Bool
	authenticated atomic.Bool
	generation    int64
	dispatch      sync.RWMutex
	latest        atomic.Pointer[liveSnapshot]
	thermostats   map[string]*thermostatState
	unitCheck     atomic.Uint64 // issue order of concurrent /api/config requests
	unitApplied   uint64        // newest successful check, protected by dispatch
	unitGen       int64         // subscription generation for unit, protected by dispatch
	unit          string        // HA installation temperature unit for unitGen, protected by dispatch
}

// Order every publication and invalidation against the first HTTP write.
// Snapshot readers remain independent of requests in flight.
func (s *stream) publish(next *liveSnapshot) {
	s.dispatch.Lock()
	defer s.dispatch.Unlock()
	if next == nil || next.generation != s.unitGen {
		s.unitGen = 0
		s.unit = ""
	}
	for entity, ts := range s.thermostats {
		ts.onPublish(entity, next)
	}
	s.latest.Store(next)
}

// DispatchBarrier waits for any in-flight pre-write guard holding
// stream.dispatch.RLock() to finish before returning.
func (c *Client) DispatchBarrier() {
	c.stream.dispatch.Lock()
	//lint:ignore SA2001 Intentional RWMutex write-lock barrier waiting for active pre-write readers.
	c.stream.dispatch.Unlock() //nolint:staticcheck,gocritic // Intentional empty critical section acting as an RWMutex barrier.
}

type liveSnapshot struct {
	Snapshot
	done <-chan struct{}
}

// StreamStatus distinguishes a connected WebSocket from a current snapshot.
// Authentication evidence survives a transient disconnect.
func (c *Client) StreamStatus() (connected bool, credential string) {
	connected = c.stream.connected.Load()
	switch {
	case c.isRejected():
		return connected, "rejected"
	case c.stream.authenticated.Load():
		return connected, "accepted"
	default:
		return connected, "unknown"
	}
}

// Snapshot returns the latest complete event, or the zero value until
// subscribed and whenever the stream loses synchronization.
func (c *Client) Snapshot() Snapshot {
	if latest := c.live(); latest != nil {
		return latest.Snapshot
	}
	return Snapshot{}
}

// LiveSnapshot returns the latest complete event together with the HA
// installation temperature unit verified for its subscription generation, or
// empty when unverified. Returns the zero Snapshot and empty unit when no
// snapshot is current.
func (c *Client) LiveSnapshot() (Snapshot, string) {
	c.stream.dispatch.RLock()
	defer c.stream.dispatch.RUnlock()
	live := c.live()
	if live == nil {
		return Snapshot{}, ""
	}
	if c.stream.unitGen != live.generation {
		return live.Snapshot, ""
	}
	return live.Snapshot, c.stream.unit
}

func (c *Client) live() *liveSnapshot {
	latest := c.stream.latest.Load()
	if latest == nil || c.isRejected() {
		return nil
	}
	// Cancellation and heartbeat expiry invalidate the observation even
	// while an observer is still processing the last published update.
	select {
	case <-latest.done:
		return nil
	default:
		return latest
	}
}

// Current checks a retained observation before using it as live evidence.
// It compares the subscription generation and the entity's monotonic control
// revision, so attributes planning never reads (room readings, hvac_action)
// and unrelated entities leave the plan current, while any change to a
// thermostat.ControlAttribute or the state (including ABA returns), or a
// reconnect, invalidates it.
func (c *Client) Current(s Snapshot, entity string) bool {
	if s.generation == 0 || s.entities[entity] == nil {
		return false
	}
	live := c.live()
	if live == nil || live.generation != s.generation || live.entities[entity] == nil {
		return false
	}
	return live.revs[entity] == s.revs[entity]
}

type streamTiming struct {
	setup, interval, timeout time.Duration
	retry                    func(time.Duration) time.Duration
}

// RunStream owns the client's one subscription until cancellation or
// explicit authentication rejection. ErrUnauthorized is terminal for this
// client. Create a new client after credential replacement or operator restart.
// The optional observer runs in event order, outside any lock. It must
// return promptly and leave network delivery to a separate worker.
func (c *Client) RunStream(ctx context.Context, observe func(StreamUpdate)) error {
	return c.runStream(ctx, observe, streamTiming{
		setup: 5 * time.Second, interval: 5 * time.Second, timeout: 3 * time.Second,
		retry: retryDelay,
	})
}

// Base delays are 1, 2, 4 and 8 seconds. Keep jitter at the cap, too.
func retryDelay(base time.Duration) time.Duration {
	return base + rand.N(base/4) //nolint:gosec // Non-cryptographic jitter for reconnect backoff.
}

func (c *Client) runStream(ctx context.Context, observe func(StreamUpdate), timing streamTiming) error {
	s := c.stream
	if !s.running.CompareAndSwap(false, true) {
		return ErrStreamRunning
	}
	defer s.running.Store(false)
	sessionCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-c.rejected.done:
			stop()
		case <-sessionCtx.Done():
		}
	}()
	base := time.Second
	for ctx.Err() == nil {
		if c.isRejected() {
			return ErrUnauthorized
		}
		s.generation++
		live, err := c.session(sessionCtx, s.generation, observe, timing)
		if errors.Is(err, ErrUnauthorized) {
			c.reject()
		}
		if c.isRejected() {
			err = ErrUnauthorized
		}
		if ctx.Err() != nil {
			break
		}
		update := StreamUpdate{At: time.Now(), Fault: err}
		if live {
			base = time.Second
			for _, d := range c.registry.Devices() {
				update.Devices = append(update.Devices, d.ID())
			}
		}
		if observe != nil {
			observe(update)
		}
		if c.isRejected() {
			return ErrUnauthorized
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.rejected.done:
			return ErrUnauthorized
		case <-time.After(timing.retry(base)):
		}
		base = min(2*base, 8*time.Second)
	}
	return ctx.Err()
}

// Each session has a single reader and publisher. Invalidate before closing
// the socket and join the heartbeat before another generation can start.
func (c *Client) session(parent context.Context, id int64, observe func(StreamUpdate), timing streamTiming) (bool, error) {
	setup, finish := context.WithTimeout(parent, timing.setup)
	defer finish()
	conn, err := c.dial(setup)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.CloseNow() }()
	c.stream.connected.Store(true)
	defer c.stream.connected.Store(false)
	event, err := c.subscribe(setup, conn, id)
	if err != nil {
		return false, err
	}
	finish()

	ctx, stop := context.WithCancelCause(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		heartbeat(ctx, stop, conn, timing)
	}()
	defer func() {
		// Invalidate readers before waiting for an in-flight HTTP write.
		stop(nil)
		c.stream.publish(nil)
		<-done
	}()
	var previous *Snapshot
	for {
		next, devices, err := apply(c.registry, previous, id, event)
		if err != nil {
			return previous != nil, err
		}
		if ctx.Err() != nil {
			return previous != nil, context.Cause(ctx)
		}
		if next != previous {
			c.stream.publish(&liveSnapshot{*next, ctx.Done()})
			previous = next
			if observe != nil {
				observe(StreamUpdate{At: time.Now(), Snapshot: *next, Devices: devices})
			}
		}
		msg, err := receive(ctx, conn)
		if err != nil {
			return true, err
		}
		if msg.Type != "event" || msg.ID != id {
			return true, ErrResponse
		}
		event = msg.Event
	}
}

func heartbeat(ctx context.Context, stop context.CancelCauseFunc, conn *websocket.Conn, timing streamTiming) {
	ticker := time.NewTicker(timing.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ping, cancel := context.WithTimeout(ctx, timing.timeout)
			err := conn.Ping(ping)
			cancel()
			if err != nil {
				stop(ErrHeartbeat)
				return
			}
		}
	}
}

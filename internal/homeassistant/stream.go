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
	running atomic.Bool
	// The single RunStream loop owns rejection and generation.
	rejected   bool
	generation int64
	dispatch   sync.RWMutex
	latest     atomic.Pointer[liveSnapshot]
	targets    targetTracker
	approvals  map[string]*approvalSlot
}

// Order every publication and invalidation against the first HTTP write.
// Snapshot readers remain independent of requests in flight.
func (s *stream) publish(next *liveSnapshot) {
	s.dispatch.Lock()
	if next != nil {
		next.replaced = make(chan struct{})
		// Record even a short-lived restriction before another event can
		// replace it or the next service call can reach the wire.
		if old := s.latest.Load(); old != nil && old.generation == next.generation {
			for id, slot := range s.approvals {
				if e := next.entities[id]; e != nil && e != old.entities[id] {
					slot.retainHardware(next.generation, celsiusView(e))
				}
			}
		}
	}
	s.targets.Lock()
	s.targets.observe(next)
	old := s.latest.Swap(next)
	s.targets.Unlock()
	if old != nil {
		close(old.replaced)
	}
	s.dispatch.Unlock()
}

type liveSnapshot struct {
	Snapshot
	done     <-chan struct{}
	replaced chan struct{}
}

// Snapshot returns the latest complete event, or the zero value until
// subscribed and whenever the stream loses synchronization.
func (c *Client) Snapshot() Snapshot {
	if latest := c.live(); latest != nil {
		return latest.Snapshot
	}
	return Snapshot{}
}

func (c *Client) live() *liveSnapshot {
	latest := c.stream.latest.Load()
	if latest == nil {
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
// Unrelated changes leave the entity current. Even an identical value on a
// new subscription has a different identity.
func (c *Client) Current(s Snapshot, entity string) bool {
	e := s.entities[entity]
	return e != nil && c.Snapshot().entities[entity] == e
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
func retryDelay(base time.Duration) time.Duration { return base + rand.N(base/4) }

func (c *Client) runStream(ctx context.Context, observe func(StreamUpdate), timing streamTiming) error {
	s := c.stream
	if !s.running.CompareAndSwap(false, true) {
		return ErrStreamRunning
	}
	defer s.running.Store(false)
	if s.rejected {
		return ErrUnauthorized
	}
	base := time.Second
	for ctx.Err() == nil {
		s.generation++
		live, err := c.session(ctx, s.generation, observe, timing)
		// A rejected credential cannot change on this immutable client.
		// Retrying it can count toward HA's IP ban threshold.
		if err == ErrUnauthorized {
			s.rejected = true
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
		if s.rejected {
			return ErrUnauthorized
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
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
	defer conn.CloseNow()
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
			c.stream.publish(&liveSnapshot{Snapshot: *next, done: ctx.Done()})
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

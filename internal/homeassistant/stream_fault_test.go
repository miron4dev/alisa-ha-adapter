package homeassistant

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestStreamRequiresAuthChallenge(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	closed := make(chan struct{})
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		defer close(closed)
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error("upgrade failed")
			return
		}
		defer conn.CloseNow()
		// An out-of-order success must not elicit a credential or subscription.
		if conn.Write(ctx, websocket.MessageText, []byte(`{"type":"auth_ok"}`)) != nil {
			t.Error("could not send unexpected prompt")
		}
		if _, _, err := conn.Read(ctx); err == nil || ctx.Err() != nil {
			t.Error("expected immediate close without a message")
		}
	})
	timing := streamTiming{setup: time.Second}
	if live, err := c.session(ctx, 1, nil, timing); live || !errors.Is(err, ErrResponse) {
		t.Fatalf("unexpected prompt: live=%v err=%v", live, err)
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("server did not observe close")
	}
}

func TestStreamFaults(t *testing.T) {
	initialFrame := simulator.ThermostatSnapshot(heater, 21)
	wrongID := initialFrame
	wrongID.ID = 9
	script := func(frames ...simulator.Frame) simulator.Session { return simulator.Session{Frames: frames} }
	// Even a complete JSON prefix is invalid if the final continuation
	// never arrives. Interrupt sends the first half plus padding.
	prefix := `{"type":"event","id":1,"event":{"a":{}}}`
	interrupted := simulator.Frame{Raw: prefix + strings.Repeat(" ", len(prefix)), Interrupt: true}
	for _, tc := range []struct {
		name    string
		session simulator.Session
		want    error
		live    bool
	}{
		{"HTTP authentication", simulator.Session{Status: http.StatusUnauthorized}, ErrUnauthorized, false},
		{"bad credential", simulator.Session{RejectAuth: true}, ErrUnauthorized, false},
		{"refused", simulator.Session{RejectSubscription: true}, ErrSubscription, false},
		{"wrong result ID", simulator.Session{ResultID: 2, Frames: []simulator.Frame{initialFrame}}, ErrResponse, false},
		{"no result", simulator.Session{OmitResult: true, Frames: []simulator.Frame{initialFrame}}, context.DeadlineExceeded, false},
		{"no snapshot", script(), context.DeadlineExceeded, false},
		{"wrong initial ID", script(wrongID), ErrResponse, false},
		{"wrong event ID", script(initialFrame, wrongID), ErrResponse, true},
		{"partial initial", script(simulator.Frame{Event: json.RawMessage(`{"c":{}}`)}), ErrResponse, false},
		{"non-final initial", script(interrupted), ErrTransport, false},
		{"duplicate result", script(simulator.Frame{Raw: `{"type":"result","id":1,"success":true}`}), ErrResponse, false},
		{"bad patch", script(initialFrame, simulator.Frame{Event: json.RawMessage(`{"c":{"climate.heater":{"+":{"a":[]}}}}`)}), ErrResponse, true},
		{"duplicate key", script(initialFrame, simulator.Frame{Raw: `{"type":"event","id":1,"id":1,"event":{"a":{}}}`}), ErrResponse, true},
		{"bad JSON", script(initialFrame, simulator.Frame{Raw: "private-body-marker"}), ErrResponse, true},
		{"oversize", script(simulator.Frame{Raw: prefix + strings.Repeat(" ", maxResponse+1-len(prefix))}), ErrTooLarge, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := streamClient(t, tc.session)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			timing := streamTiming{setup: 2 * time.Second, interval: time.Second, timeout: time.Second, retry: retryDelay}
			if errors.Is(tc.want, context.DeadlineExceeded) {
				timing.setup = 300 * time.Millisecond
			}
			live := 0
			var fault error
			err := c.runStream(ctx, func(u StreamUpdate) {
				if u.Fault == nil {
					live++
					if !tc.live || live > 1 {
						t.Fatal("published incomplete or invalid data")
					}
					return
				}
				fault = u.Fault
				if u.Snapshot.Generation() != 0 || c.Snapshot().Generation() != 0 || (len(u.Devices) > 0) != tc.live {
					t.Fatal("bad invalidation")
				}
				cancel()
			}, timing)
			wantExit := context.Canceled
			if errors.Is(tc.want, ErrUnauthorized) {
				wantExit = ErrUnauthorized
			}
			if !errors.Is(err, wantExit) || !errors.Is(fault, tc.want) || (live == 1) != tc.live {
				t.Fatalf("run=%v, fault=%v, snapshots=%d", err, fault, live)
			}
			journal := s.Journal()
			if len(journal) != 1 || journal[0].Unexpected {
				t.Fatal("unexpected network activity")
			}
			if tc.session.RejectAuth && (journal[0].Authorized || journal[0].ID != 0) {
				t.Fatal("subscription attempted after auth failure")
			}
		})
	}
}

func TestStreamLossDuringDispatch(t *testing.T) {
	c, server := streamClient(t, simulator.Session{Frames: []simulator.Frame{simulator.ThermostatSnapshot(heater, 21)}})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ready := make(chan Snapshot, 1)
	done := make(chan error, 1)
	go func() {
		timing := streamTiming{setup: time.Second, interval: time.Minute, timeout: time.Second}
		_, err := c.session(ctx, 1, func(u StreamUpdate) { ready <- u.Snapshot }, timing)
		done <- err
	}()

	var basis Snapshot
	select {
	case basis = <-ready:
	case err := <-done:
		t.Fatalf("session ended before the initial snapshot: %v", err)
	case <-ctx.Done():
		t.Fatal("no initial snapshot")
	}
	if !c.Current(basis, heater) {
		t.Fatal("expected current thermostat")
	}

	// Hold the same read lock as the pre-wire check inside serviceConn.Write.
	// A pending exclusive lock confirms the reader has detected the disconnect.
	lock := &c.stream.dispatch
	lock.RLock()
	server.Reset(nil)
	for lock.TryRLock() {
		lock.RUnlock()
		if ctx.Err() != nil {
			lock.RUnlock()
			t.Fatal("session did not reach invalidation")
		}
		time.Sleep(time.Millisecond)
	}
	if c.Current(basis, heater) || c.Snapshot().Generation() != 0 {
		t.Error("disconnected snapshot remained readable during dispatch")
	}
	lock.RUnlock()
	select {
	case err := <-done:
		if !errors.Is(err, ErrTransport) || c.stream.latest.Load() != nil {
			t.Fatalf("unexpected session cleanup: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("session failed to exit after dispatch")
	}
}

func TestStreamSlowUnauthorizedUpgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var attempts atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		if n == 1 {
			w.(http.Flusher).Flush()
			// The status is final, but the diagnostic body never finishes.
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
		}
	})
	timing := streamTiming{setup: 300 * time.Millisecond, retry: func(time.Duration) time.Duration { return 0 }}
	var faults []error
	err := c.runStream(ctx, func(u StreamUpdate) { faults = append(faults, u.Fault) }, timing)
	if !errors.Is(err, ErrUnauthorized) || len(faults) != 1 || !errors.Is(faults[0], ErrUnauthorized) || attempts.Load() != 1 {
		t.Fatalf("run returned %v, faults %v, attempts %d", err, faults, attempts.Load())
	}
	if err := c.RunStream(ctx, nil); !errors.Is(err, ErrUnauthorized) || attempts.Load() != 1 {
		t.Fatal("the rejected client retried on restart")
	}
}

func TestStreamSuspendsRejectedCredential(t *testing.T) {
	for name, rejected := range map[string]simulator.Session{
		"upgrade":      {Status: http.StatusUnauthorized},
		"auth_invalid": {RejectAuth: true},
	} {
		t.Run(name, func(t *testing.T) {
			healthy := simulator.Session{Frames: []simulator.Frame{simulator.ThermostatSnapshot(heater, 21)}}
			c, s := streamClient(t, rejected, healthy)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var faults int
			timing := streamTiming{
				setup: time.Second, interval: time.Second, timeout: time.Second,
				retry: func(time.Duration) time.Duration {
					t.Fatal("scheduled a retry with a rejected credential")
					return 0
				},
			}
			err := c.runStream(ctx, func(u StreamUpdate) {
				if !errors.Is(u.Fault, ErrUnauthorized) || u.Snapshot.Generation() != 0 {
					t.Fatal("expected an offline credential fault")
				}
				faults++
			}, timing)
			if !errors.Is(err, ErrUnauthorized) || faults != 1 {
				t.Fatalf("run returned %v with %d credential faults", err, faults)
			}
			if err := c.RunStream(ctx, nil); !errors.Is(err, ErrUnauthorized) || len(s.Journal()) != 1 {
				t.Fatal("restarting the same client retried rejected authentication")
			}
			if _, err := c.TemperatureUnit(ctx); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("REST retried after WebSocket credential rejection")
			}
			// A new client created by an explicit operator restart may reconnect.
			fresh, err := New(config.HomeAssistant{
				URL: c.origin, Token: token, Roots: c.http.Transport.(*http.Transport).TLSClientConfig.RootCAs,
			}, c.registry)
			if err != nil {
				t.Fatal(err)
			}
			err = fresh.RunStream(ctx, func(u StreamUpdate) {
				if u.Fault != nil || !fresh.Current(u.Snapshot, heater) {
					t.Fatal("failed to restore service after restart")
				}
				cancel()
			})
			if !errors.Is(err, context.Canceled) || len(s.Journal()) != 2 {
				t.Fatalf("restart returned %v, attempts %d", err, len(s.Journal()))
			}
		})
	}
}

func TestStreamHeartbeatAndBackoff(t *testing.T) {
	// Repeated failures must back off. A successful subscription resets
	// the delay, even if a subsequent missing pong forces a new session.
	bad := simulator.Session{Status: http.StatusServiceUnavailable}
	frame := simulator.Frame{Event: json.RawMessage(initial)}
	var script []simulator.Session
	for range 5 {
		script = append(script, bad)
	}
	script = append(script,
		simulator.Session{StallHeartbeat: true, Frames: []simulator.Frame{frame}},
		simulator.Session{Frames: []simulator.Frame{frame}},
	)
	c, s := streamClient(t, script...)
	room, _ := c.registry.Lookup("room")
	tracker, err := climate.NewTracker(room)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var delays []time.Duration
	timing := streamTiming{
		setup: time.Second, interval: 25 * time.Millisecond, timeout: 250 * time.Millisecond,
		retry: func(base time.Duration) time.Duration {
			delays = append(delays, base)
			d := retryDelay(base)
			if d < base || d > 10*time.Second {
				t.Errorf("unbounded backoff: %v", d)
			}
			return 0
		},
	}
	var old Snapshot
	var transitions []climate.Status
	done := make(chan error, 1)
	go func() {
		done <- c.runStream(ctx, func(u StreamUpdate) {
			if len(u.Devices) == 0 {
				if !errors.Is(u.Fault, ErrStatus) {
					t.Errorf("wrong fault: %v", u.Fault)
				}
				return
			}
			if old.Generation() == 0 {
				old = u.Snapshot
			} else if c.Current(old, heater) {
				t.Error("old generation reused despite disconnect")
			}
			if u.Snapshot.Generation() == 0 && !errors.Is(u.Fault, ErrHeartbeat) {
				t.Errorf("expected heartbeat failure: %v", u.Fault)
			}
			change := tracker.Update(u.Snapshot.Climate("°C"))
			transitions = append(transitions, change.Status)
			if change.Status == climate.Online && len(change.Measurements) != 1 {
				t.Error("missing recovered value")
			}
		}, timing)
	}()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-poll.C:
			journal := s.Journal()
			if len(journal) == 7 && journal[6].Pings >= 2 {
				poll.Stop()
				if journal[5].Pings != 1 || c.Snapshot().Generation() != 7 {
					t.Error("incorrect heartbeat recovery")
				}
				cancel()
			}
		case err := <-done:
			if !errors.Is(err, context.Canceled) || !slices.Equal(transitions, []climate.Status{climate.Online, climate.Offline, climate.Online}) {
				t.Fatalf("stream: %v, transitions: %v", err, transitions)
			}
			if !slices.Equal(delays, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second, time.Second}) {
				t.Fatalf("wrong backoff: %v", delays)
			}
			return
		}
	}
}

func TestStreamIncompleteMessageWithHealthyPongs(t *testing.T) {
	t.Parallel()
	// Leave the connection idle longer than the message deadline before
	// starting the incomplete update. Only the latter should time out.
	const idle = messageTimeout + 500*time.Millisecond
	stalled := simulator.ThermostatSnapshot(heater, 23)
	stalled.Delay, stalled.Stall = idle, true
	c, s := streamClient(t,
		simulator.Session{Frames: []simulator.Frame{simulator.ThermostatSnapshot(heater, 21), stalled}},
		simulator.Session{Frames: []simulator.Frame{simulator.ThermostatSnapshot(heater, 19)}},
	)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	timing := streamTiming{setup: time.Second, interval: 100 * time.Millisecond, timeout: time.Second, retry: func(time.Duration) time.Duration { return 0 }}
	var events []StreamUpdate
	err := c.runStream(ctx, func(u StreamUpdate) {
		events = append(events, u)
		if u.Fault != nil && c.Snapshot().Generation() != 0 {
			t.Fatal("stale snapshot after message timeout")
		}
		if len(events) == 3 {
			cancel()
		}
	}, timing)
	if !errors.Is(err, context.Canceled) || len(events) != 3 {
		t.Fatalf("stream returned %v after %d events, journal %+v", err, len(events), s.Journal())
	}
	lost := events[1]
	elapsed := lost.At.Sub(events[0].At)
	if !errors.Is(lost.Fault, ErrMessageTimeout) || elapsed < idle+messageTimeout-200*time.Millisecond || elapsed > idle+messageTimeout+time.Second || len(lost.Devices) == 0 {
		t.Fatalf("unexpected disconnect after %v: %v", lost.At.Sub(events[0].At), lost.Fault)
	}
	journal := s.Journal()
	if len(journal) != 2 || journal[0].Pings < 50 {
		t.Fatalf("expected heartbeats during incomplete message: %+v", journal)
	}
	e, ok := events[2].Snapshot.Entity(heater)
	if !ok || string(e.Attributes["temperature"]) != "19" || events[2].Snapshot.Generation() != 2 {
		t.Fatal("missing replacement snapshot")
	}
}

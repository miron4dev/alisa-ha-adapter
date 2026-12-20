package homeassistant

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func streamClient(t *testing.T, sessions ...simulator.Session) (*Client, *simulator.Server) {
	t.Helper()
	s := simulator.New(token, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected REST call") }))
	s.Reset(sessions)
	server := httptest.NewTLSServer(s)
	t.Cleanup(server.Close)
	t.Cleanup(func() { s.Reset(nil) })
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := New(config.HomeAssistant{URL: server.URL, Token: token, Roots: roots}, bindings(t))
	if err != nil {
		t.Fatal(err)
	}
	return client, s
}

func TestStreamChanges(t *testing.T) {
	c, s := streamClient(t, simulator.Session{Frames: simulator.EntityChanges(heater)})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var updates []StreamUpdate
	err := c.RunStream(ctx, func(u StreamUpdate) {
		if u.Fault != nil || u.At.IsZero() || u.Snapshot.Generation() != 1 {
			t.Fatalf("unexpected stream update: %v", u.Fault)
		}
		if len(updates) == 0 {
			if err := c.RunStream(ctx, nil); !errors.Is(err, ErrStreamRunning) {
				t.Fatalf("second stream: %v", err)
			}
			if !slices.Equal(u.Devices, []string{"room", "heater"}) {
				t.Fatal(u.Devices)
			}
		} else if !slices.Equal(u.Devices, []string{"heater"}) {
			t.Fatal(u.Devices)
		}
		if _, ok := u.Snapshot.Entity("light.unrelated"); ok {
			t.Fatal("unconfigured entity retained")
		}
		if _, ok := u.Snapshot.Entity(heater); ok != c.Current(u.Snapshot, heater) {
			t.Fatal("inconsistent current entity")
		}
		if len(updates) > 0 && c.Current(updates[0].Snapshot, heater) {
			t.Fatal("previous entity still current")
		}
		updates = append(updates, u)
		if len(updates) == 5 {
			cancel()
			if c.Snapshot().Generation() != 0 || c.Current(u.Snapshot, heater) {
				t.Fatal("canceled stream still current during observer")
			}
		}
	})
	if !errors.Is(err, context.Canceled) || len(updates) != 5 || c.Snapshot().Generation() != 0 {
		t.Fatal(err, len(updates))
	}
	for i, want := range []string{"21", "22", "22", "", "20"} {
		e, ok := updates[i].Snapshot.Entity(heater)
		if ok != (want != "") || string(e.Attributes["temperature"]) != want {
			t.Fatalf("event %d: unexpected target", i)
		}
		if ok && (string(e.Attributes["target_temp_step"]) != "0.5" || (e.State == "off") != (i == 2) || (e.Attributes["current_temperature"] != nil) != (i == 1)) {
			t.Errorf("wrong merge for event %d", i)
		}
	}
	journal := s.Journal()
	if len(journal) != 1 || journal[0].Unexpected || !journal[0].Authorized || journal[0].ID != 1 || !slices.Equal(journal[0].Entities, []string{backup, heater, sensor}) {
		t.Fatalf("bad subscription: %+v", journal)
	}
}

func TestStreamRecovery(t *testing.T) {
	script := simulator.Recovery(heater)
	script[0].Frames[0].Event = json.RawMessage(initial)
	c, s := streamClient(t, script...)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var updates []StreamUpdate
	err := c.RunStream(ctx, func(u StreamUpdate) {
		if connected, credential := c.StreamStatus(); connected != (u.Fault == nil) || credential != "accepted" {
			t.Fatal("wrong connection or credential status")
		}
		updates = append(updates, u)
		if len(updates) > 1 && c.Current(updates[0].Snapshot, heater) {
			t.Fatal("disconnected observation still current")
		}
		if u.Fault != nil && c.Snapshot().Climate("°C") != nil {
			t.Fatal("stale snapshot during outage")
		}
		if len(updates) == 4 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || len(updates) != 4 {
		t.Fatal(err, len(updates))
	}
	for i, want := range []error{nil, ErrTransport, ErrStatus, nil} {
		if !errors.Is(updates[i].Fault, want) {
			t.Fatalf("unexpected outcome at %d: %v", i, updates[i].Fault)
		}
	}
	if !slices.Equal(updates[1].Devices, []string{"room", "heater"}) || len(updates[2].Devices) != 0 {
		t.Fatal("wrong number of offline transitions")
	}
	last := updates[3].Snapshot
	got, _ := last.Entity(heater)
	if _, ok := last.Entity(sensor); ok || last.Generation() != 3 || string(got.Attributes["temperature"]) != "19" {
		t.Fatal("expected a fresh snapshot")
	}
	records := s.Journal()
	if len(records) != 3 || records[0].ID != 1 || records[2].ID != 3 || !slices.Equal(records[0].Entities, records[2].Entities) {
		t.Fatal("wrong resubscription")
	}
	for i := range 2 {
		d := records[i+1].At.Sub(records[i].At)
		if d < time.Duration(i+1)*time.Second || d > 10*time.Second {
			t.Fatalf("retry interval %v", d)
		}
	}
	if elapsed := updates[3].At.Sub(updates[1].At); elapsed >= 30*time.Second {
		t.Fatal("slow recovery")
	} else {
		t.Logf("recovered in %v including outage", elapsed)
	}
}

func TestStreamRejectsStalePlans(t *testing.T) {
	// The simulator fails the test on any REST request.
	first := simulator.ThermostatSnapshot(heater, 19)
	c, _ := streamClient(t,
		simulator.Session{Frames: []simulator.Frame{
			first,
			{Event: json.RawMessage(`{"a":{"sensor.room":{"s":"20"}}}`)},
			{Event: json.RawMessage(`{"c":{"climate.heater":{"+":{"a":{"temperature":22}}}}}`)},
			{Raw: "{"},
		}},
		simulator.Session{Frames: []simulator.Frame{first}},
	)
	d, _ := c.registry.Lookup("heater")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	timing := streamTiming{time.Second, time.Second, time.Second, func(time.Duration) time.Duration { return 0 }}
	var basis Snapshot
	var plan thermostat.Plan
	count := 0
	err := c.runStream(ctx, func(u StreamUpdate) {
		count++
		switch count {
		case 1:
			basis = u.Snapshot
			e, _ := basis.Entity(heater)
			var err error
			plan, err = thermostat.Prepare(d, thermostat.Approval{}, thermostat.Snapshot{
				Current: c.Current(basis, heater), Confirmed: true, Unit: "°C", State: e.State, Attributes: e.Attributes,
			}, thermostat.Request{Capability: "devices.capabilities.range", Instance: "temperature", Value: []byte("2"), Relative: []byte("true")})
			if err != nil || plan.Write == nil || plan.Target != "21" {
				t.Fatal("failed to prepare relative change", err)
			}
			return
		case 2:
			if !c.Current(basis, heater) {
				t.Fatal("unrelated update invalidated thermostat")
			}
			return
		case 3:
			if u.Fault != nil || u.Snapshot.Generation() != 1 {
				t.Fatal("expected changed target")
			}
		case 4:
			if !errors.Is(u.Fault, ErrResponse) || c.Snapshot().Generation() != 0 {
				t.Fatal("expected disconnect")
			}
		case 5:
			if u.Snapshot.Generation() != 2 || !c.Current(u.Snapshot, heater) {
				t.Fatal("expected restored connection")
			}
			defer cancel()
		}
		if _, err := c.setTemperature(ctx, "heater", plan, basis, allowWrite, nil); !errors.Is(err, thermostat.ErrUnavailable) {
			t.Fatalf("stale dispatch at %d: %v", count, err)
		}
	}, timing)
	if !errors.Is(err, context.Canceled) || count != 5 {
		t.Fatal(err, count)
	}
}

func TestStreamConcurrentReaders(t *testing.T) {
	frames := []simulator.Frame{{Event: json.RawMessage(`{"a":{"sensor.room":{"s":"0"},"climate.heater":{"s":"heat","a":{"temperature":0}}}}`)}}
	for i := 1; i <= 100; i++ {
		data := fmt.Sprintf(`{"c":{"sensor.room":{"+":{"s":"%d"}},"climate.heater":{"+":{"a":{"temperature":%d}}}}}`, i, i)
		frames = append(frames, simulator.Frame{Event: json.RawMessage(data)})
	}
	c, _ := streamClient(t, simulator.Session{Frames: frames})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var readers sync.WaitGroup
	ready := make(chan struct{}, 4)
	for range cap(ready) {
		readers.Go(func() {
			started := false
			for ctx.Err() == nil {
				runtime.Gosched()
				view := c.Snapshot().Climate("°C")
				if view == nil {
					continue
				}
				target := view.Entities[heater].Attributes["temperature"]
				if len(target) == 0 || view.Entities[sensor].State != string(target) {
					t.Error("torn event or shared mutable data")
					cancel()
					return
				}
				target[0] = 'x'
				if !started {
					ready <- struct{}{}
					started = true
				}
			}
		})
	}
	seen := 0
	err := c.RunStream(ctx, func(u StreamUpdate) {
		if u.Fault != nil {
			t.Errorf("stream failed: %v", u.Fault)
			cancel()
			return
		}
		if seen == 0 {
			for range cap(ready) {
				select {
				case <-ready:
				case <-ctx.Done():
					return
				}
			}
		}
		seen++
		if seen == len(frames) {
			cancel()
		}
	})
	cancel()
	readers.Wait()
	if !errors.Is(err, context.Canceled) || seen != len(frames) {
		t.Fatal(err, seen)
	}
}

func TestStreamEventBeforeResult(t *testing.T) {
	frames := []simulator.Frame{{Event: json.RawMessage(`{"a":{"sensor.room":{"s":"20.4"},"climate.heater":{"s":"heat","a":{"temperature":21}}}}`)}}
	c, _ := streamClient(t, simulator.Session{EventBeforeResult: true, Frames: frames})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	seen := 0
	err := c.RunStream(ctx, func(u StreamUpdate) {
		if u.Fault != nil {
			t.Errorf("stream failed: %v", u.Fault)
			cancel()
			return
		}
		seen++
		if e, ok := u.Snapshot.Entity(heater); !ok || e.State != "heat" {
			t.Errorf("missing initial heater state: %+v %v", e, ok)
		}
		cancel()
	})
	if !errors.Is(err, context.Canceled) || seen != 1 {
		t.Fatalf("err=%v seen=%d", err, seen)
	}
}

func TestLiveSnapshotUnitLifecycle(t *testing.T) {
	unitCh := make(chan string, 2)
	unitCh <- "°C"
	unitCh <- "°F"
	sim := simulator.New("ha-token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/config" {
			t.Errorf("unexpected REST path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{"unit_system":{"temperature":%q}}`, <-unitCh)
	}))
	drop1 := make(chan struct{})
	sim.Reset([]simulator.Session{
		{Frames: []simulator.Frame{simulator.ThermostatSnapshot(heater, 21)}, Close: drop1},
		{Frames: []simulator.Frame{simulator.ThermostatSnapshot(heater, 22)}},
	})
	server := httptest.NewTLSServer(sim)
	t.Cleanup(server.Close)
	t.Cleanup(func() { sim.Reset(nil) })

	reg, err := device.Compile([]config.Device{
		{ID: "heater", Type: config.Thermostat, Name: "Heater", Room: "Room", Entity: heater, Min: "16", Max: "24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ha := config.HomeAssistant{URL: server.URL, Token: "ha-token", Roots: x509.NewCertPool()}
	ha.Roots.AddCert(server.Certificate())
	c, err := New(ha, reg)
	if err != nil {
		t.Fatal(err)
	}
	if snap, unit := c.LiveSnapshot(); snap.Generation() != 0 || unit != "" {
		t.Fatalf("disconnected LiveSnapshot = (%d, %q), want (0, empty)", snap.Generation(), unit)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	updates := make(chan StreamUpdate, 4)
	done := make(chan error, 1)
	timing := streamTiming{time.Second, time.Second, time.Second, func(time.Duration) time.Duration { return 10 * time.Millisecond }}
	go func() {
		done <- c.runStream(ctx, func(u StreamUpdate) { updates <- u }, timing)
	}()

	u1 := <-updates
	if u1.Snapshot.Generation() != 1 {
		t.Fatalf("expected gen 1, got %d", u1.Snapshot.Generation())
	}
	// Before VerifySubscriptionUnit, LiveSnapshot reports gen 1 with empty unit.
	if snap, unit := c.LiveSnapshot(); snap.Generation() != 1 || unit != "" {
		t.Fatalf("before verify: LiveSnapshot = (%d, %q), want (1, empty)", snap.Generation(), unit)
	}
	if unit, err := c.VerifySubscriptionUnit(ctx, 1); err != nil || unit != "°C" {
		t.Fatalf("VerifySubscriptionUnit(1) = (%q, %v)", unit, err)
	}
	if snap, unit := c.LiveSnapshot(); snap.Generation() != 1 || unit != "°C" {
		t.Fatalf("after verify: LiveSnapshot = (%d, %q), want (1, °C)", snap.Generation(), unit)
	}

	// Disconnect clears both snapshot and verified unit; reconnect must not inherit gen 1's unit.
	close(drop1)
	uLoss := <-updates
	if uLoss.Snapshot.Generation() != 0 {
		t.Fatalf("expected disconnect update, got gen %d", uLoss.Snapshot.Generation())
	}
	u2 := <-updates
	if u2.Snapshot.Generation() != 2 {
		t.Fatalf("expected gen 2, got %d", u2.Snapshot.Generation())
	}
	if snap, unit := c.LiveSnapshot(); snap.Generation() != 2 || unit != "" {
		t.Fatalf("gen 2 before verify: LiveSnapshot = (%d, %q), want (2, empty)", snap.Generation(), unit)
	}
	if unit, err := c.VerifySubscriptionUnit(ctx, 2); err != nil || unit != "°F" {
		t.Fatalf("VerifySubscriptionUnit(2) = (%q, %v)", unit, err)
	}
	if snap, unit := c.LiveSnapshot(); snap.Generation() != 2 || unit != "°F" {
		t.Fatalf("gen 2 after verify: LiveSnapshot = (%d, %q), want (2, °F)", snap.Generation(), unit)
	}
	cancel()
	<-done
}

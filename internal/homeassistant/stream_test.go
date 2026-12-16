package homeassistant

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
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
			if err := c.RunStream(ctx, nil); err != ErrStreamRunning {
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
		}
	})
	if err != context.Canceled || len(updates) != 5 || c.Snapshot().Generation() != 0 {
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
	if err != context.Canceled || len(updates) != 4 {
		t.Fatal(err, len(updates))
	}
	for i, want := range []error{nil, ErrTransport, ErrStatus, nil} {
		if updates[i].Fault != want {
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

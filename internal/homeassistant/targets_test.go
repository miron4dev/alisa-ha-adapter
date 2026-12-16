package homeassistant

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

func TestTargetHistory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		writes  []json.Number
		result  Confirmation
		reports []string
		want    []string // empty means the next relative plan must be blocked
	}{
		{"reversed", []json.Number{"20.5", "21.5"}, Readback,
			[]string{"21.50", "20.5", "22"}, []string{"22.5", "22.5", "23"}},
		{"repeated", []json.Number{"20.5", "21.5", "20.5"}, Uncertain,
			[]string{"20.50", "21.5", "2.05e1"}, []string{"", "", "21.5"}},
		{"ambiguous", []json.Number{"20.5", "21.5"}, Uncertain,
			[]string{"22", "20.5", "21.5"}, []string{"", "", "22.5"}},
		{"denied", []json.Number{"20.5", "21.5"}, Rejected,
			[]string{"20.5", "19"}, []string{"21.5", "20"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
			p, basis := planned(t, c)
			d, _ := c.registry.Lookup("heater")
			tracker := &c.stream.targets
			for i, target := range tc.writes {
				w, ok := tracker.begin(basis, heater, target)
				if !ok {
					t.Fatal("write refused")
				}
				if c.Thermostat(basis, heater, "°C").Confirmed {
					t.Fatal("relative planning permitted during dispatch")
				}
				outcome := ServiceChange
				if i == len(tc.writes)-1 {
					outcome = tc.result
				}
				tracker.finish(heater, w, outcome)
			}
			for i, target := range tc.reports {
				publishTarget(t, c, target)
				view := c.Thermostat(c.Snapshot(), heater, "°C")
				next, err := thermostat.Prepare(d, p.Approval, view, delta)
				if tc.want[i] == "" && err != thermostat.ErrUnconfirmed ||
					tc.want[i] != "" && (err != nil || string(next.Target) != tc.want[i]) {
					t.Fatalf("report %d: planned %q, %v", i, next.Target, err)
				}
			}
		})
	}
}

func TestPendingTargetsBoundAndReconnect(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	p, basis := planned(t, c)
	tracker := &c.stream.targets
	for range maxPendingTargets {
		w, ok := tracker.begin(basis, heater, p.Target)
		if !ok {
			t.Fatal("write refused before bound")
		}
		tracker.finish(heater, w, Uncertain)
	}
	if _, ok := tracker.begin(basis, heater, p.Target); ok {
		t.Fatal("evicted outstanding write")
	}
	publishTarget(t, c, "20.5")
	if c.Thermostat(c.Snapshot(), heater, "°C").Confirmed {
		t.Fatal("oldest report resolved the latest write")
	}
	w, ok := tracker.begin(c.Snapshot(), heater, "21.5")
	if !ok {
		t.Fatal("write refused after space became available")
	}
	next, _, err := apply(c.registry, nil, 2, []byte(initial))
	if err != nil {
		t.Fatal(err)
	}
	c.stream.publish(&liveSnapshot{Snapshot: *next})
	tracker.finish(heater, w, Uncertain)
	view := c.Thermostat(c.Snapshot(), heater, "°C")
	if !view.Confirmed || string(view.Attributes["temperature"]) != "21.00" {
		t.Fatal("previous generation altered the new snapshot")
	}
}

func TestPriorReportDuringDispatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		conflict bool
		want     targetReport
	}{
		{"prior report only", false, noReport},
		{"conflict then prior report", true, ambiguousReport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
			p, basis := planned(t, c)
			tracker := &c.stream.targets
			first, ok := tracker.begin(basis, heater, p.Target)
			if !ok {
				t.Fatal("first write rejected")
			}
			tracker.finish(heater, first, ServiceChange)
			active, ok := tracker.begin(basis, heater, "21.5")
			if !ok {
				t.Fatal("second write rejected")
			}
			if tc.conflict {
				publishTarget(t, c, "22")
			}
			publishTarget(t, c, "20.50")
			if active.report != tc.want {
				t.Fatalf("misattributed earlier report: %v", active.report)
			}
			tracker.finish(heater, active, Uncertain)
			if c.Thermostat(c.Snapshot(), heater, "°C").Confirmed {
				t.Fatal("previous report cleared uncertainty")
			}
		})
	}
}

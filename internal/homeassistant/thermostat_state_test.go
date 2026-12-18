package homeassistant

import (
	"encoding/json"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

func TestFinishWriteForcesAmbiguityOnConflictOrPriorRestAhead(t *testing.T) {
	limits := device.Limits{Min: "17", Max: "23", Step: "0.5"}
	plan := thermostat.Plan{Target: json.Number("20.5")}

	t.Run("ws_conflicted_blocks_rest_ahead", func(t *testing.T) {
		ts := newThermostatState(limits)
		ts.subGen = 1
		w := ts.beginWriteLocked(1, plan, "heat")
		w.wsStatus = wsConflicted

		ts.finishWriteLocked(w, OutcomeDone, confirmREST)
		if !ts.targetAmbiguous {
			t.Fatal("expected targetAmbiguous=true when wsConflicted arrived before finishWrite")
		}
		if ts.restAhead || ts.restTarget != "" {
			t.Fatalf("expected restAhead=false, got restAhead=%v restTarget=%q", ts.restAhead, ts.restTarget)
		}
	})

	t.Run("ws_revoked_blocks_rest_ahead", func(t *testing.T) {
		ts := newThermostatState(limits)
		ts.subGen = 1
		w := ts.beginWriteLocked(1, plan, "heat")
		w.wsRevoked = true

		ts.finishWriteLocked(w, OutcomeDone, confirmREST)
		if !ts.targetAmbiguous {
			t.Fatal("expected targetAmbiguous=true when wsRevoked arrived before finishWrite")
		}
		if ts.restAhead || ts.restTarget != "" {
			t.Fatalf("expected restAhead=false, got restAhead=%v restTarget=%q", ts.restAhead, ts.restTarget)
		}
	})

	t.Run("started_with_rest_ahead_persists_after_single_catch_up", func(t *testing.T) {
		ts := newThermostatState(limits)
		ts.subGen = 1
		ts.restAhead = true
		ts.restTarget = "20"
		w := ts.beginWriteLocked(1, plan, "heat")
		// Simulate one catch-up echo consuming hadRestAhead while keeping startedWithRestAhead.
		w.hadRestAhead = false

		ts.finishWriteLocked(w, OutcomeDone, confirmREST)
		if !ts.targetAmbiguous {
			t.Fatal("expected targetAmbiguous=true after write started while restAhead")
		}
		if ts.restAhead {
			t.Fatal("expected restAhead=false once targetAmbiguous is set")
		}
	})
}

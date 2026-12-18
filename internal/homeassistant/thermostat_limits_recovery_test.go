package homeassistant_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

// Mandatory pre-read after ambiguity for both relative and absolute commands.
func TestThermostatMandatoryPreReadUnderAmbiguity(t *testing.T) {
	t.Run("R01_R02_G0_required_even_after_matching_S", func(t *testing.T) {
		for _, g0Val := range []struct {
			name     string
			g0Target any
			wantPost string
		}{
			{"HA_kept_19", 19, "20"},
			{"HA_applied_20.5", 20.5, "21.5"},
		} {
			t.Run(g0Val.name, func(t *testing.T) {
				h := startHarness(t, harnessOpts{})
				h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
				expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")

				// Even if WS sends S(20.5) (or room temp), Q05 C still requires G0!
				h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5, "current_temperature": 20.6}}))
				h.sim.ResetJournal()

				h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
					simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(g0Val.g0Target)),
				))
				h.queuePostConfirm(heaterEntity, "heat", json.Number(g0Val.wantPost), nil)
				expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
				if len(h.sim.Gets(heaterEntity)) != 1 {
					t.Fatalf("expected G0, got %d", len(h.sim.Gets(heaterEntity)))
				}
				assertPOST(t, h.sim.Posts()[0], heaterEntity, g0Val.wantPost)
			})
		}
	})

	t.Run("R03_R18_absolute_commands_require_G0_invalid_does_not", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
		h.sim.ResetJournal()

		// R18: Invalid value does NOT trigger G0.
		expectOutcome(t, h.act(heaterID, absReq(`"bad"`)), homeassistant.OutcomeNotSent, "INVALID_VALUE")
		if len(h.sim.Gets(heaterEntity)) != 0 || len(h.sim.Posts()) != 0 {
			t.Fatalf("invalid request triggered HA calls")
		}

		// R03: Absolute command matching G0 returns OK no-op without POST, query stays 19.
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(21.5)),
		))
		expectOutcome(t, h.act(heaterID, absReq("21.5")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 || len(h.sim.Posts()) != 0 {
			t.Fatalf("expected 1 G0 and 0 POST for satisfied absolute request")
		}
		if got, _ := h.queryTarget(heaterEntity); got != "19" {
			t.Fatalf("query mutated by G0: %s", got)
		}

		// Second absolute command with a different value STILL requires its own G0 (Q05 C + Q08 B).
		h.sim.ResetJournal()
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(21.5)),
		))
		h.queuePostConfirm(heaterEntity, "heat", 22, nil)
		expectOutcome(t, h.act(heaterID, absReq("22")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 || len(h.sim.Posts()) != 1 {
			t.Fatalf("expected 1 G0 and 1 POST on second absolute command, got G=%d P=%d",
				len(h.sim.Gets(heaterEntity)), len(h.sim.Posts()))
		}
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "22")
	})

	t.Run("R04_failed_G0_prevents_P", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			resp     simulator.RESTResponse
			wantCode string
		}{
			{"404", simulator.StatusResponse(http.StatusNotFound, ""), "DEVICE_UNREACHABLE"},
			{"reset", simulator.RESTResponse{ResetConn: true}, "DEVICE_UNREACHABLE"},
			{"bad_json", simulator.JSONResponse(`{bad`), "INTERNAL_ERROR"},
			{"missing_temp", simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"min_temp": 17, "max_temp": 23})), "DEVICE_UNREACHABLE"},
			{"mode_off", simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "off", baseClimateAttrs(19))), "DEVICE_OFF"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := startHarness(t, harnessOpts{})
				h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
				expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
				h.sim.ResetJournal()

				h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, tc.resp)
				expectOutcome(t, h.act(heaterID, absReq("21")), homeassistant.OutcomeNotSent, tc.wantCode)
				if len(h.sim.Posts()) != 0 {
					t.Fatalf("failed G0 still sent POST")
				}
			})
		}
	})

	t.Run("R05_S22_arrives_during_G0_returning_stale_20.5", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
		h.sim.ResetJournal()

		heldG0 := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, relReq("1")) }()
		held := waitHeld(t, heldG0, "G0")

		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 22}}))
		held.Respond(simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(20.5))))
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")
		if len(h.sim.Posts()) != 0 {
			t.Fatalf("stale G0 sent POST")
		}
		if got, _ := h.queryTarget(heaterEntity); got != "22" {
			t.Fatalf("query=%s, want 22", got)
		}

		// Next delta +1 needs fresh G0 -> P(23).
		h.sim.ResetJournal()
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(22)),
		))
		h.queuePostConfirm(heaterEntity, "heat", 23, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("expected fresh G0")
		}
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "23")
	})

	t.Run("R04b_G0_mode_mismatch_vs_live_WS_rejected", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
		h.sim.ResetJournal()

		// Live WS is "heat", but G0 reports "cool" (while hvac_modes lists both).
		coolAttrs := cloneAttrs(baseClimateAttrs(19), map[string]any{"hvac_modes": []string{"heat", "cool", "off"}})
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "cool", coolAttrs),
		))
		expectOutcome(t, h.act(heaterID, absReq("21")), homeassistant.OutcomeNotSent, "INVALID_ACTION")
		if len(h.sim.Posts()) != 0 {
			t.Fatalf("G0 mode mismatch still sent POST")
		}
	})
}

// Revoked eligibility requires strictly full valid recovery; partial patches never recover it.
func TestThermostatEligibilityRecovery(t *testing.T) {
	t.Run("R06_contradictory_POST_off_requires_full_recovery", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq("20.5")) }()
		held := waitHeld(t, heldP, "POST")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
			simulator.ClimateStateJSON(heaterEntity, "off", map[string]any{"temperature": 20.5}),
		)))
		if res := <-done; res.Outcome == homeassistant.OutcomeDone {
			t.Fatalf("contradictory POST off must not succeed")
		}
		h.sim.ResetJournal()

		// Partial G0 with only temperature must NOT recover eligibility (Q06 A)!
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19}),
		))
		res := h.act(heaterID, relReq("1"))
		if res.Outcome == homeassistant.OutcomeDone || len(h.sim.Posts()) != 0 {
			t.Fatalf("partial G0 recovered revoked eligibility: %+v posts=%d", res, len(h.sim.Posts()))
		}

		// Strictly full valid G0 with 19 recovers eligibility and executes delta +1 -> P(20).
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(19)),
		))
		h.queuePostConfirm(heaterEntity, "heat", 20, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "20")
	})

	t.Run("R17_G_404_not_recovered_by_partial_WS_patch", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.StatusResponse(http.StatusNotFound, ""))
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
		h.sim.ResetJournal()

		// Temperature-only WS patch does NOT restore eligibility.
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.StatusResponse(http.StatusNotFound, ""))
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")
		if len(h.sim.Posts()) != 0 {
			t.Fatalf("sent POST despite unrecovered 404")
		}

		// New full subscription restores eligibility and resets ambiguity.
		h.reconnect(map[string]map[string]any{
			heaterEntity: {"s": "heat", "a": baseClimateAttrs(20.5)},
			secondEntity: {"s": "heat", "a": baseClimateAttrs(21)},
			sensorEntity: {"s": "20.4", "a": map[string]any{"unit_of_measurement": "°C"}},
		}, true)
		h.sim.ResetJournal()
		h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 0 {
			t.Fatalf("new full subscription should not need G0")
		}
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "21.5")
	})
}

// REST-ahead transitions: second write or unexpected WS enters ambiguity; single matching WS syncs cleanly.
func TestThermostatRestAheadTransitions(t *testing.T) {
	t.Run("two_writes_before_WS_enters_Q05C", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")
		h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("21.5")), homeassistant.OutcomeDone, "")

		// Delayed S(20.50) arrives.
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.50}}))
		h.sim.ResetJournal()

		// Next delta +1 MUST run G0 (returns 21.50) -> P(22.5).
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(21.50)),
		))
		h.queuePostConfirm(heaterEntity, "heat", 22.5, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("expected G0 after two restAhead writes")
		}
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "22.5")

		// Even after S(22.5), Q05 C remains active until reconnect -> delta -1 still needs G0!
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 22.5}}))
		h.sim.ResetJournal()
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(22.5)),
		))
		h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
		expectOutcome(t, h.act(heaterID, relReq("-1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("Q05 C must stay active until reconnect, got G=%d", len(h.sim.Gets(heaterEntity)))
		}
	})

	t.Run("one_write_then_unexpected_S18_enters_Q05C", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")

		// Different S(18) arrives before expected S(20.5) -> enters Q05 C!
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 18}}))
		h.sim.ResetJournal()

		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(18)),
		))
		h.queuePostConfirm(heaterEntity, "heat", 19, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("unexpected S(18) while restAhead must require G0, got G=%d", len(h.sim.Gets(heaterEntity)))
		}
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "19")
	})

	t.Run("first_write_echo_during_second_write_is_catch_up", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")

		// W2 (+1 from the REST-confirmed 20.5) is on the wire when W1's delayed S(20.5) arrives.
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, relReq("1")) }()
		held := waitHeld(t, heldP, "POST")
		assertPOST(t, held.Req, heaterEntity, "21.5")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 21.5}),
		)))
		expectOutcome(t, <-done, homeassistant.OutcomeDone, "")

		// Q05: W2 ran before the stream caught up with W1, so the next command needs G0.
		h.sim.ResetJournal()
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(21.5)),
		))
		h.queuePostConfirm(heaterEntity, "heat", 22.5, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("expected G0 after a second write before catch-up, got %d", len(h.sim.Gets(heaterEntity)))
		}
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "22.5")
	})

	t.Run("first_write_value_after_second_write_match_is_conflict", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")

		// HA applies writes in order, so W1's value after W2's own match is a newer change.
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, relReq("1")) }()
		held := waitHeld(t, heldP, "POST")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 21.5}}))
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 21.5}),
		)))
		expectOutcome(t, <-done, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
	})

	t.Run("one_write_then_matching_S_syncs_cleanly", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")

		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		h.sim.ResetJournal()

		// Cleanly synced: next delta +1 needs 0 G0!
		h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 0 {
			t.Fatalf("cleanly synced single restAhead should need 0 G0, got %d", len(h.sim.Gets(heaterEntity)))
		}
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "21.5")
	})
}

// Rejected 403 does not poison base; 100 ambiguous commands stay bounded, isolate other rooms, and reset on reconnect.
func TestThermostatAmbiguitySeriesAndBoundedMemory(t *testing.T) {
	t.Run("R12_rejected_403_does_not_poison_base", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")

		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusForbidden, ""))
		expectOutcome(t, h.act(heaterID, absReq("21.5")), homeassistant.OutcomeRejected, "INTERNAL_ERROR")

		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		h.sim.ResetJournal()
		h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "21.5")
	})

	t.Run("R15_100_commands_independent_second_room_and_reconnect_reset", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")

		// Second thermostat is unaffected: 0 G0 on secondEntity.
		h.queuePostConfirm(secondEntity, "heat", 22, nil)
		expectOutcome(t, h.act(secondID, relReq("1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(secondEntity)) != 0 {
			t.Fatalf("second thermostat had extra G0: %d", len(h.sim.Gets(secondEntity)))
		}

		// 100 ambiguous commands on heater (exceeds any fixed echo-marker buffer, verifying bounded memory + overflow safety).
		h.sim.ResetJournal()
		h.sim.SetDefault(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(19)),
		))
		for i := range 100 {
			val := fmt.Sprintf("%.1f", 18.0+float64(i%9)*0.5)
			if val == "19.0" {
				val = "22.5"
			}
			h.queuePostConfirm(heaterEntity, "heat", json.Number(val), nil)
			expectOutcome(t, h.act(heaterID, absReq(val)), homeassistant.OutcomeDone, "")
		}
		if len(h.sim.Gets(heaterEntity)) != 100 {
			t.Fatalf("expected 100 G0 calls, got %d", len(h.sim.Gets(heaterEntity)))
		}

		// Reconnect resets ambiguity -> delta +1 needs 0 G0 and sends P(22) from new base 21.
		h.reconnect(map[string]map[string]any{
			heaterEntity: {"s": "heat", "a": baseClimateAttrs(21)},
			secondEntity: {"s": "heat", "a": baseClimateAttrs(21)},
			sensorEntity: {"s": "20.4", "a": map[string]any{"unit_of_measurement": "°C"}},
		}, true)
		h.sim.ResetJournal()
		h.queuePostConfirm(heaterEntity, "heat", 22, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 0 {
			t.Fatalf("expected 0 G0 after new full subscription, got %d", len(h.sim.Gets(heaterEntity)))
		}
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "22")
	})
}

// Once more distinct targets than the replay marker holds were sent on one
// subscription, any stream match may be a delayed echo: only REST confirms
// until a new subscription resets the marker.
func TestThermostatReplayMarkerOverflow(t *testing.T) {
	// A 10..30 grid with step 0.1 has enough setpoints to overflow the marker.
	wide := func(target any) map[string]any {
		return cloneAttrs(baseClimateAttrs(target), map[string]any{"min_temp": 10, "max_temp": 30, "target_temp_step": 0.1})
	}
	devs := defaultDevices()[:1]
	devs[0].Min, devs[0].Max = "10", "30"
	h := startHarness(t, harnessOpts{
		devices:         devs,
		initialEntities: map[string]map[string]any{heaterEntity: {"s": "heat", "a": wide(19)}},
	})
	g0 := simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", wide(19)))
	h.sim.SetDefault(http.MethodGet, "/api/states/"+heaterEntity, g0)

	// The stream reports the target while POST is on the wire; POST returns an empty change list.
	streamOnly := func(target string) homeassistant.ActionResult {
		t.Helper()
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq(target)) }()
		held := waitHeld(t, heldP, "POST")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": json.Number(target)}}))
		held.Respond(simulator.JSONResponse(`[]`))
		return <-done
	}

	// Enter target ambiguity with an uncertain write.
	h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
	expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")

	// Below capacity, a stream match for a never-sent target still confirms without a readback.
	h.sim.ResetJournal()
	expectOutcome(t, streamOnly("25"), homeassistant.OutcomeDone, "")
	if got := len(h.sim.Gets(heaterEntity)); got != 1 {
		t.Fatalf("below capacity: expected only G0, got %d G", got)
	}

	// 70 more distinct REST-confirmed targets overflow the 64-entry marker.
	for i := range 70 {
		v := fmt.Sprintf("%.1f", 10.0+float64(i)*0.1)
		h.queuePostConfirm(heaterEntity, "heat", json.Number(v), nil)
		expectOutcome(t, h.act(heaterID, absReq(v)), homeassistant.OutcomeDone, "")
	}

	// After overflow, a stream match for a never-sent target no longer confirms: the
	// write falls through to the confirming G, which fails here.
	h.sim.ResetJournal()
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, g0, simulator.StatusResponse(http.StatusInternalServerError, ""))
	if res := streamOnly("28"); res.Outcome != homeassistant.OutcomeUncertain {
		t.Fatalf("after overflow a stream-only match must not confirm, got Outcome=%v Code=%q Err=%v", res.Outcome, res.Code, res.Err)
	}
	if got := len(h.sim.Gets(heaterEntity)); got != 2 {
		t.Fatalf("after overflow: expected G0 and a confirming G, got %d G", got)
	}

	// REST still confirms after overflow.
	h.queuePostConfirm(heaterEntity, "heat", 29, nil)
	expectOutcome(t, h.act(heaterID, absReq("29")), homeassistant.OutcomeDone, "")

	// A new subscription resets the marker: the stream confirms again without any G.
	h.reconnect(map[string]map[string]any{heaterEntity: {"s": "heat", "a": wide(21)}}, true)
	h.sim.ResetJournal()
	expectOutcome(t, streamOnly("26"), homeassistant.OutcomeDone, "")
	if got := len(h.sim.Gets(heaterEntity)); got != 0 {
		t.Fatalf("after reconnect: expected 0 G, got %d", got)
	}
}

// GET 404 crossing a WS update revokes eligibility and prevents false no-op DONE until full recovery.
func TestThermostatRecoveryAfter404(t *testing.T) {
	for _, thirdReq := range []struct {
		name string
		req  thermostat.Request
	}{
		{"absolute_20.5", absReq("20.5")},
		{"delta_plus_1", relReq("1")},
	} {
		t.Run(thirdReq.name, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			if got, _ := h.queryTarget(heaterEntity); got != "19" {
				t.Fatalf("initial query=%s, want 19", got)
			}

			// Step 1: =20.5 receives 504 after 1 POST.
			h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
			expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")

			// Step 2: Delta +1 triggers G0; simulator holds G0.
			heldG0 := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)
			done2 := make(chan homeassistant.ActionResult, 1)
			go func() { done2 <- h.act(heaterID, relReq("1")) }()
			held := waitHeld(t, heldG0, "G0")

			// Push S(20.5) and verify precondition via query before returning 404!
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
			if got, _ := h.queryTarget(heaterEntity); got != "20.5" {
				t.Fatalf("precondition failed: query=%s, want 20.5", got)
			}

			// Step 3: Release G0 with 404.
			held.Respond(simulator.StatusResponse(http.StatusNotFound, ""))
			expectOutcome(t, <-done2, homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")

			// Step 4: No new WS events. All further G0 return 404. Request =20.5 (or Δ+1).
			h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.StatusResponse(http.StatusNotFound, ""))
			expectOutcome(t, h.act(heaterID, thirdReq.req), homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")

			// Total POSTs across the entire story must still be 1 (no false DONE, no extra POST).
			if len(h.sim.Posts()) != 1 {
				t.Fatalf("posts=%d, want 1", len(h.sim.Posts()))
			}

			// Step 5: Provide full valid recovery at 20.5 via G0 -> no-op / Δ+1 now succeeds!
			h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
				simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(20.5)),
			))
			if thirdReq.name == "absolute_20.5" {
				expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")
				if len(h.sim.Posts()) != 1 {
					t.Fatalf("no-op after full recovery sent extra POST")
				}
			} else {
				h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
				expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
				assertPOST(t, h.sim.Posts()[1], heaterEntity, "21.5")
			}
		})
	}
}

// Incompatible step during pre-read still retains narrower max bound on the last allowed grid and survives restart.
func TestThermostatIncompatibleGridRetainsMax(t *testing.T) {
	// Step 1: Initial 17..23 step 0.5, target 19. P(20.5) -> 504.
	h := startHarness(t, harnessOpts{})
	a, ok := h.client.ThermostatApproval(heaterID)
	if !ok || fmtRange(a) != "17..23/0.5" {
		t.Fatalf("initial approval=%s ok=%v", fmtRange(a), ok)
	}
	h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
	expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")

	// Step 2: New command starts G0; simulator holds G0.
	heldG0 := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)
	done := make(chan homeassistant.ActionResult, 1)
	go func() { done <- h.act(heaterID, relReq("1")) }()
	held := waitHeld(t, heldG0, "G0")

	// Push combined frame S(18) and target_temp_step=1; verify visible in query & discovery.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
		"a": map[string]any{"temperature": 18, "target_temp_step": 1},
	}))
	if got, _ := h.queryTarget(heaterEntity); got != "18" {
		t.Fatalf("query=%s, want 18", got)
	}
	a, ok = h.client.ThermostatApproval(heaterID)
	if !ok || a.Range.Precision != "1" {
		t.Fatalf("expected discovery step 1, got %s", fmtRange(a))
	}

	// Step 3: Release G0 with target 18, max_temp 21, target_temp_step 1.5 (incompatible with 1!).
	held.Respond(simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat",
		cloneAttrs(baseClimateAttrs(18), map[string]any{"max_temp": 21, "target_temp_step": 1.5}),
	)))
	res := <-done
	if res.Outcome != homeassistant.OutcomeNotSent {
		t.Fatalf("expected stale/incompatible planning rejected, got %+v", res)
	}

	// Restore compatible full state with step 1, wide max 23, target 18.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
		"s": "heat",
		"a": cloneAttrs(baseClimateAttrs(18), map[string]any{"min_temp": 17, "max_temp": 23, "target_temp_step": 1}),
	}))

	// Step 4: Discovery max must be 21 (step 1); =23 must send P(21), never P(23).
	a, ok = h.client.ThermostatApproval(heaterID)
	if !ok || fmtRange(a) != "17..21/1" {
		t.Fatalf("after L09 approval=%s, want 17..21/1", fmtRange(a))
	}
	h.sim.ResetJournal()
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
		simulator.ClimateStateJSON(heaterEntity, "heat", cloneAttrs(baseClimateAttrs(18), map[string]any{"target_temp_step": 1})),
	))
	h.queuePostConfirm(heaterEntity, "heat", 21, nil)
	expectOutcome(t, h.act(heaterID, absReq("23")), homeassistant.OutcomeDone, "")
	assertPOST(t, h.sim.Posts()[0], heaterEntity, "21")

	// Repeat after clean restart using persisted approval a.
	h2 := startHarness(t, harnessOpts{
		approvals: map[string]thermostat.Approval{heaterID: a},
		initialEntities: map[string]map[string]any{
			heaterEntity: {"s": "heat", "a": cloneAttrs(baseClimateAttrs(18), map[string]any{"target_temp_step": 1})},
			secondEntity: {"s": "heat", "a": baseClimateAttrs(21)},
			sensorEntity: {"s": "20.4", "a": map[string]any{"unit_of_measurement": "°C"}},
		},
	})
	h2.queuePostConfirm(heaterEntity, "heat", 21, nil)
	expectOutcome(t, h2.act(heaterID, absReq("23")), homeassistant.OutcomeDone, "")
	assertPOST(t, h2.sim.Posts()[0], heaterEntity, "21")

	// Control run without narrowing sends P(23).
	hCtrl := startHarness(t, harnessOpts{
		initialEntities: map[string]map[string]any{
			heaterEntity: {"s": "heat", "a": cloneAttrs(baseClimateAttrs(18), map[string]any{"target_temp_step": 1})},
			secondEntity: {"s": "heat", "a": baseClimateAttrs(21)},
			sensorEntity: {"s": "20.4", "a": map[string]any{"unit_of_measurement": "°C"}},
		},
	})
	hCtrl.queuePostConfirm(heaterEntity, "heat", 23, nil)
	expectOutcome(t, hCtrl.act(heaterID, absReq("23")), homeassistant.OutcomeDone, "")
	assertPOST(t, hCtrl.sim.Posts()[0], heaterEntity, "23")
}

// Reverse grid incompatibility order: pre-read coarsens step to 1.5, later incompatible step 1 blocks without auto-switching.
func TestThermostatReverseIncompatibleGridOrder(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
	expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
	h.sim.ResetJournal()

	// G0 returns target 18, min 18, max 21, step 1.5 (coarsens 0.5 -> 1.5; valid points 18, 19.5, 21).
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
		simulator.ClimateStateJSON(heaterEntity, "heat", cloneAttrs(baseClimateAttrs(18), map[string]any{
			"min_temp": 18, "max_temp": 21, "target_temp_step": 1.5,
		})),
	))
	expectOutcome(t, h.act(heaterID, absReq("18")), homeassistant.OutcomeDone, "")
	if len(h.sim.Posts()) != 0 {
		t.Fatalf("no-op at 18 sent POST")
	}

	// WS sends incompatible step 1 (must NOT auto-switch step 1.5 -> 1; writes blocked while step=1).
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
		"a": map[string]any{"target_temp_step": 1, "min_temp": 17, "max_temp": 23},
	}))
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
		simulator.ClimateStateJSON(heaterEntity, "heat", cloneAttrs(baseClimateAttrs(18), map[string]any{"target_temp_step": 1})),
	))
	expectOutcome(t, h.act(heaterID, absReq("19.5")), homeassistant.OutcomeNotSent, "INTERNAL_ERROR")

	// Restore compatible step 1.5 (with wide 17..23) -> bounds remain 18..21/1.5, both edges enforced!
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
		"a": map[string]any{"target_temp_step": 1.5, "min_temp": 17, "max_temp": 23, "temperature": 19.5},
	}))
	a, ok := h.client.ThermostatApproval(heaterID)
	if !ok || fmtRange(a) != "18..21/1.5" {
		t.Fatalf("approval=%s, want 18..21/1.5", fmtRange(a))
	}
	h.sim.ResetJournal()
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
		simulator.ClimateStateJSON(heaterEntity, "heat", cloneAttrs(baseClimateAttrs(19.5), map[string]any{"target_temp_step": 1.5})),
	))
	h.queuePostConfirm(heaterEntity, "heat", 18, nil)
	expectOutcome(t, h.act(heaterID, absReq("16")), homeassistant.OutcomeDone, "")
	assertPOST(t, h.sim.Posts()[0], heaterEntity, "18")

	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
		simulator.ClimateStateJSON(heaterEntity, "heat", cloneAttrs(baseClimateAttrs(19.5), map[string]any{"target_temp_step": 1.5})),
	))
	h.queuePostConfirm(heaterEntity, "heat", 21, nil)
	expectOutcome(t, h.act(heaterID, absReq("23")), homeassistant.OutcomeDone, "")
	assertPOST(t, h.sim.Posts()[1], heaterEntity, "21")
}

// Monotonic limits lifecycle across partial REST, off, degenerate intersections, corrupt input, reconnects, and config revisions.
func TestThermostatLimitsLifecycle(t *testing.T) {
	t.Run("L02_L04_narrowing_from_partial_REST_and_during_off", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		// Partial REST POST supplies only max_temp=21 (Q14 A pairs with verified min_temp=17 from live subscription).
		h.queuePostConfirm(heaterEntity, "heat", 20.5, map[string]any{"max_temp": 21})
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")
		a, _ := h.client.ThermostatApproval(heaterID)
		if fmtRange(a) != "17..21/0.5" {
			t.Fatalf("partial REST max_temp not retained: %s", fmtRange(a))
		}

		// L04: Valid max_temp=20 while device switches to off still narrows approval!
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
			"s": "off", "a": map[string]any{"max_temp": 20},
		}))
		a, _ = h.client.ThermostatApproval(heaterID)
		if fmtRange(a) != "17..20/0.5" {
			t.Fatalf("off narrowing lost: %s", fmtRange(a))
		}
	})

	t.Run("L11_Q13B_degenerate_intersection_blocks_preserves_descriptor_and_auto_recovers", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		// Narrow to 19..20 first.
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
			"a": map[string]any{"min_temp": 19, "max_temp": 20},
		}))
		a, ok := h.client.ThermostatApproval(heaterID)
		if !ok || fmtRange(a) != "19..20/0.5" {
			t.Fatalf("approval=%s", fmtRange(a))
		}

		// Disjoint HA range 21..23 -> intersection has < 2 points!
		// Must preserve last valid descriptor (19..20/0.5) AND block writes.
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
			"a": map[string]any{"min_temp": 21, "max_temp": 23},
		}))
		a2, ok := h.client.ThermostatApproval(heaterID)
		if !ok || fmtRange(a2) != "19..20/0.5" {
			t.Fatalf("last valid descriptor lost on degenerate intersection: %s ok=%v", fmtRange(a2), ok)
		}
		expectOutcome(t, h.act(heaterID, absReq("19.5")), homeassistant.OutcomeNotSent, "INTERNAL_ERROR")

		// HA returns wide valid 17..23 -> auto-recovers without widening past 19..20/0.5!
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
			"a": map[string]any{"min_temp": 17, "max_temp": 23},
		}))
		h.queuePostConfirm(heaterEntity, "heat", 20, nil)
		expectOutcome(t, h.act(heaterID, absReq("23")), homeassistant.OutcomeDone, "")
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "20")
	})

	t.Run("L12_malformed_bounds_and_unit_F_do_not_corrupt_saved_limits", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		// Inverted min > max, null max, string min, °F unit.
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"min_temp": 22, "max_temp": 18}}))
		expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "INTERNAL_ERROR")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"min_temp": 17, "max_temp": nil}}))
		expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "INTERNAL_ERROR")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"min_temp": 17, "max_temp": 20, "temperature_unit": "°F"}}))
		expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "INTERNAL_ERROR")

		// Restore valid wide metadata -> saved range is still clean 17..23/0.5 (not corrupted by °F max 20!).
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
			"a": map[string]any{"min_temp": 17, "max_temp": 23},
		}, "temperature_unit"))
		a, ok := h.client.ThermostatApproval(heaterID)
		if !ok || fmtRange(a) != "17..23/0.5" {
			t.Fatalf("saved range corrupted by bad metadata: %s ok=%v", fmtRange(a), ok)
		}
	})

	t.Run("L13_L16_unverified_and_F_reconnect_do_not_narrow", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		// Reconnect without verifying unit yet; push max_temp=20 before verification!
		h.reconnect(map[string]map[string]any{
			heaterEntity: {"s": "heat", "a": cloneAttrs(baseClimateAttrs(19), map[string]any{"max_temp": 20})},
			secondEntity: {"s": "heat", "a": baseClimateAttrs(21)},
			sensorEntity: {"s": "20.4", "a": map[string]any{"unit_of_measurement": "°C"}},
		}, false)
		// Before unit verification, writes are blocked and max_temp=20 did NOT narrow approval!
		expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "INTERNAL_ERROR")
		a, _ := h.client.ThermostatApproval(heaterID)
		if fmtRange(a) != "17..23/0.5" {
			t.Fatalf("unverified generation narrowed approval: %s", fmtRange(a))
		}

		// Move HA to max_temp=21, then verify °C -> max becomes 21 (NOT 20), survives widen to 23.
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"max_temp": 21}}))
		vctx, vcancel := homeassistant.WithBudget(t.Context())
		defer vcancel()
		if _, err := h.client.VerifySubscriptionUnit(vctx, h.client.Snapshot().Generation()); err != nil {
			t.Fatalf("VerifySubscriptionUnit: %v", err)
		}
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"max_temp": 23}}))
		a, _ = h.client.ThermostatApproval(heaterID)
		if fmtRange(a) != "17..21/0.5" {
			t.Fatalf("after verified °C max 21 -> 23, approval=%s, want 17..21/0.5", fmtRange(a))
		}
	})

	t.Run("L17_L18_numeric_equality_and_corrupt_persisted_approval", func(t *testing.T) {
		// L17: "16.00".."24.0" with range "17.0".."21.0"/"0.50" equals configured "16".."24".
		h17 := startHarness(t, harnessOpts{
			approvals: map[string]thermostat.Approval{
				heaterID: {
					Limits: device.Limits{Min: "16.00", Max: "24.0"},
					Range:  device.Range{Min: "17.0", Max: "21.0", Precision: "0.50"},
				},
			},
		})
		h17.queuePostConfirm(heaterEntity, "heat", 21, nil)
		expectOutcome(t, h17.act(heaterID, absReq("23")), homeassistant.OutcomeDone, "")
		assertPOST(t, h17.sim.Posts()[0], heaterEntity, "21")

		// L18: Corrupt persisted approval (out of configured bounds) blocks writes and never self-heals!
		h18 := startHarness(t, harnessOpts{
			approvals: map[string]thermostat.Approval{
				heaterID: {
					Limits: device.Limits{Min: "16", Max: "24"},
					Range:  device.Range{Min: "10", Max: "25", Precision: "0.5"},
				},
			},
			expectRestoreErr: true,
		})
		expectOutcome(t, h18.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "INTERNAL_ERROR")
		if len(h18.sim.Posts()) != 0 {
			t.Fatalf("corrupt persisted approval allowed POST")
		}
	})

	t.Run("L20_config_limit_change_reopens_range_rename_does_not", func(t *testing.T) {
		narrowed := thermostat.Approval{
			Limits: device.Limits{Min: "16", Max: "24"},
			Range:  device.Range{Min: "17", Max: "21", Precision: "0.5"},
		}
		// Renamed / replaced entity with SAME numeric limits 16..24 stays narrowed to 17..21!
		devsSame := []config.Device{{
			ID: heaterID, Type: config.Thermostat, Name: "New Name", Room: "New Room",
			Entity: "climate.replacement", Min: "16", Max: "24",
		}}
		hSame := startHarness(t, harnessOpts{
			devices:   devsSame,
			approvals: map[string]thermostat.Approval{heaterID: narrowed},
			initialEntities: map[string]map[string]any{
				"climate.replacement": {"s": "heat", "a": baseClimateAttrs(19)},
			},
		})
		hSame.queuePostConfirm("climate.replacement", "heat", 21, nil)
		expectOutcome(t, hSame.act(heaterID, absReq("23")), homeassistant.OutcomeDone, "")
		assertPOST(t, hSame.sim.Posts()[0], "climate.replacement", "21")

		// Explicitly changed configured max 24 -> 25 approves fresh range 17..23!
		devsNew := []config.Device{{
			ID: heaterID, Type: config.Thermostat, Name: "Heater", Room: "Living room",
			Entity: heaterEntity, Min: "16", Max: "25",
		}}
		hNew := startHarness(t, harnessOpts{
			devices:   devsNew,
			approvals: map[string]thermostat.Approval{heaterID: narrowed},
			initialEntities: map[string]map[string]any{
				heaterEntity: {"s": "heat", "a": baseClimateAttrs(19)},
			},
		})
		hNew.queuePostConfirm(heaterEntity, "heat", 23, nil)
		expectOutcome(t, hNew.act(heaterID, absReq("23")), homeassistant.OutcomeDone, "")
		assertPOST(t, hNew.sim.Posts()[0], heaterEntity, "23")
	})

	t.Run("L22_multi_thermostat_limits_independent", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"max_temp": 20}}))
		a1, _ := h.client.ThermostatApproval(heaterID)
		a2, _ := h.client.ThermostatApproval(secondID)
		if fmtRange(a1) != "17..20/0.5" || fmtRange(a2) != "17..23/0.5" {
			t.Fatalf("limits leaked between devices: heater=%s bedroom=%s", fmtRange(a1), fmtRange(a2))
		}
	})
}

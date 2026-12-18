package homeassistant_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

// Absolute, relative, omitted relative, explicit false, no-op, and room unchanged.
func TestThermostatPlanAndNoOp(t *testing.T) {
	h := startHarness(t, harnessOpts{})

	h.queuePostConfirm(heaterEntity, "heat", 21, nil)
	res := h.act(heaterID, absReq("21"))
	expectOutcome(t, res, homeassistant.OutcomeDone, "")
	if res.Target != "21" {
		t.Fatalf("target=%s, want 21", res.Target)
	}
	// Sync WS to 21 so subsequent delta runs cleanly from confirmed base.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 21}}))

	// Explicit relative=false to 21 is a no-op (0 new POST, 0 G).
	postsBefore := len(h.sim.Posts())
	res = h.act(heaterID, absFalseReq("21"))
	expectOutcome(t, res, homeassistant.OutcomeDone, "")
	if len(h.sim.Posts()) != postsBefore || len(h.sim.Gets(heaterEntity)) != 0 {
		t.Fatalf("expected no-op with 0 POST and 0 G")
	}

	// P02: 20.9 rounds to 21 (no-op), delta 0 (no-op), delta -0.25 -> 20.75 rounds to 21 (no-op).
	for _, req := range []thermostat.Request{absReq("20.9"), relReq("0"), relReq("-0.25")} {
		res = h.act(heaterID, req)
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
	}
	if len(h.sim.Posts()) != postsBefore {
		t.Fatalf("no-op cases sent POST: %d", len(h.sim.Posts())-postsBefore)
	}

	// Delta +2 -> 23, then delta -2 -> 21.
	h.queuePostConfirm(heaterEntity, "heat", 23, nil)
	res = h.act(heaterID, relReq("2"))
	expectOutcome(t, res, homeassistant.OutcomeDone, "")
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 23}}))

	// At upper limit 23, delta +2 clamps to 23 -> no-op.
	postsBefore = len(h.sim.Posts())
	res = h.act(heaterID, relReq("2"))
	expectOutcome(t, res, homeassistant.OutcomeDone, "")
	if len(h.sim.Posts()) != postsBefore {
		t.Fatalf("clamped no-op at max should send 0 POST")
	}

	h.queuePostConfirm(heaterEntity, "heat", 21, nil)
	res = h.act(heaterID, relReq("-2"))
	expectOutcome(t, res, homeassistant.OutcomeDone, "")

	posts := h.sim.Posts()
	if len(posts) != 3 {
		t.Fatalf("posts=%d, want 3", len(posts))
	}
	assertPOST(t, posts[0], heaterEntity, "21")
	assertPOST(t, posts[1], heaterEntity, "23")
	assertPOST(t, posts[2], heaterEntity, "21")
	if room, ok := h.queryRoomTemp(heaterEntity); !ok || room != "20.4" {
		t.Fatalf("room measurement changed: %q %v", room, ok)
	}
	assertNoUnexpected(t, h.sim)
}

// Portability check: independent studio configuration and worked example.
func TestThermostatPortability(t *testing.T) {
	t.Run("studio-control", func(t *testing.T) {
		devs := []config.Device{{
			ID: "studio-control", Type: config.Thermostat, Name: "Heating", Room: "Studio",
			Entity: "climate.zone_7", Min: "17", Max: "23", Step: "1",
		}}
		h := startHarness(t, harnessOpts{
			devices: devs,
			initialEntities: map[string]map[string]any{
				"climate.zone_7": {"s": "heat", "a": cloneAttrs(baseClimateAttrs(19), map[string]any{"target_temp_step": 0.5})},
			},
		})
		h.queuePostConfirm("climate.zone_7", "heat", 21, nil)
		res := h.act("studio-control", absReq("20.5")) // rounds up on step 1 -> 21
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
		assertPOST(t, h.sim.Posts()[0], "climate.zone_7", "21")
	})

	t.Run("worked-example", func(t *testing.T) {
		devs := []config.Device{{
			ID: "living-heat", Type: config.Thermostat, Name: "Heating", Room: "Living room",
			Entity: "climate.living_room", Min: "16", Max: "24",
		}}
		h := startHarness(t, harnessOpts{
			devices: devs,
			initialEntities: map[string]map[string]any{
				"climate.living_room": {"s": "heat", "a": cloneAttrs(baseClimateAttrs(21), map[string]any{"min_temp": 5, "max_temp": 25})},
			},
		})
		h.queuePostConfirm("climate.living_room", "heat", 23, nil)
		res := h.act("living-heat", relReq("2"))
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
		assertPOST(t, h.sim.Posts()[0], "climate.living_room", "23")
	})
}

// Error precedence, invalid values, modes, unavailable, units, and step overrides.
func TestThermostatValidationAndModes(t *testing.T) {
	h := startHarness(t, harnessOpts{})

	// P08: Unknown device -> DEVICE_NOT_FOUND; sensor write -> INVALID_ACTION.
	expectOutcome(t, h.act("unknown", absReq("20")), homeassistant.OutcomeNotSent, "DEVICE_NOT_FOUND")
	expectOutcome(t, h.act(sensorID, absReq("20")), homeassistant.OutcomeNotSent, "INVALID_ACTION")

	// P08: INVALID_ACTION precedes INVALID_VALUE.
	badCapBadVal := thermostat.Request{Capability: "devices.capabilities.on_off", Instance: "on", Value: json.RawMessage(`"bad"`)}
	expectOutcome(t, h.act(heaterID, badCapBadVal), homeassistant.OutcomeNotSent, "INVALID_ACTION")

	// P07: Invalid values and relative flags -> INVALID_VALUE, 0 HA calls.
	for _, req := range []thermostat.Request{
		{Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage(`"20"`)},
		{Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage(`null`)},
		{Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage(`true`)},
		{Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage(`1e309`)},
		{Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage(`20`), Relative: json.RawMessage(`"true"`)},
		{Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage(`20`), Relative: json.RawMessage(`null`)},
	} {
		expectOutcome(t, h.act(heaterID, req), homeassistant.OutcomeNotSent, "INVALID_VALUE")
	}

	// P08: INVALID_VALUE precedes unavailable state.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "unavailable"}))
	expectOutcome(t, h.act(heaterID, absReq(`"bad"`)), homeassistant.OutcomeNotSent, "INVALID_VALUE")
	// P11: Unavailable -> DEVICE_UNREACHABLE.
	expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")

	// P09: off -> DEVICE_OFF.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "off"}))
	expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "DEVICE_OFF")
	expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeNotSent, "DEVICE_OFF")

	// P09: dual-target (heat_cool or non-null target_temp_low) -> INVALID_ACTION.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "heat_cool"}))
	expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "INVALID_ACTION")
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "heat", "a": map[string]any{"target_temp_low": 18}}))
	expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "INVALID_ACTION")

	// P10: cool mode with null low/high works when cool is in hvac_modes.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
		"s": "cool",
		"a": map[string]any{
			"hvac_modes": []string{"heat", "cool", "off"}, "target_temp_low": nil, "target_temp_high": nil,
		},
	}))
	h.queuePostConfirm(heaterEntity, "cool", 20.5, nil)
	expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")

	// P10: active mode absent from hvac_modes -> INTERNAL_ERROR.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
		"s": "cool",
		"a": map[string]any{"hvac_modes": []string{"heat"}},
	}))
	expectOutcome(t, h.act(heaterID, absReq("21")), homeassistant.OutcomeNotSent, "INTERNAL_ERROR")

	// P11: Missing target with valid room current_temperature -> DEVICE_UNREACHABLE.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
		"s": "heat",
		"a": map[string]any{"hvac_modes": []string{"heat"}, "current_temperature": 20.4},
	}, "temperature"))
	expectOutcome(t, h.act(heaterID, absReq("21")), homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")

	if len(h.sim.Posts()) != 1 {
		t.Fatalf("expected only 1 POST across all validation tests, got %d", len(h.sim.Posts()))
	}
}

// Partial POST confirmation (0 G), decimal forms 20.5 / 20.50 / 2.05e1,
// unrelated entities in response, and query isolation.
func TestThermostatPartialPostConfirmation(t *testing.T) {
	for _, numLiteral := range []string{"20.5", "20.50", "2.05e1"} {
		t.Run(numLiteral, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			body := `[{"entity_id":"light.other","state":"on","attributes":{}},{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":` + numLiteral + `}},{"entity_id":"sensor.other","state":"1","attributes":{}}]`
			h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(body))

			res := h.act(heaterID, absReq("20.5"))
			expectOutcome(t, res, homeassistant.OutcomeDone, "")
			if len(h.sim.Gets(heaterEntity)) != 0 {
				t.Fatalf("expected 0 G for sufficient partial POST, got %d", len(h.sim.Gets(heaterEntity)))
			}
			// Q16 A: Query stays at WS 19 until WS catches up.
			if got, _ := h.queryTarget(heaterEntity); got != "19" {
				t.Fatalf("query mutated by REST: got %s, want 19", got)
			}
		})
	}
}

// Empty POST or POST without target falls back to one confirming GET without overwriting query.
func TestThermostatEmptyPostConfirmedByReadback(t *testing.T) {
	for _, tc := range []struct {
		name, postBody string
	}{
		{"empty_list", `[]`},
		{"other_entity", `[{"entity_id":"climate.bedroom","state":"heat","attributes":{"temperature":20.5}}]`},
		{"missing_target", `[{"entity_id":"climate.heater","state":"heat","attributes":{}}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(tc.postBody))
			h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
				simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 20.5}),
			))
			res := h.act(heaterID, absReq("20.5"))
			expectOutcome(t, res, homeassistant.OutcomeDone, "")
			if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 1 {
				t.Fatalf("posts=%d gets=%d, want 1 and 1", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
			}
			if got, _ := h.queryTarget(heaterEntity); got != "19" {
				t.Fatalf("query mutated by G: got %s, want 19", got)
			}
		})
	}
}

// Confirmation requires exact decimal equality (no rounding to step).
func TestThermostatExactConfirmationNoRounding(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
		simulator.ServiceChangesJSON(simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19})),
	))
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
		`{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.500000000000001,"current_temperature":20.5}}`,
	))
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	res := h.actCtx(ctx, heaterID, absReq("20.5"))
	expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
	if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 1 {
		t.Fatalf("posts=%d gets=%d, want 1 and 1", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
	}
}

// Mismatched POST confirmed by readback or by early matching stream event.
func TestThermostatEarlyStreamAndReadback(t *testing.T) {
	t.Run("post_19_then_G_20.5", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
			simulator.ServiceChangesJSON(simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19})),
		))
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 20.5}),
		))
		res := h.act(heaterID, absReq("20.5"))
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("gets=%d, want 1", len(h.sim.Gets(heaterEntity)))
		}
	})

	t.Run("early_S_before_empty_POST_200", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldCh := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done := make(chan homeassistant.ActionResult, 1)
		go func() {
			done <- h.act(heaterID, absReq("20.5"))
		}()
		held := waitHeld(t, heldCh, "POST")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		held.Respond(simulator.JSONResponse(`[]`))

		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 0 {
			t.Fatalf("expected 0 G when S(20.5) arrived before POST 200, got %d", len(h.sim.Gets(heaterEntity)))
		}
	})
}

// Early matching stream event cannot confirm a failed or rejected POST.
func TestThermostatEarlyStreamWithFailedPost(t *testing.T) {
	for _, tc := range []struct {
		name        string
		resp        simulator.RESTResponse
		wantOutcome homeassistant.ActionOutcome
		wantCode    string
	}{
		{"403", simulator.StatusResponse(http.StatusForbidden, ""), homeassistant.OutcomeRejected, "INTERNAL_ERROR"},
		{"500", simulator.StatusResponse(http.StatusInternalServerError, ""), homeassistant.OutcomeUncertain, "INTERNAL_ERROR"},
		{"redirect", simulator.RedirectResponse(http.StatusTemporaryRedirect, "https://evil.example/"), homeassistant.OutcomeUncertain, "INTERNAL_ERROR"},
		{"invalid_json", simulator.JSONResponse(`{not-json`), homeassistant.OutcomeUncertain, "INTERNAL_ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			heldCh := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
			done := make(chan homeassistant.ActionResult, 1)
			go func() { done <- h.act(heaterID, absReq("20.5")) }()
			held := waitHeld(t, heldCh, "POST")
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
			held.Respond(tc.resp)

			res := <-done
			expectOutcome(t, res, tc.wantOutcome, tc.wantCode)
			if got, _ := h.queryTarget(heaterEntity); got != "20.5" {
				t.Fatalf("stream event lost: got %s, want 20.5", got)
			}
		})
	}
}

// Matching stream target cancels a stalled GET; room-only updates never confirm.
func TestThermostatStalledReadCanceledByStream(t *testing.T) {
	t.Run("stream_target_cancels_G", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		heldG := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)

		start := time.Now()
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq("20.5")) }()
		held := waitHeld(t, heldG, "G")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))

		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
		if time.Since(start) > 800*time.Millisecond {
			t.Fatalf("waited too long instead of canceling stalled G: %v", time.Since(start))
		}
		select {
		case <-held.Canceled():
		case <-time.After(time.Second):
			t.Fatalf("stalled G was not canceled when S(20.5) arrived")
		}
	})

	t.Run("room_temp_does_not_confirm", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		heldG := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.actCtx(ctx, heaterID, absReq("20.5")) }()
		held := waitHeld(t, heldG, "G")
		// Guarantee the room-only WS frame is observed before G returns.
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"current_temperature": 20.5}}))
		held.Respond(simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19, "current_temperature": 20.5}),
		))
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
	})
}

// Newer conflicting stream target overrides stale REST confirmation.
func TestThermostatStreamConflictOverridesStaleREST(t *testing.T) {
	for _, seq := range []struct {
		name   string
		values []any
	}{
		{"direct_22", []any{22}},
		{"20.5_then_22", []any{20.5, 22}},
	} {
		t.Run(seq.name, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
			done := make(chan homeassistant.ActionResult, 1)
			go func() { done <- h.act(heaterID, absReq("20.5")) }()

			held := waitHeld(t, heldP, "POST")
			for _, v := range seq.values {
				h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": v}}))
			}
			held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
				simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 20.5}),
			)))

			res := <-done
			expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
			if got, _ := h.queryTarget(heaterEntity); got != "22" {
				t.Fatalf("query=%s, want 22", got)
			}

			// Next delta +1 requires G0; with G0=22 -> P(23).
			h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
				simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(22)),
			))
			h.queuePostConfirm(heaterEntity, "heat", 23, nil)
			res2 := h.act(heaterID, relReq("1"))
			expectOutcome(t, res2, homeassistant.OutcomeDone, "")
			if len(h.sim.Gets(heaterEntity)) != 1 {
				t.Fatalf("expected mandatory G0 after conflict, got %d G", len(h.sim.Gets(heaterEntity)))
			}
			assertPOST(t, h.sim.Posts()[1], heaterEntity, "23")
		})
	}
}

// Q04: the latest ordered stream target decides. An earlier conflicting value
// does not block a later match on the same subscription.
func TestThermostatLatestStreamTargetDecides(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
	done := make(chan homeassistant.ActionResult, 1)
	go func() { done <- h.act(heaterID, absReq("20.5")) }()

	held := waitHeld(t, heldP, "POST")
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 22}}))
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
	held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
		simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 20.5}),
	)))

	expectOutcome(t, <-done, homeassistant.OutcomeDone, "")
	if len(h.sim.Gets(heaterEntity)) != 0 {
		t.Fatalf("expected 0 G after the latest stream target matched, got %d", len(h.sim.Gets(heaterEntity)))
	}

	// The stream confirmed the write, so the next delta needs no G0.
	h.sim.ResetJournal()
	h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
	expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
	if len(h.sim.Gets(heaterEntity)) != 0 {
		t.Fatalf("expected 0 G0 after a stream-confirmed write, got %d", len(h.sim.Gets(heaterEntity)))
	}
	assertPOST(t, h.sim.Posts()[0], heaterEntity, "21.5")
}

// Contradictory metadata in POST blocks DONE even if WS matched the target.
func TestThermostatContradictoryRestMetadataBlocksDone(t *testing.T) {
	cases := []struct {
		name  string
		state string
		attrs map[string]any
	}{
		{"off", "off", map[string]any{"temperature": 20.5}},
		{"mode_switch_cool", "cool", map[string]any{"temperature": 20.5}},
		{"dual", "heat", map[string]any{"temperature": 20.5, "target_temp_low": 18}},
		{"unit_F", "heat", map[string]any{"temperature": 20.5, "temperature_unit": "°F"}},
		{"features_0", "heat", map[string]any{"temperature": 20.5, "supported_features": 0}},
		{"mode_not_in_list", "heat", map[string]any{"temperature": 20.5, "hvac_modes": []string{"cool"}}},
		{"narrowed_below_target", "heat", map[string]any{"temperature": 20.5, "max_temp": 20}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
			done := make(chan homeassistant.ActionResult, 1)
			go func() { done <- h.act(heaterID, absReq("20.5")) }()
			held := waitHeld(t, heldP, "POST")
			// Even if WS echoed 20.5, contradictory POST metadata must block DONE.
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
			held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
				simulator.ClimateStateJSON(heaterEntity, tc.state, tc.attrs),
			)))
			res := <-done
			if res.Outcome == homeassistant.OutcomeDone {
				t.Fatalf("contradictory POST metadata must not return DONE")
			}
			if len(h.sim.Gets(heaterEntity)) != 0 {
				t.Fatalf("must not issue confirming G after contradictory POST, got %d", len(h.sim.Gets(heaterEntity)))
			}
		})
	}
}

// Delta is not doubled; mismatched readback waits for timely WS; neighbor entity events are ignored.
func TestThermostatConfirmWaitAndNeighborIsolation(t *testing.T) {
	t.Run("C11_delta_not_doubled", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20, map[string]any{"max_temp": 22})
		res := h.act(heaterID, relReq("1"))
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "20")
	})

	t.Run("C12_G_mismatch_then_timely_S", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19, "max_temp": 22.5}),
		))
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq("20.5")) }()
		h.waitFor(time.Second, "confirming GET processed", func() bool {
			approval, ok := h.client.ThermostatApproval(heaterID)
			return ok && approval.Range.Max == "22.5"
		})
		h.live.Push(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
		if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("posts=%d gets=%d, want 1 and 1", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
		}
	})

	t.Run("C13_neighbor_S_does_not_confirm", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		heldG := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.actCtx(ctx, heaterID, absReq("20.5")) }()
		held := waitHeld(t, heldG, "G")
		// Guarantee the neighbor WS update is processed before G completes.
		h.pushAndWait(simulator.CompactChangeFrame(secondEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		held.Respond(simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19}),
		))
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
	})

	t.Run("confirming_G_contradictions_and_missing_target", func(t *testing.T) {
		cases := []struct {
			name     string
			state    string
			attrs    map[string]any
			wantCode string
		}{
			{"off", "off", map[string]any{"temperature": 20.5}, "DEVICE_OFF"},
			{"mode_switch_cool", "cool", map[string]any{"temperature": 20.5}, "INVALID_ACTION"},
			{"unit_F", "heat", map[string]any{"temperature": 20.5, "temperature_unit": "°F"}, "INTERNAL_ERROR"},
			{"features_0", "heat", map[string]any{"temperature": 20.5, "supported_features": 0}, "INVALID_ACTION"},
			{"narrowed_below_target", "heat", map[string]any{"temperature": 20.5, "max_temp": 20}, "DEVICE_UNREACHABLE"},
			{"missing_temperature", "heat", map[string]any{}, "DEVICE_UNREACHABLE"},
			{"non_numeric_temperature", "heat", map[string]any{"temperature": "bad"}, "DEVICE_UNREACHABLE"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := startHarness(t, harnessOpts{})
				h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
				h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
					simulator.ClimateStateJSON(heaterEntity, tc.state, tc.attrs),
				))
				res := h.act(heaterID, absReq("20.5"))
				expectOutcome(t, res, homeassistant.OutcomeUncertain, tc.wantCode)
			})
		}
	})

	t.Run("POST_400_bad_request_is_uncertain_internal_error", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusBadRequest, `{"message":"bad"}`))
		res := h.act(heaterID, absReq("20.5"))
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
		if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 0 {
			t.Fatalf("posts=%d gets=%d, want 1 and 0", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
		}
	})
}

// POST 401/403/404 final refusal; 5xx/reset uncertain; malformed POST/GET; redirects never followed; secret redaction.
func TestThermostatTransportAndFaults(t *testing.T) {
	t.Run("F01_POST_401_403_404_rejected_state_intact", func(t *testing.T) {
		for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
			h := startHarness(t, harnessOpts{})
			h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(code, ""))
			res := h.act(heaterID, absReq("20.5"))
			expectOutcome(t, res, homeassistant.OutcomeRejected, "INTERNAL_ERROR")
			if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 0 {
				t.Fatalf("code %d: posts=%d gets=%d", code, len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
			}
			if code == http.StatusUnauthorized {
				expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")
				if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 0 {
					t.Fatal("retried a rejected credential")
				}
				continue
			}
			// Permission or endpoint refusal leaves the authenticated base intact.
			h.queuePostConfirm(heaterEntity, "heat", 20, nil)
			res2 := h.act(heaterID, relReq("1"))
			expectOutcome(t, res2, homeassistant.OutcomeDone, "")
			if len(h.sim.Gets(heaterEntity)) != 0 {
				t.Fatalf("code %d: expected 0 G0 after rejected POST", code)
			}
			assertPOST(t, h.sim.Posts()[1], heaterEntity, "20")
		}
	})

	t.Run("F02_POST_5xx_204_reset_uncertain", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			resp     simulator.RESTResponse
			wantCode string
		}{
			{"204", simulator.StatusResponse(http.StatusNoContent, ""), "INTERNAL_ERROR"},
			{"500", simulator.StatusResponse(http.StatusInternalServerError, ""), "INTERNAL_ERROR"},
			{"503", simulator.StatusResponse(http.StatusServiceUnavailable, ""), "INTERNAL_ERROR"},
			{"504", simulator.StatusResponse(http.StatusGatewayTimeout, ""), "INTERNAL_ERROR"},
			{"reset", simulator.RESTResponse{ResetConn: true}, "DEVICE_UNREACHABLE"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := startHarness(t, harnessOpts{})
				h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", tc.resp)
				res := h.act(heaterID, absReq("20.5"))
				expectOutcome(t, res, homeassistant.OutcomeUncertain, tc.wantCode)
				if len(h.sim.Posts()) != 1 {
					t.Fatalf("must not auto-retry, posts=%d", len(h.sim.Posts()))
				}
			})
		}
	})

	t.Run("F03_malformed_POST_responses", func(t *testing.T) {
		const valid = `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.5}}`
		for _, body := range []string{
			`null`,
			valid,
			`[` + valid + `,` + valid + `]`,
			`[` + valid + `,{}]`,
			`[` + valid + `] trailing`,
		} {
			h := startHarness(t, harnessOpts{})
			h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(body))
			res := h.act(heaterID, absReq("20.5"))
			expectOutcome(t, res, homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
			if len(h.sim.Gets(heaterEntity)) != 0 {
				t.Fatalf("malformed POST should not run G")
			}
		}
	})

	t.Run("F04_readback_G_faults", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			resp     simulator.RESTResponse
			wantCode string
		}{
			{"404", simulator.StatusResponse(http.StatusNotFound, ""), "DEVICE_UNREACHABLE"},
			{"reset", simulator.RESTResponse{ResetConn: true}, "DEVICE_UNREACHABLE"},
			{"401", simulator.StatusResponse(http.StatusUnauthorized, ""), "INTERNAL_ERROR"},
			{"403", simulator.StatusResponse(http.StatusForbidden, ""), "INTERNAL_ERROR"},
			{"500", simulator.StatusResponse(http.StatusInternalServerError, ""), "INTERNAL_ERROR"},
			{"wrong_entity", simulator.JSONResponse(simulator.ClimateStateJSON(secondEntity, "heat", map[string]any{"temperature": 20.5})), "INTERNAL_ERROR"},
			{"bad_json", simulator.JSONResponse(`{bad`), "INTERNAL_ERROR"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := startHarness(t, harnessOpts{})
				h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
				h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, tc.resp)
				res := h.act(heaterID, absReq("20.5"))
				expectOutcome(t, res, homeassistant.OutcomeUncertain, tc.wantCode)
				if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 1 {
					t.Fatalf("posts=%d gets=%d", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
				}
			})
		}
	})

	t.Run("F05_redirects_never_followed", func(t *testing.T) {
		for _, code := range []int{301, 302, 303, 307, 308} {
			h := startHarness(t, harnessOpts{})
			loc := h.sim.URL() + "/redirect-trap"
			h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.RedirectResponse(code, loc))
			res := h.act(heaterID, absReq("20.5"))
			expectOutcome(t, res, homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
			assertNoUnexpected(t, h.sim)
		}
	})

	t.Run("F07_secret_redacted_and_truncated_body_rejected", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.RESTResponse{
			Status:        http.StatusOK,
			Body:          []byte(`[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20.5}}]`),
			TruncateExtra: 100,
		})
		res := h.act(heaterID, absReq("20.5"))
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
		if res.Err != nil && strings.Contains(res.Err.Error(), testToken) {
			t.Fatalf("token leaked in error: %v", res.Err)
		}
		if strings.Contains(h.client.String(), testToken) {
			t.Fatalf("token leaked in Client.String()")
		}
	})
}

// Discovery range descriptor reflects initial verified effective limits.
func TestThermostatDiscoveryRangeDescriptor(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	a, ok := h.client.ThermostatApproval(heaterID)
	if !ok {
		t.Fatalf("expected initial approval right after VerifySubscriptionUnit (Q11 A)")
	}
	if fmtRange(a) != "17..23/0.5" {
		t.Fatalf("approval=%s, want 17..23/0.5", fmtRange(a))
	}
	ranges := thermostat.Ranges(h.reg, map[string]thermostat.Approval{heaterID: a})
	r, ok := ranges(heaterID)
	if !ok || r != (device.Range{Min: "17", Max: "23", Precision: "0.5"}) {
		t.Fatalf("discovery range=%+v ok=%v", r, ok)
	}
}

func TestThermostatConfirmGetConflictBlocksDoneAndTriggersAmbiguity(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
	heldGet := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)

	done := make(chan homeassistant.ActionResult, 1)
	go func() { done <- h.act(heaterID, absReq("20.5")) }()

	g := waitHeld(t, heldGet, "confirm GET")
	// Push a conflicting target over WS while confirming GET is in flight, then
	// let GET report the requested target. The WS conflict must block DONE and
	// leave the thermostat ambiguous for the next action.
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 18}}))
	g.Respond(simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(20.5))))

	res := <-done
	expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")

	h.sim.ResetJournal()
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
		simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(18)),
	))
	h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
	expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")
	if got := len(h.sim.Gets(heaterEntity)); got != 1 {
		t.Fatalf("expected 1 preliminary G0 after conflict ambiguity, got %d", got)
	}
}

package homeassistant_test

import (
	"context"
	"net/http"
	"net/http/httptrace"
	"sync"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

// Pre-send cancel, stalled POST cancel, shared budget across POST+GET, and expiry before GET.
func TestThermostatBudgetAndCancellation(t *testing.T) {
	t.Run("T01_canceled_before_send", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		res := h.actCtx(ctx, heaterID, absReq("20.5"))
		expectOutcome(t, res, homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")
		if len(h.sim.Posts()) != 0 {
			t.Fatalf("canceled context still sent POST")
		}
	})

	t.Run("T02_stalled_POST_client_cancel_leaves_uncertain", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldCh := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.actCtx(ctx, heaterID, absReq("20.5")) }()

		held := waitHeld(t, heldCh, "POST")
		cancel()
		select {
		case <-held.Canceled():
		case <-time.After(time.Second):
			t.Fatalf("POST was not canceled on client cancellation")
		}
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")

		// Subsequent command must require G0 because outcome was uncertain.
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(20.5)),
		))
		h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
		res2 := h.act(heaterID, relReq("1"))
		expectOutcome(t, res2, homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("expected G0 after canceled POST, got %d", len(h.sim.Gets(heaterEntity)))
		}
		assertPOST(t, h.sim.Posts()[1], heaterEntity, "21.5")
	})

	t.Run("T03_shared_budget_across_P_and_stalled_G", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.RESTResponse{
			Status: http.StatusOK, Body: []byte(`[]`), Delay: 150 * time.Millisecond,
		})
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.RESTResponse{Hang: true})

		ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
		defer cancel()
		start := time.Now()
		res := h.actCtx(ctx, heaterID, absReq("20.5"))
		elapsed := time.Since(start)
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
		if elapsed > 700*time.Millisecond {
			t.Fatalf("G got a fresh budget instead of sharing caller deadline: %v", elapsed)
		}
		if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("posts=%d gets=%d, want 1 and 1", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
		}
	})

	t.Run("T04_budget_expires_during_POST_no_G_started", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
		defer cancel()
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.actCtx(ctx, heaterID, absReq("20.5")) }()

		held := waitHeld(t, heldP, "POST")
		<-held.Canceled()
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
		if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 0 {
			t.Fatalf("posts=%d gets=%d, want 1 and 0", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
		}
	})
}

// Pre-read + POST + readback + WS wait share one budget; repeating WS echoes are rejected under ambiguity.
func TestThermostatSharedBudgetAndEchoRejection(t *testing.T) {
	t.Run("non_repeating_S_confirms_within_budget", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		// Trigger Q05 C ambiguity with uncertain P(20.5) -> 504.
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
		h.sim.ResetJournal()

		// Now request =22 (never sent before on this subscription):
		// G0(19) -> P(22) empty -> G(19) -> WS S(22) within budget => DONE.
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity,
			simulator.RESTResponse{Status: http.StatusOK, Body: []byte(simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(19))), Delay: 50 * time.Millisecond},
			simulator.RESTResponse{Status: http.StatusOK, Body: []byte(simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19, "max_temp": 22.5})), Delay: 50 * time.Millisecond},
		)
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.RESTResponse{
			Status: http.StatusOK, Body: []byte(`[]`), Delay: 50 * time.Millisecond,
		})
		ctx, cancel := context.WithTimeout(t.Context(), 800*time.Millisecond)
		defer cancel()
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.actCtx(ctx, heaterID, absReq("22")) }()
		// Only the confirming GET narrows the approval. Wait for that evidence
		// so the WS match cannot cancel the GET before it reaches HA.
		h.waitFor(800*time.Millisecond, "confirming GET approval", func() bool {
			approval, ok := h.client.ThermostatApproval(heaterID)
			return ok && approval.Range.Max == "22.5"
		})
		h.pushTarget(22)
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
		if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 2 {
			t.Fatalf("posts=%d gets=%d, want 1 P and 2 G (G0+G)", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
		}
	})

	t.Run("repeating_S_echo_rejected_in_ambiguous_mode", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		// Trigger Q05 C ambiguity with uncertain P(20.5) -> 504.
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
		h.sim.ResetJournal()

		// New command ALSO requests =20.5 (possible delayed echo of the 504 write!).
		// G0(19) -> P(20.5) empty -> held G -> WS S(20.5) arrives (verified processed!) -> G(19).
		// Delayed echo S(20.5) MUST NOT confirm without REST proof!
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity,
			simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(19))),
		)
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")

		ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
		defer cancel()
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.actCtx(ctx, heaterID, absReq("20.5")) }()

		p := waitHeld(t, heldP, "POST")
		heldG := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)
		p.Respond(simulator.JSONResponse(`[]`))
		g := waitHeld(t, heldG, "G")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		g.Respond(simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19})))

		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
		if len(h.sim.Posts()) != 1 || len(h.sim.Gets(heaterEntity)) != 2 {
			t.Fatalf("posts=%d gets=%d, want 1 P and 2 G (G0+G)", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
		}
	})

	t.Run("expiry_in_G0_prevents_P", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
		h.sim.ResetJournal()

		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.RESTResponse{Hang: true})
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer cancel()
		res := h.actCtx(ctx, heaterID, absReq("22"))
		expectOutcome(t, res, homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")
		if len(h.sim.Posts()) != 0 || len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("posts=%d gets=%d, want 0 P and 1 G0", len(h.sim.Posts()), len(h.sim.Gets(heaterEntity)))
		}
	})
}

// Mismatched readback waits for timely WS, leaves late WS visible in query, and stops promptly on cancel.
func TestThermostatWaitAfterReadbackMismatch(t *testing.T) {
	t.Run("timely_S", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19, "max_temp": 22.5}),
		))
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq("20.5")) }()
		// Wait until G's mismatched response has been processed and narrowed the
		// approval, proving the action entered the post-G WebSocket wait loop.
		h.waitFor(time.Second, "confirming GET processed", func() bool {
			approval, ok := h.client.ThermostatApproval(heaterID)
			return ok && approval.Range.Max == "22.5"
		})
		start := time.Now()
		h.live.Push(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeDone, "")
		if time.Since(start) > 600*time.Millisecond {
			t.Fatalf("did not return immediately on S: %v", time.Since(start))
		}
	})

	t.Run("late_S_after_timeout_updates_query_without_changing_outcome", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19}),
		))
		ctx, cancel := context.WithTimeout(t.Context(), 180*time.Millisecond)
		defer cancel()
		res := h.actCtx(ctx, heaterID, absReq("20.5"))
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")

		// Late event still propagates to query (N02).
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		if got, _ := h.queryTarget(heaterEntity); got != "20.5" {
			t.Fatalf("late S not visible in query: got %s", got)
		}
	})

	t.Run("cancel_during_wait", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19, "max_temp": 22.5}),
		))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.actCtx(ctx, heaterID, absReq("20.5")) }()
		h.waitFor(time.Second, "confirming GET processed", func() bool {
			approval, ok := h.client.ThermostatApproval(heaterID)
			return ok && approval.Range.Max == "22.5"
		})
		start := time.Now()
		cancel()
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
		if time.Since(start) > 500*time.Millisecond {
			t.Fatalf("cancel did not stop wait promptly: %v", time.Since(start))
		}
	})
}

// Control-field changes or ABA returns after TLS before first HTTP byte cancel the plan.
func TestThermostatControlRevAndABABeforeWire(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(h *harness)
	}{
		{"target_changed", func(h *harness) {
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 22}}))
		}},
		{"ABA_target_19_22_19", func(h *harness) {
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 22}}))
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 19}}))
		}},
		{"ABA_mode_heat_off_heat", func(h *harness) {
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "off"}))
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "heat"}))
		}},
		{"hvac_modes_changed", func(h *harness) {
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"hvac_modes": []string{"heat", "cool", "off"}}}))
		}},
		{"limits_narrowed", func(h *harness) {
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"max_temp": 20}}))
		}},
		{"entity_removed", func(h *harness) {
			h.pushAndWait(simulator.CompactRemoveFrame(heaterEntity))
		}},
		{"disconnect", func(h *harness) {
			h.live.Drop()
			h.waitFor(2*time.Second, "stream disconnect", func() bool {
				return h.client.Snapshot().Generation() == 0
			})
		}},
		{"unit_changed_to_fahrenheit", func(h *harness) {
			h.sim.Queue(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON("°F")))
			if _, err := h.client.VerifySubscriptionUnit(t.Context(), h.client.Snapshot().Generation()); err != nil {
				t.Fatalf("VerifySubscriptionUnit: %v", err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			h.setPostConfirm(heaterEntity, "heat", 20.5, nil)

			var once sync.Once
			trace := &httptrace.ClientTrace{
				GotConn: func(httptrace.GotConnInfo) {
					once.Do(func() { tc.mutate(h) })
				},
			}
			ctx, cancel := homeassistant.WithBudget(httptrace.WithClientTrace(t.Context(), trace))
			defer cancel()
			res := h.actCtx(ctx, heaterID, absReq("20.5"))
			if res.Outcome != homeassistant.OutcomeNotSent {
				t.Fatalf("expected OutcomeNotSent after %s before wire, got Outcome=%v Code=%q", tc.name, res.Outcome, res.Code)
			}
			if len(h.sim.Posts()) != 0 {
				t.Fatalf("stale plan reached HA after %s: posts=%d", tc.name, len(h.sim.Posts()))
			}
		})
	}
}

// Canceling after net/http buffers headers (WroteHeaders) but before socket
// flush must remain OutcomeNotSent and not mark the thermostat ambiguous.
func TestThermostatCancelBeforeSocketFlushIsNotSent(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	h.setPostConfirm(heaterEntity, "heat", 20.5, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	trace := &httptrace.ClientTrace{
		WroteHeaders: func() { cancel() },
	}
	res := h.actCtx(httptrace.WithClientTrace(ctx, trace), heaterID, absReq("20.5"))
	expectOutcome(t, res, homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")
	if len(h.sim.Posts()) != 0 {
		t.Fatalf("canceled request reached HA: posts=%d", len(h.sim.Posts()))
	}

	// Next action must not require a preliminary G0 read.
	h.sim.ResetJournal()
	h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
	expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")
	if got := len(h.sim.Gets(heaterEntity)); got != 0 {
		t.Fatalf("unsent cancel triggered unexpected ambiguity G0 reads=%d", got)
	}
}

// Unrelated entity updates and room-only measurements after TLS before first HTTP byte do not cancel a valid plan.
func TestThermostatRoomOnlyAndUnrelatedUpdatesAllowPlan(t *testing.T) {
	cases := []struct {
		name  string
		frame simulator.Frame
	}{
		{"other_entity", simulator.CompactChangeFrame(secondEntity, map[string]any{"a": map[string]any{"temperature": 22}})},
		{"room_current_temperature", simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"current_temperature": 20.9}})},
		{"room_update_removing_absent_limit", simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"current_temperature": 20.9}}, "target_temp_low")},
		{"room_current_humidity", simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"current_humidity": 48}})},
		{"hvac_action", simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"hvac_action": "heating"}})},
		{"friendly_name", simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"friendly_name": "Heater"}})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)

			var once sync.Once
			trace := &httptrace.ClientTrace{
				GotConn: func(httptrace.GotConnInfo) {
					once.Do(func() { h.pushAndWait(tc.frame) })
				},
			}
			ctx, cancel := homeassistant.WithBudget(httptrace.WithClientTrace(t.Context(), trace))
			defer cancel()
			res := h.actCtx(ctx, heaterID, absReq("20.5"))
			expectOutcome(t, res, homeassistant.OutcomeDone, "")
			if len(h.sim.Posts()) != 1 {
				t.Fatalf("expected 1 POST when %s changed before wire, got %d", tc.name, len(h.sim.Posts()))
			}
			assertPOST(t, h.sim.Posts()[0], heaterEntity, "20.5")
		})
	}
}

// Mid-flight incompatibility blocks DONE; reconnect isolates old generation responses.
func TestThermostatMidFlightIncompatibilityAndReconnectIsolation(t *testing.T) {
	t.Run("W03_off_during_P_blocks_DONE", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq("20.5")) }()
		held := waitHeld(t, heldP, "POST")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "off"}))
		held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 20.5}),
		)))
		res := <-done
		if res.Outcome == homeassistant.OutcomeDone {
			t.Fatalf("must not return DONE when stream switched to off during P")
		}
	})

	t.Run("W05_reconnect_during_P_does_not_confirm_or_pollute_new_gen", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq("20.5")) }()
		held := waitHeld(t, heldP, "POST")

		// Reconnect with new full snapshot having target 20.5 and max_temp 23.
		h.reconnect(map[string]map[string]any{
			heaterEntity: {"s": "heat", "a": baseClimateAttrs(20.5)},
			secondEntity: {"s": "heat", "a": baseClimateAttrs(21)},
			sensorEntity: {"s": "20.4", "a": map[string]any{"unit_of_measurement": "°C"}},
		}, true)

		// Old POST replies late with 20.5 and narrower max_temp 20 from old generation!
		held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 20.5, "max_temp": 20}),
		)))
		res := <-done
		expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")

		// Q14 A / W05: Late response from closed subscription must NOT narrow new generation or require G0!
		h.sim.ResetJournal()
		h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
		res2 := h.act(heaterID, relReq("1"))
		expectOutcome(t, res2, homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 0 {
			t.Fatalf("new subscription should not need G0, got %d", len(h.sim.Gets(heaterEntity)))
		}
		assertPOST(t, h.sim.Posts()[0], heaterEntity, "21.5")
	})
}

// Pre-satisfied no-op loses currency during pre-read and must not return DONE.
func TestThermostatPreSatisfiedNoOpInvalidatedBeforeCompletion(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	// Enter ambiguous mode so =20.5 runs G0.
	h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
	expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
	h.sim.ResetJournal()

	heldG0 := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)
	done := make(chan homeassistant.ActionResult, 1)
	go func() { done <- h.act(heaterID, absReq("20.5")) }()
	held := waitHeld(t, heldG0, "G0")

	// While G0 is in flight, stream changes target to 22!
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 22}}))
	// G0 returns stale 20.5 matching the request.
	held.Respond(simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(20.5))))

	res := <-done
	if res.Outcome == homeassistant.OutcomeDone {
		t.Fatalf("stale G0 must not produce false no-op DONE after stream changed to 22")
	}
	if len(h.sim.Posts()) != 0 {
		t.Fatalf("expected 0 POST on stale G0 rejection, got %d", len(h.sim.Posts()))
	}
}

// Per-thermostat serialization with DEVICE_BUSY, parallel rooms, and query vs REST-base visibility.
func TestThermostatConcurrencyAndQueryVisibility(t *testing.T) {
	t.Run("D04_serialize_same_thermostat_and_busy_timeout", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldP1 := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done1 := make(chan homeassistant.ActionResult, 1)
		go func() { done1 <- h.act(heaterID, relReq("1")) }() // 19 -> 20
		p1 := waitHeld(t, heldP1, "P1")

		// Busy timeout while first command holds per-thermostat lock.
		shortCtx, shortCancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer shortCancel()
		busyRes := h.actCtx(shortCtx, heaterID, relReq("1"))
		expectOutcome(t, busyRes, homeassistant.OutcomeNotSent, "DEVICE_BUSY")

		// Another call waits for P1 to finish, then computes delta from confirmed 20 -> 21!
		done2 := make(chan homeassistant.ActionResult, 1)
		go func() { done2 <- h.act(heaterID, relReq("1")) }()
		time.Sleep(40 * time.Millisecond)

		h.queuePostConfirm(heaterEntity, "heat", 21, nil)
		p1.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 20}),
		)))

		expectOutcome(t, <-done1, homeassistant.OutcomeDone, "")
		expectOutcome(t, <-done2, homeassistant.OutcomeDone, "")
		posts := h.sim.Posts()
		if len(posts) != 2 {
			t.Fatalf("posts=%d, want 2", len(posts))
		}
		assertPOST(t, posts[0], heaterEntity, "20")
		assertPOST(t, posts[1], heaterEntity, "21")
	})

	t.Run("D05_independent_rooms_run_in_parallel", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldSlow := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		slowDone := make(chan homeassistant.ActionResult, 1)
		go func() { slowDone <- h.act(heaterID, absReq("20.5")) }()
		slow := waitHeld(t, heldSlow, "slow POST")

		// Second room completes while first room is blocked in HA!
		h.queuePostConfirm(secondEntity, "heat", 22, nil)
		fastRes := h.act(secondID, absReq("22"))
		expectOutcome(t, fastRes, homeassistant.OutcomeDone, "")

		slow.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 20.5}),
		)))
		expectOutcome(t, <-slowDone, homeassistant.OutcomeDone, "")
	})

	t.Run("N01_Q16A_query_follows_WS_while_next_delta_uses_REST_base", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")

		// Query still returns WS 19 before WS catches up (Q16 A).
		if got, _ := h.queryTarget(heaterEntity); got != "19" {
			t.Fatalf("query=%s, want 19 before WS catch-up", got)
		}
		// Next delta +1 uses confirmed REST base 20.5 -> P(21.5) (and no G0 yet because only 1 restAhead write was confirmed!).
		h.queuePostConfirm(heaterEntity, "heat", 21.5, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		assertPOST(t, h.sim.Posts()[1], heaterEntity, "21.5")
	})
}

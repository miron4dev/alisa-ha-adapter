package homeassistant_test

import (
	"context"
	"net/http"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const (
	writePath  = "/api/services/climate/set_temperature"
	heaterPath = "/api/states/" + heaterEntity
)

func (h *harness) holdHeaterRequest(method, path, target string) (*simulator.HeldRequest, <-chan homeassistant.ActionResult) {
	h.t.Helper()
	gate := h.sim.HoldNext(method, path)
	done := make(chan homeassistant.ActionResult, 1)
	go func() { done <- h.act(heaterID, absReq(target)) }()
	return waitHeld(h.t, gate, method), done
}

func (h *harness) pushTarget(target int) {
	h.t.Helper()
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": target}}))
}

func TestThermostatInterruptedCatchUp(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		beforeWire            bool
		updates               []int
		wantReads, wantWrites int
	}{
		{"rejected_after_conflict", false, []int{18}, 1, 1},
		{"unsent_after_conflict", true, []int{18}, 1, 1},
		{"conflict_before_catch_up", false, []int{18, 20}, 1, 1},
		{"normal_catch_up", false, []int{20}, 0, 0},
		{"manual_change_after_catch_up", false, []int{20, 18}, 0, 1},
		{"no_update", false, nil, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			h.queuePostConfirm(heaterEntity, "heat", 20, nil)
			expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeDone, "")
			h.sim.ResetJournal()
			if tc.beforeWire {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				trace := &httptrace.ClientTrace{GetConn: func(string) {
					h.pushTarget(tc.updates[0])
					cancel()
				}}
				ctx = httptrace.WithClientTrace(ctx, trace)
				expectOutcome(t, h.actCtx(ctx, heaterID, absReq("21")), homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")
				if len(h.sim.Posts()) != 0 {
					t.Fatal("stale plan was sent")
				}
			} else {
				held, done := h.holdHeaterRequest(http.MethodPost, writePath, "21")
				for _, v := range tc.updates {
					h.pushTarget(v)
				}
				held.Respond(simulator.StatusResponse(http.StatusForbidden, ""))
				expectOutcome(t, <-done, homeassistant.OutcomeRejected, "INTERNAL_ERROR")
			}

			h.sim.ResetJournal()
			if tc.wantReads > 0 {
				h.sim.Queue(http.MethodGet, heaterPath, simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(18))))
			}
			h.queuePostConfirm(heaterEntity, "heat", 20, nil)
			expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeDone, "")
			if got := len(h.sim.Gets(heaterEntity)); got != tc.wantReads {
				t.Fatalf("got %d reads, want %d", got, tc.wantReads)
			}
			if got := len(h.sim.Posts()); got != tc.wantWrites {
				t.Fatalf("got %d writes, want %d", got, tc.wantWrites)
			}
			if tc.wantWrites > 0 {
				assertPOST(t, h.sim.Posts()[0], heaterEntity, "20")
			}
		})
	}
}

func TestThermostatReplayBeforeAmbiguity(t *testing.T) {
	for _, source := range []string{"REST", "stream"} {
		t.Run(source, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			streamMatch := func() homeassistant.ActionResult {
				held, done := h.holdHeaterRequest(http.MethodPost, writePath, "20")
				h.pushTarget(20)
				held.Respond(simulator.JSONResponse("[]"))
				return <-done
			}
			if source == "REST" {
				h.queuePostConfirm(heaterEntity, "heat", 20, nil)
				expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeDone, "")
				h.pushTarget(20)
			} else {
				expectOutcome(t, streamMatch(), homeassistant.OutcomeDone, "")
			}
			h.sim.Queue(http.MethodPost, writePath, simulator.StatusResponse(http.StatusGatewayTimeout, ""))
			expectOutcome(t, h.act(heaterID, absReq("21")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
			h.pushTarget(19)
			h.sim.ResetJournal()
			// A repeated 20 could belong to the successful write before the timeout.
			h.sim.Queue(http.MethodGet, heaterPath,
				simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(19))),
				simulator.StatusResponse(http.StatusInternalServerError, ""))
			expectOutcome(t, streamMatch(), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
			if got := len(h.sim.Gets(heaterEntity)); got != 2 {
				t.Fatalf("got %d reads, want pre-read and readback", got)
			}
		})
	}
}

func TestThermostatRepeatedStreamTargetWithoutAmbiguity(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	for range 2 {
		held, done := h.holdHeaterRequest(http.MethodPost, writePath, "20")
		h.pushTarget(20)
		held.Respond(simulator.JSONResponse("[]"))
		expectOutcome(t, <-done, homeassistant.OutcomeDone, "")
		h.pushTarget(19)
	}
	if len(h.sim.Gets(heaterEntity)) != 0 {
		t.Fatal("ordinary stream confirmation triggered extra reads")
	}
}

func TestThermostatDisconnectedEvidence(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		t.Run(method, func(t *testing.T) {
			h := startHarness(t, harnessOpts{})
			path := writePath
			body := simulator.ClimateStateJSON(heaterEntity, "heat", cloneAttrs(baseClimateAttrs(20), map[string]any{"max_temp": 20}))
			if method == http.MethodGet {
				h.sim.Queue(http.MethodPost, writePath, simulator.JSONResponse("[]"))
				path = heaterPath
			} else {
				body = simulator.ServiceChangesJSON(body)
			}
			held, done := h.holdHeaterRequest(method, path, "20")
			// Keep the valid limit published just before disconnect, ignore the late one.
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"max_temp": 22}}))
			h.live.Drop()
			h.waitFor(time.Second, "disconnect", func() bool { return h.client.Snapshot().Generation() == 0 })
			held.Respond(simulator.JSONResponse(body))
			res := <-done
			expectOutcome(t, res, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
			a, ok := h.client.ThermostatApproval(heaterID)
			if !ok || a.Range.Max != "22" || res.Approval != a {
				t.Fatalf("approval=%+v action=%+v", a, res)
			}
		})
	}
}

func (h *harness) verifyUnit(unit string) {
	h.t.Helper()
	h.sim.Queue(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON(unit)))
	got, err := h.client.VerifySubscriptionUnit(h.t.Context(), h.client.Snapshot().Generation())
	if err != nil || got != unit {
		h.t.Fatalf("verify %q: got %q, err=%v", unit, got, err)
	}
}

func TestThermostatUnitReverification(t *testing.T) {
	t.Run("explicit_change_and_recovery", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.verifyUnit("°F")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"max_temp": 20}}))
		h.setPostConfirm(heaterEntity, "heat", 20, nil)
		r := h.act(heaterID, absReq("20"))
		expectOutcome(t, r, homeassistant.OutcomeNotSent, "INTERNAL_ERROR")
		if len(h.sim.Posts()) != 0 || r.Approval.Range.Max != "23" {
			t.Fatalf("used non-Celsius data: %+v", r)
		}
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "heat", "a": baseClimateAttrs(19)}))
		h.verifyUnit("°C")
		expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeDone, "")
	})
	t.Run("failed_refresh_keeps_verified_unit", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodGet, "/api/config", simulator.StatusResponse(http.StatusServiceUnavailable, ""))
		if _, err := h.client.VerifySubscriptionUnit(t.Context(), 1); err == nil {
			t.Fatal("expected verification error")
		}
		h.queuePostConfirm(heaterEntity, "heat", 20, nil)
		expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeDone, "")
	})
	t.Run("old_generation_cannot_revoke_new_one", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		gate := h.sim.HoldNext(http.MethodGet, "/api/config")
		done := make(chan error, 1)
		go func() { _, err := h.client.VerifySubscriptionUnit(t.Context(), 1); done <- err }()
		held := waitHeld(t, gate, "config")
		h.reconnect(map[string]map[string]any{heaterEntity: {"s": "heat", "a": baseClimateAttrs(19)}}, true)
		held.Respond(simulator.JSONResponse(simulator.ConfigUnitJSON("°F")))
		if err := <-done; err == nil {
			t.Fatal("accepted obsolete verification")
		}
		h.queuePostConfirm(heaterEntity, "heat", 20, nil)
		expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeDone, "")
	})
	t.Run("unit_change_during_write", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		held, done := h.holdHeaterRequest(http.MethodPost, writePath, "20")
		h.verifyUnit("°F")
		attrs := cloneAttrs(baseClimateAttrs(20), map[string]any{"max_temp": 20})
		body := simulator.ClimateStateJSON(heaterEntity, "heat", attrs)
		held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(body)))
		r := <-done
		if r.Outcome != homeassistant.OutcomeUncertain || r.Approval.Range.Max != "23" {
			t.Fatalf("accepted obsolete REST data: %+v", r)
		}
	})
}

func TestThermostatUnitChangeInvalidatesPendingReads(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	h.sim.Queue(http.MethodPost, writePath, simulator.StatusResponse(http.StatusGatewayTimeout, ""))
	expectOutcome(t, h.act(heaterID, absReq("21")), homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
	h.sim.ResetJournal()
	held, done := h.holdHeaterRequest(http.MethodGet, heaterPath, "20")
	h.verifyUnit("°F")
	h.verifyUnit("°C")
	held.Respond(simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", cloneAttrs(baseClimateAttrs(19), map[string]any{"max_temp": 20}))))
	res := <-done
	if res.Outcome != homeassistant.OutcomeNotSent || res.Approval.Range.Max != "23" || len(h.sim.Posts()) != 0 {
		t.Fatalf("pre-read survived a unit change: %+v", res)
	}
}

func TestThermostatOverlappingUnitChecks(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	gate := h.sim.HoldNext(http.MethodGet, "/api/config")
	done := make(chan error, 1)
	go func() { _, err := h.client.VerifySubscriptionUnit(t.Context(), 1); done <- err }()
	held := waitHeld(t, gate, "config")
	h.verifyUnit("°F")
	held.Respond(simulator.JSONResponse(simulator.ConfigUnitJSON("°C")))
	if err := <-done; err == nil {
		t.Error("accepted a superseded unit check")
	}
	h.queuePostConfirm(heaterEntity, "heat", 20, nil)
	expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "INTERNAL_ERROR")
	if len(h.sim.Posts()) != 0 {
		t.Fatal("sent a write despite latest verification returning Fahrenheit")
	}
}

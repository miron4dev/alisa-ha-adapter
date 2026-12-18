package homeassistant_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

// Both orderings of critical pairs: (POST, WS), (GET, WS), (narrow, widen), and (room-update, POST).
func TestThermostatCriticalPairsBothOrders(t *testing.T) {
	// Pair 1: (P, S) — S before POST 200 vs. POST 200 before S, with matching and conflicting values.
	t.Run("P_S_matching_S_before_P200", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq("20.5")) }()
		held := waitHeld(t, heldP, "POST")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		held.Respond(simulator.JSONResponse(`[]`))
		expectOutcome(t, <-done, homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 0 {
			t.Fatalf("expected 0 G, got %d", len(h.sim.Gets(heaterEntity)))
		}
	})

	t.Run("P_S_matching_P200_before_S", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		if len(h.sim.Gets(heaterEntity)) != 0 {
			t.Fatalf("expected 0 G, got %d", len(h.sim.Gets(heaterEntity)))
		}
	})

	t.Run("P_S_conflicting_S_before_P200", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		heldP := h.sim.HoldNext(http.MethodPost, "/api/services/climate/set_temperature")
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq("20.5")) }()
		held := waitHeld(t, heldP, "POST")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 22}}))
		held.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(
			simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 20.5}),
		)))
		expectOutcome(t, <-done, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")
	})

	t.Run("P_S_conflicting_P200_before_S", func(t *testing.T) {
		// Q04 A: Once action finished DONE, a later S does not retroactively change its reply,
		// but unexpected S while restAhead enters Q05 C ambiguity!
		h := startHarness(t, harnessOpts{})
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)
		expectOutcome(t, h.act(heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 22}}))
		h.sim.ResetJournal()
		h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
			simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(22)),
		))
		h.queuePostConfirm(heaterEntity, "heat", 23, nil)
		expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
		if len(h.sim.Gets(heaterEntity)) != 1 {
			t.Fatalf("expected mandatory G0 after conflicting S while restAhead")
		}
	})

	// Pair 2: (G, S) — S during G vs. G before S.
	t.Run("G_S_matching_S_during_G", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
		heldG := h.sim.HoldNext(http.MethodGet, "/api/states/"+heaterEntity)
		done := make(chan homeassistant.ActionResult, 1)
		go func() { done <- h.act(heaterID, absReq("20.5")) }()
		held := waitHeld(t, heldG, "G")
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"temperature": 20.5}}))
		expectOutcome(t, <-done, homeassistant.OutcomeDone, "")
		select {
		case <-held.Canceled():
		case <-time.After(time.Second):
			t.Fatalf("expected G canceled on matching S")
		}
	})

	t.Run("G_S_mismatched_G_before_matching_S", func(t *testing.T) {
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
		expectOutcome(t, <-done, homeassistant.OutcomeDone, "")
	})

	// Pair 3: (narrow, widen) across REST and WS in both orders (L06).
	t.Run("narrow_REST_then_WS_vs_WS_then_REST", func(t *testing.T) {
		// Order A: WS narrows max=20, REST narrows max=19 -> effective max 19.
		hA := startHarness(t, harnessOpts{})
		hA.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"max_temp": 20}}))
		hA.queuePostConfirm(heaterEntity, "heat", 18.5, map[string]any{"max_temp": 19})
		expectOutcome(t, hA.act(heaterID, absReq("18.5")), homeassistant.OutcomeDone, "")
		aA, _ := hA.client.ThermostatApproval(heaterID)
		if fmtRange(aA) != "17..19/0.5" {
			t.Fatalf("order A approval=%s, want 17..19/0.5", fmtRange(aA))
		}

		// Order B: REST narrows max=19, WS later says max=20 -> effective max still 19!
		hB := startHarness(t, harnessOpts{})
		hB.queuePostConfirm(heaterEntity, "heat", 18.5, map[string]any{"max_temp": 19})
		expectOutcome(t, hB.act(heaterID, absReq("18.5")), homeassistant.OutcomeDone, "")
		hB.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"max_temp": 20}}))
		aB, _ := hB.client.ThermostatApproval(heaterID)
		if fmtRange(aB) != "17..19/0.5" {
			t.Fatalf("order B approval=%s, want 17..19/0.5", fmtRange(aB))
		}
	})

	// Pair 4: (room-update, P) — room update before P vs. after TLS before first HTTP byte (W02).
	t.Run("room_update_before_and_during_TLS_both_allow_P", func(t *testing.T) {
		h := startHarness(t, harnessOpts{})
		h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"current_temperature": 20.7}}))
		h.queuePostConfirm(heaterEntity, "heat", 20.5, nil)

		var once sync.Once
		trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
			once.Do(func() {
				h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"current_temperature": 20.8}}))
			})
		}}
		ctx, cancel := homeassistant.WithBudget(httptrace.WithClientTrace(t.Context(), trace))
		defer cancel()
		expectOutcome(t, h.actCtx(ctx, heaterID, absReq("20.5")), homeassistant.OutcomeDone, "")
		if len(h.sim.Posts()) != 1 {
			t.Fatalf("expected 1 POST, got %d", len(h.sim.Posts()))
		}
	})
}

// Deterministic fixed-seed sequence exploration checking external contract invariants only.
func TestThermostatDeterministicFixedSeedExploration(t *testing.T) {
	const (
		seed1       = 0x34_00_18_01
		seed2       = 0x2026_12_16
		numRuns     = 30
		stepsPerRun = 5
	)
	rng := rand.New(rand.NewPCG(seed1, seed2))

	for run := range numRuns {
		h := startHarness(t, harnessOpts{})
		// External ground-truth bounds observed on verified °C subscriptions.
		tightMin := 17.0
		tightMax := 23.0
		sawUncertainOnGen := false
		wsTarget := 19.0
		wsMax := 23.0
		wsMin := 17.0
		var history []string

		for step := range stepsPerRun {
			op := rng.IntN(7)
			switch op {
			case 0, 1, 2: // Execute an absolute or relative command with a scripted REST outcome.
				h.sim.ResetJournal()
				isRel := op == 1
				var req thermostat.Request
				if isRel {
					deltas := []string{"-2", "-1", "0", "1", "2"}
					d := deltas[rng.IntN(len(deltas))]
					req = relReq(d)
					history = append(history, fmt.Sprintf("step%d:cmd(Δ%s)", step, d))
				} else {
					vals := []string{"16", "18.5", "19", "20.5", "21.5", "23", "24"}
					v := vals[rng.IntN(len(vals))]
					req = absReq(v)
					history = append(history, fmt.Sprintf("step%d:cmd(=%s)", step, v))
				}

				// Provide a valid G0 in case ambiguity requires it.
				g0Target := wsTarget
				h.sim.SetDefault(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
					simulator.ClimateStateJSON(heaterEntity, "heat", cloneAttrs(baseClimateAttrs(g0Target), map[string]any{
						"min_temp": wsMin, "max_temp": wsMax,
					})),
				))

				// Pick a REST POST outcome.
				postMode := rng.IntN(5)
				switch postMode {
				case 0: // Confirm with empty list -> G returns wsTarget (mismatch -> short timeout -> uncertain)
					h.sim.SetDefault(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(`[]`))
					history = append(history, "post:empty")
				case 1: // 504 uncertain
					h.sim.SetDefault(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusGatewayTimeout, ""))
					history = append(history, "post:504")
				case 2: // 403 rejected
					h.sim.SetDefault(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusForbidden, ""))
					history = append(history, "post:403")
				default: // Confirm directly via echo of requested target if absolute, else 20.5
					echoVal := 20.5
					if !isRel {
						if f, err := strconv.ParseFloat(string(req.Value), 64); err == nil {
							if f < tightMin {
								f = tightMin
							}
							if f > tightMax {
								f = tightMax
							}
							echoVal = f
						}
					}
					h.setPostConfirm(heaterEntity, "heat", echoVal, nil)
					history = append(history, fmt.Sprintf("post:confirm(%.1f)", echoVal))
				}

				wsBefore, _ := h.queryTarget(heaterEntity)
				ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
				res := h.actCtx(ctx, heaterID, req)
				cancel()

				posts := h.sim.Posts()
				gets := h.sim.Gets(heaterEntity)

				// Invariant I02 / Q07 A: at most 1 POST and at most 2 GETs (G0 + G).
				if len(posts) > 1 || len(gets) > 2 {
					t.Fatalf("run %d (%v): violated call bounds posts=%d gets=%d", run, history, len(posts), len(gets))
				}
				// Invariant I04 / I09: every POST temperature is strictly within [tightMin, tightMax].
				for _, p := range posts {
					var body map[string]any
					dec := json.NewDecoder(bytes.NewReader(p.Body))
					dec.UseNumber()
					if err := dec.Decode(&body); err != nil {
						t.Fatalf("run %d (%v): invalid POST JSON: %v", run, history, err)
					}
					f, err := strconv.ParseFloat(body["temperature"].(json.Number).String(), 64)
					if err != nil || f < tightMin || f > tightMax {
						t.Fatalf("run %d (%v): POST temperature %v outside [%v, %v]", run, history, f, tightMin, tightMax)
					}
				}
				// Invariant Q05 C / Q08 B: after uncertainty on this subscription, every valid command MUST issue G0 before P or DONE.
				if sawUncertainOnGen && (len(posts) > 0 || res.Outcome == homeassistant.OutcomeDone) && len(gets) == 0 {
					t.Fatalf("run %d (%v): missing mandatory G0 after uncertainty (posts=%d outcome=%v)", run, history, len(posts), res.Outcome)
				}
				// Invariant Q16 A: query view (WS snapshot) is never mutated by REST calls alone.
				wsAfter, _ := h.queryTarget(heaterEntity)
				if wsAfter != wsBefore {
					t.Fatalf("run %d (%v): REST mutated live WS query view from %s to %s", run, history, wsBefore, wsAfter)
				}
				if res.Outcome == homeassistant.OutcomeUncertain {
					sawUncertainOnGen = true
				}
				assertNoUnexpected(t, h.sim)

			case 3: // WS room-only update
				roomVal := 19.5 + float64(rng.IntN(10))*0.2
				h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
					"a": map[string]any{"current_temperature": roomVal},
				}))
				history = append(history, fmt.Sprintf("step%d:ws_room(%.1f)", step, roomVal))

			case 4: // WS target update
				targets := []float64{18, 19, 20, 20.5, 21.5}
				wsTarget = targets[rng.IntN(len(targets))]
				h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
					"a": map[string]any{"temperature": wsTarget},
				}))
				history = append(history, fmt.Sprintf("step%d:ws_target(%.1f)", step, wsTarget))

			case 5: // WS narrow or widen bounds
				if rng.IntN(2) == 0 && wsMax > wsMin+2 {
					wsMax -= 1.0
					if wsMax < tightMax {
						tightMax = wsMax
					}
					h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
						"a": map[string]any{"max_temp": wsMax},
					}))
					history = append(history, fmt.Sprintf("step%d:ws_narrow_max(%.1f)", step, wsMax))
				} else {
					wsMax = 23.0
					h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{
						"a": map[string]any{"max_temp": wsMax},
					}))
					history = append(history, fmt.Sprintf("step%d:ws_widen_max(%.1f)", step, wsMax))
				}

			case 6: // Reconnect with fresh full snapshot (resets ambiguity, preserves tight limits!)
				wsTarget = 19.5
				wsMin = 17.0
				wsMax = 23.0
				h.reconnect(map[string]map[string]any{
					heaterEntity: {"s": "heat", "a": cloneAttrs(baseClimateAttrs(wsTarget), map[string]any{"min_temp": wsMin, "max_temp": wsMax})},
					secondEntity: {"s": "heat", "a": baseClimateAttrs(21)},
					sensorEntity: {"s": "20.4", "a": map[string]any{"unit_of_measurement": "°C"}},
				}, true)
				sawUncertainOnGen = false
				history = append(history, fmt.Sprintf("step%d:reconnect", step))
			}
		}
	}
}

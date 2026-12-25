package homeassistant_test

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestActionHooksStagesAndPreWrite(t *testing.T) {
	h := startHarness(t, harnessOpts{})

	// 1. PreWrite denial on post_write aborts before socket write (0 POST, HandedOff=false).
	var seen []homeassistant.DispatchStage
	var handoffs atomic.Int32
	auth := func(ctx context.Context, check func() error) error {
		seen = append(seen, homeassistant.StageFromContext(ctx))
		return check()
	}
	hooks := homeassistant.ActionHooks{
		PreWrite: func(stage homeassistant.DispatchStage) error {
			if stage == homeassistant.StagePostWrite {
				return thermostat.ErrUnavailable
			}
			return nil
		},
		OnHandoff: func() { handoffs.Add(1) },
	}
	res := h.client.ExecuteThermostatActionWithHooks(context.Background(), auth, hooks, heaterID, absReq("21"))
	expectOutcome(t, res, homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")
	if res.HandedOff {
		t.Fatalf("expected HandedOff=false when PreWrite rejected post_write")
	}
	if handoffs.Load() != 0 || len(h.sim.Posts()) != 0 {
		t.Fatalf("handoffs=%d posts=%d, want 0/0", handoffs.Load(), len(h.sim.Posts()))
	}
	wantStages := []homeassistant.DispatchStage{
		homeassistant.StageQueued,
		homeassistant.StagePostDial,
		homeassistant.StagePostWrite,
	}
	if !slices.Equal(seen, wantStages) {
		t.Fatalf("stages=%v, want %v", seen, wantStages)
	}

	// 2. Successful write with empty POST list -> confirming G exercises g_dial and g_write.
	seen = nil
	h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse("[]"))
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 21})))
	hooks.PreWrite = func(homeassistant.DispatchStage) error { return nil }
	res = h.client.ExecuteThermostatActionWithHooks(context.Background(), auth, hooks, heaterID, absReq("21"))
	expectOutcome(t, res, homeassistant.OutcomeDone, "")
	if !res.HandedOff || handoffs.Load() != 1 {
		t.Fatalf("HandedOff=%v handoffs=%d, want true/1", res.HandedOff, handoffs.Load())
	}
	wantConfirm := []homeassistant.DispatchStage{
		homeassistant.StageQueued,
		homeassistant.StagePostDial,
		homeassistant.StagePostWrite,
		homeassistant.StageGDial,
		homeassistant.StageGWrite,
	}
	if !slices.Equal(seen, wantConfirm) {
		t.Fatalf("stages=%v, want %v", seen, wantConfirm)
	}

	// 3. Ambiguous follow-up triggers g0_dial and g0_write, then noop rejected by PreWrite.
	h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusInternalServerError, ""))
	res = h.client.ExecuteThermostatActionWithHooks(context.Background(), auth, hooks, heaterID, absReq("22"))
	expectOutcome(t, res, homeassistant.OutcomeUncertain, "INTERNAL_ERROR")
	if !res.HandedOff || handoffs.Load() != 2 {
		t.Fatalf("expected HandedOff=true on 500 after handoff, got %v / %d", res.HandedOff, handoffs.Load())
	}

	seen = nil
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 21})))
	hooks.PreWrite = func(stage homeassistant.DispatchStage) error {
		if stage == homeassistant.StageNoOp {
			return thermostat.ErrUnavailable
		}
		return nil
	}
	res = h.client.ExecuteThermostatActionWithHooks(context.Background(), auth, hooks, heaterID, absReq("21"))
	expectOutcome(t, res, homeassistant.OutcomeNotSent, "DEVICE_UNREACHABLE")
	if res.HandedOff {
		t.Fatalf("expected HandedOff=false on rejected noop")
	}
	wantNoOp := []homeassistant.DispatchStage{
		homeassistant.StageQueued,
		homeassistant.StageG0Dial,
		homeassistant.StageG0Write,
		homeassistant.StageNoOp,
	}
	if !slices.Equal(seen, wantNoOp) {
		t.Fatalf("stages=%v, want %v", seen, wantNoOp)
	}

	// 4. DispatchBarrier waits for an in-flight PreWrite holding stream.dispatch.RLock.
	inPreWrite := make(chan struct{})
	releasePreWrite := make(chan struct{})
	barrierDone := make(chan struct{})
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 21})))
	h.queuePostConfirm(heaterEntity, "heat", 22, nil)
	var wg sync.WaitGroup
	wg.Go(func() {
		hooksBlock := homeassistant.ActionHooks{
			PreWrite: func(stage homeassistant.DispatchStage) error {
				if stage == homeassistant.StagePostWrite {
					close(inPreWrite)
					<-releasePreWrite
				}
				return nil
			},
			OnHandoff: func() { handoffs.Add(1) },
		}
		r := h.client.ExecuteThermostatActionWithHooks(context.Background(), auth, hooksBlock, heaterID, absReq("22"))
		expectOutcome(t, r, homeassistant.OutcomeDone, "")
	})
	<-inPreWrite
	go func() {
		h.client.DispatchBarrier()
		close(barrierDone)
	}()
	select {
	case <-barrierDone:
		t.Fatalf("DispatchBarrier returned while PreWrite held stream.dispatch.RLock")
	default:
	}
	close(releasePreWrite)
	<-barrierDone
	wg.Wait()
	if handoffs.Load() != 3 {
		t.Fatalf("handoffs=%d, want 3", handoffs.Load())
	}
	if got := homeassistant.StageFromContext(context.Background()); got != "" {
		t.Fatalf("StageFromContext(bg)=%q, want empty", got)
	}
}

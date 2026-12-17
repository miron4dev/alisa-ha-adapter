package homeassistant_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestThermostatStreamOffDuringWriteRequiresFullRecovery(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	post, done := h.holdHeaterRequest(http.MethodPost, writePath, "21")
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "off"}))
	post.Respond(simulator.JSONResponse("[]"))
	expectOutcome(t, <-done, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")

	// A partial read cannot borrow the control metadata from before the shutdown.
	h.sim.ResetJournal()
	h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity,
		simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19})),
		simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(19))),
	)
	h.queuePostConfirm(heaterEntity, "heat", 20, nil)
	if r := h.act(heaterID, relReq("1")); r.Outcome != homeassistant.OutcomeNotSent || len(h.sim.Posts()) != 0 {
		t.Fatalf("partial read after off allowed a write: %+v", r)
	}
	expectOutcome(t, h.act(heaterID, relReq("1")), homeassistant.OutcomeDone, "")
	assertPOST(t, h.sim.Posts()[0], heaterEntity, "20")
}

func TestThermostatOrdinaryOffAndOnNeedsNoRead(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "off"}))
	expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "DEVICE_OFF")
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "heat"}))
	h.queuePostConfirm(heaterEntity, "heat", 20, nil)
	expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeDone, "")
	if len(h.sim.Gets(heaterEntity)) != 0 || len(h.sim.Posts()) != 1 {
		t.Fatal("ordinary off/on cycle should only send a single POST after turning on")
	}
}

func TestThermostatStreamRecoveryAfter404(t *testing.T) {
	for _, tc := range []struct {
		name, omit     string
		configuredStep json.Number
		recover        bool
	}{
		{"missing_target", "temperature", "", false},
		{"missing_step", "target_temp_step", "", false},
		{"configured_step", "target_temp_step", "1", true},
		{"full_state", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			devices := defaultDevices()
			devices[0].Step = tc.configuredStep
			h := startHarness(t, harnessOpts{devices: devices})
			h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse("[]"))
			h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.StatusResponse(http.StatusNotFound, ""))
			expectOutcome(t, h.act(heaterID, absReq("21")), homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")

			// A change patch leaves omitted fields in the snapshot. Only fresh
			// fields or a configured step can establish eligibility after 404.
			attrs := baseClimateAttrs(19)
			delete(attrs, tc.omit)
			h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "heat", "a": attrs}))
			h.sim.ResetJournal()
			h.sim.Queue(http.MethodGet, "/api/states/"+heaterEntity, simulator.JSONResponse(
				simulator.ClimateStateJSON(heaterEntity, "heat", map[string]any{"temperature": 19}),
			))
			h.queuePostConfirm(heaterEntity, "heat", 20, nil)
			r := h.act(heaterID, relReq("1"))
			if len(h.sim.Gets(heaterEntity)) != 1 {
				t.Fatal("recovery must preserve the mandatory pre-read after an uncertain write")
			}
			if !tc.recover {
				if r.Outcome != homeassistant.OutcomeNotSent || len(h.sim.Posts()) != 0 {
					t.Fatalf("incomplete patch restored eligibility: %+v", r)
				}
				return
			}
			expectOutcome(t, r, homeassistant.OutcomeDone, "")
			assertPOST(t, h.sim.Posts()[0], heaterEntity, "20")
		})
	}
}

func TestThermostatRoomUpdateAfterFullRecovery(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	post, done := h.holdHeaterRequest(http.MethodPost, writePath, "21")
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "off"}))
	post.Respond(simulator.JSONResponse("[]"))
	expectOutcome(t, <-done, homeassistant.OutcomeUncertain, "DEVICE_UNREACHABLE")

	// The full pre-read establishes heat. A later room reading does not
	// report the old off state again, even if the WS snapshot retains it.
	h.sim.Queue(http.MethodGet, heaterPath, simulator.JSONResponse(simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(19))))
	post, done = h.holdHeaterRequest(http.MethodPost, writePath, "20")
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"a": map[string]any{"current_temperature": 20.7}}))
	body := simulator.ClimateStateJSON(heaterEntity, "heat", baseClimateAttrs(20))
	post.Respond(simulator.JSONResponse(simulator.ServiceChangesJSON(body)))
	expectOutcome(t, <-done, homeassistant.OutcomeDone, "")
}

func TestThermostatOffDuringRefusedWrite(t *testing.T) {
	h := startHarness(t, harnessOpts{})
	post, done := h.holdHeaterRequest(http.MethodPost, writePath, "21")
	h.pushAndWait(simulator.CompactChangeFrame(heaterEntity, map[string]any{"s": "off"}))
	post.Respond(simulator.StatusResponse(http.StatusForbidden, ""))
	expectOutcome(t, <-done, homeassistant.OutcomeRejected, "INTERNAL_ERROR")

	// The refused POST left no uncertainty. Use the live off state directly.
	expectOutcome(t, h.act(heaterID, absReq("20")), homeassistant.OutcomeNotSent, "DEVICE_OFF")
	if len(h.sim.Gets(heaterEntity)) != 0 {
		t.Fatal("unnecessary read after rejection")
	}
}

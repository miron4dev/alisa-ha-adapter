package homeassistant_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const (
	testToken    = "synthetic-ha-token"
	heaterID     = "heater"
	heaterEntity = "climate.heater"
	secondID     = "bedroom"
	secondEntity = "climate.bedroom"
	sensorID     = "room"
	sensorEntity = "sensor.room_temp"
)

func baseClimateAttrs(target any) map[string]any {
	return map[string]any{
		"temperature":         target,
		"current_temperature": 20.4,
		"min_temp":            17,
		"max_temp":            23,
		"target_temp_step":    0.5,
		"supported_features":  1,
		"hvac_modes":          []string{"heat", "off"},
	}
}

func cloneAttrs(base map[string]any, overrides map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(overrides))
	maps.Copy(out, base)
	maps.Copy(out, overrides)
	return out
}

func defaultDevices() []config.Device {
	return []config.Device{
		{
			ID:     heaterID,
			Type:   config.Thermostat,
			Name:   "Heater",
			Room:   "Living room",
			Entity: heaterEntity,
			Min:    "16",
			Max:    "24",
		},
		{
			ID:     secondID,
			Type:   config.Thermostat,
			Name:   "Bedroom heater",
			Room:   "Bedroom",
			Entity: secondEntity,
			Min:    "15",
			Max:    "25",
		},
		{
			ID:   sensorID,
			Type: config.ClimateSensor,
			Name: "Room sensor",
			Room: "Living room",
			Properties: map[string]config.Reading{
				"temperature": {Primary: config.Selector{Entity: sensorEntity}},
			},
		},
	}
}

func absReq(val string) thermostat.Request {
	return thermostat.Request{
		Capability: "devices.capabilities.range",
		Instance:   "temperature",
		Value:      json.RawMessage(val),
	}
}

func absFalseReq(val string) thermostat.Request {
	return thermostat.Request{
		Capability: "devices.capabilities.range",
		Instance:   "temperature",
		Value:      json.RawMessage(val),
		Relative:   json.RawMessage("false"),
	}
}

func relReq(val string) thermostat.Request {
	return thermostat.Request{
		Capability: "devices.capabilities.range",
		Instance:   "temperature",
		Value:      json.RawMessage(val),
		Relative:   json.RawMessage("true"),
	}
}

type harness struct {
	t      *testing.T
	sim    *simulator.Controlled
	reg    *device.Registry
	client *homeassistant.Client
	live   *simulator.LiveSession

	cancelStream context.CancelFunc
	streamDone   chan struct{}

	mu      sync.Mutex
	updates []homeassistant.StreamUpdate
	notify  chan struct{}
}

type harnessOpts struct {
	devices          []config.Device
	initialEntities  map[string]map[string]any
	unit             string
	skipUnitVerify   bool
	approvals        map[string]thermostat.Approval
	expectRestoreErr bool
}

func startHarness(t *testing.T, opts harnessOpts) *harness {
	t.Helper()
	devs := opts.devices
	if len(devs) == 0 {
		devs = defaultDevices()
	}
	reg, err := device.Compile(devs)
	if err != nil {
		t.Fatalf("compile registry: %v", err)
	}
	sim := simulator.NewControlled(testToken)
	unit := opts.unit
	if unit == "" {
		unit = "°C"
	}
	sim.SetDefault(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON(unit)))

	entities := opts.initialEntities
	if entities == nil {
		entities = map[string]map[string]any{
			heaterEntity: {"s": "heat", "a": baseClimateAttrs(19)},
			secondEntity: {"s": "heat", "a": baseClimateAttrs(21)},
			sensorEntity: {"s": "20.4", "a": map[string]any{"unit_of_measurement": "°C"}},
		}
	}
	live := sim.AddLiveSession(simulator.CompactAddFrame(entities))

	client, err := homeassistant.New(config.HomeAssistant{
		URL:   sim.URL(),
		Token: testToken,
		Roots: sim.Roots(),
	}, reg)
	if err != nil {
		sim.Close()
		t.Fatalf("new HA client: %v", err)
	}

	if opts.approvals != nil {
		restoreErr := client.RestoreApprovals(opts.approvals)
		if opts.expectRestoreErr {
			if restoreErr == nil {
				sim.Close()
				t.Fatalf("expected RestoreApprovals error, got nil")
			}
		} else if restoreErr != nil {
			sim.Close()
			t.Fatalf("RestoreApprovals failed: %v", restoreErr)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	h := &harness{
		t:            t,
		sim:          sim,
		reg:          reg,
		client:       client,
		live:         live,
		cancelStream: cancel,
		streamDone:   make(chan struct{}),
		notify:       make(chan struct{}, 1),
	}
	go func() {
		defer close(h.streamDone)
		_ = client.RunStream(ctx, func(u homeassistant.StreamUpdate) {
			h.mu.Lock()
			h.updates = append(h.updates, u)
			h.mu.Unlock()
			select {
			case h.notify <- struct{}{}:
			default:
			}
		})
	}()

	t.Cleanup(func() {
		cancel()
		sim.Close()
		<-h.streamDone
	})

	h.waitFor(3*time.Second, "initial stream generation 1", func() bool {
		return h.client.Snapshot().Generation() == 1
	})

	if !opts.skipUnitVerify {
		vctx, vcancel := homeassistant.WithBudget(t.Context())
		defer vcancel()
		if _, err := h.client.VerifySubscriptionUnit(vctx, 1); err != nil {
			t.Fatalf("VerifySubscriptionUnit(1): %v", err)
		}
	}
	return h
}

func (h *harness) waitFor(timeout time.Duration, desc string, pred func() bool) {
	h.t.Helper()
	if pred() {
		return
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-h.notify:
			if pred() {
				return
			}
		case <-ticker.C:
			if pred() {
				return
			}
		case <-deadline.C:
			h.t.Fatalf("timed out waiting for %s", desc)
		}
	}
}

func (h *harness) updateCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.updates)
}

func (h *harness) pushAndWait(frame simulator.Frame) {
	h.t.Helper()
	before := h.updateCount()
	h.live.Push(frame)
	h.waitFor(2*time.Second, "stream update after push", func() bool {
		return h.updateCount() > before
	})
}

func (h *harness) queryTarget(entity string) (string, bool) {
	e, ok := h.client.Snapshot().Entity(entity)
	if !ok {
		return "", false
	}
	raw, ok := e.Attributes["temperature"]
	if !ok {
		return "", false
	}
	return string(raw), true
}

func (h *harness) queryRoomTemp(entity string) (string, bool) {
	e, ok := h.client.Snapshot().Entity(entity)
	if !ok {
		return "", false
	}
	raw, ok := e.Attributes["current_temperature"]
	if !ok {
		return "", false
	}
	return string(raw), true
}

func allowWrite(_ context.Context, check func() error) error { return check() }

func (h *harness) act(devID string, req thermostat.Request) homeassistant.ActionResult {
	h.t.Helper()
	ctx, cancel := homeassistant.WithBudget(h.t.Context())
	defer cancel()
	return h.client.ExecuteThermostatAction(ctx, allowWrite, devID, req)
}

func (h *harness) actCtx(ctx context.Context, devID string, req thermostat.Request) homeassistant.ActionResult {
	h.t.Helper()
	return h.client.ExecuteThermostatAction(ctx, allowWrite, devID, req)
}

func (h *harness) setPostConfirm(entity, state string, target any, extraAttrs map[string]any) {
	attrs := map[string]any{"temperature": target}
	maps.Copy(attrs, extraAttrs)
	body := simulator.ServiceChangesJSON(simulator.ClimateStateJSON(entity, state, attrs))
	h.sim.SetDefault(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(body))
}

func (h *harness) queuePostConfirm(entity, state string, target any, extraAttrs map[string]any) {
	attrs := map[string]any{"temperature": target}
	maps.Copy(attrs, extraAttrs)
	body := simulator.ServiceChangesJSON(simulator.ClimateStateJSON(entity, state, attrs))
	h.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(body))
}

func (h *harness) reconnect(entities map[string]map[string]any, verifyUnit bool) *simulator.LiveSession {
	h.t.Helper()
	oldGen := h.client.Snapshot().Generation()
	next := h.sim.AddLiveSession(simulator.CompactAddFrame(entities))
	h.live.Drop()
	h.live = next
	h.waitFor(5*time.Second, "reconnect new generation", func() bool {
		return h.client.Snapshot().Generation() > oldGen
	})
	if verifyUnit {
		vctx, vcancel := homeassistant.WithBudget(h.t.Context())
		defer vcancel()
		gen := h.client.Snapshot().Generation()
		if _, err := h.client.VerifySubscriptionUnit(vctx, gen); err != nil {
			h.t.Fatalf("VerifySubscriptionUnit(%d): %v", gen, err)
		}
	}
	return next
}

// assertPOST validates the exact HA REST payload contract:
// only entity_id and numeric temperature, no hvac_mode, no duplicate keys,
// JSON Content-Type, and Bearer token.
func assertPOST(t *testing.T, req simulator.RESTRequest, wantEntity, wantTemp string) {
	t.Helper()
	if req.Method != http.MethodPost || req.Path != "/api/services/climate/set_temperature" {
		t.Fatalf("unexpected POST target: %s %s", req.Method, req.Path)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer "+testToken {
		t.Fatalf("wrong Authorization header: %q", got)
	}
	if ct := req.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("wrong Content-Type: %q", ct)
	}
	dec := json.NewDecoder(bytes.NewReader(req.Body))
	dec.UseNumber()
	var fields map[string]any
	if err := dec.Decode(&fields); err != nil {
		t.Fatalf("invalid POST JSON %q: %v", string(req.Body), err)
	}
	if len(fields) != 2 {
		t.Fatalf("POST body must contain only entity_id and temperature, got %q", string(req.Body))
	}
	if fields["entity_id"] != wantEntity {
		t.Fatalf("POST entity_id = %v, want %q", fields["entity_id"], wantEntity)
	}
	num, ok := fields["temperature"].(json.Number)
	if !ok {
		t.Fatalf("POST temperature must be JSON number, got %T (%v)", fields["temperature"], fields["temperature"])
	}
	if num.String() != wantTemp {
		t.Fatalf("POST temperature = %s, want %s (raw: %s)", num.String(), wantTemp, string(req.Body))
	}
	// Ensure no duplicate keys in the raw JSON body.
	if strings.Count(string(req.Body), `"entity_id"`) != 1 || strings.Count(string(req.Body), `"temperature"`) != 1 {
		t.Fatalf("duplicate key in POST body: %s", string(req.Body))
	}
}

func assertNoUnexpected(t *testing.T, sim *simulator.Controlled) {
	t.Helper()
	if unexp := sim.UnexpectedREST(); len(unexp) != 0 {
		t.Fatalf("unexpected REST calls: %+v", unexp)
	}
}

func waitHeld(t *testing.T, ch <-chan *simulator.HeldRequest, desc string) *simulator.HeldRequest {
	t.Helper()
	select {
	case req := <-ch:
		return req
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for held %s", desc)
		return nil
	}
}

func expectOutcome(t *testing.T, res homeassistant.ActionResult, wantOutcome homeassistant.ActionOutcome, wantCode string) {
	t.Helper()
	if res.Outcome != wantOutcome || res.Code != wantCode {
		t.Fatalf("got Outcome=%v Code=%q Err=%v; want Outcome=%v Code=%q",
			res.Outcome, res.Code, res.Err, wantOutcome, wantCode)
	}
}

func fmtRange(a thermostat.Approval) string {
	return fmt.Sprintf("%s..%s/%s", a.Range.Min, a.Range.Max, a.Range.Precision)
}

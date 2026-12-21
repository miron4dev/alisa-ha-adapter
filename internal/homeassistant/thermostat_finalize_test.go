package homeassistant

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

func pendingWrite(t *testing.T, handler http.HandlerFunc) (*Client, *thermostatState, thermostatBasis, *activeWrite) {
	t.Helper()
	c := testClient(t, handler)
	plan, snap := planned(t, c)
	ts := c.stream.thermostats[heater]
	ts.verifiedGen = snap.generation
	ts.approved = plan.Approval
	w := ts.beginWriteLocked(snap.generation, plan, "heat")
	return c, ts, thermostatBasis{snap, ts.unitRev}, w
}

func heaterUpdate(t *testing.T, c *Client, attrs string) *liveSnapshot {
	t.Helper()
	snap := c.Snapshot()
	data := `{"c":{"climate.heater":{"+":{"a":` + attrs + `}}}}`
	next, _, err := apply(c.registry, &snap, snap.Generation(), []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	return &liveSnapshot{Snapshot: *next}
}

func TestLateUpdateBeforeFinalization(t *testing.T) {
	for _, tc := range []struct {
		name, attrs, max string
		want             ActionOutcome
	}{
		{"narrower_limit", `{"max_temp":20}`, "20", OutcomeUncertain},
		{"conflicting_target", `{"temperature":18}`, "23", OutcomeUncertain},
		{"disconnect", "", "23", OutcomeUncertain},
		{"room_only", `{"current_temperature":18}`, "23", OutcomeDone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ts, basis, w := pendingWrite(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
			changed := &climate.Entity{State: "heat", Attributes: fields{"temperature": json.RawMessage(w.target)}}
			outcome, src, err := c.confirmThermostatWrite(t.Context(), allowWrite, heater, ts, basis, w.plan, w.mode, changed, w)
			if outcome != OutcomeDone || src != confirmREST || err != nil {
				t.Fatalf("expected provisional REST confirmation, got %v %v %v", outcome, src, err)
			}
			var next *liveSnapshot
			if tc.attrs != "" {
				next = heaterUpdate(t, c, tc.attrs)
			}
			c.stream.publish(next)
			result := c.finishThermostatWrite(t.Context(), heater, ts, basis, w, outcome, src, err)
			if result.Outcome != tc.want || result.Approval.Range.Max != tc.max || ts.inFlight != nil {
				t.Fatalf("unexpected final result: %+v", result)
			}
			if tc.want == OutcomeUncertain && (result.Target != "" || result.Code != "DEVICE_UNREACHABLE" || !ts.targetAmbiguous || ts.restAhead) {
				t.Fatalf("conflict retained success or a trusted target: %+v", result)
			}
		})
	}
}

// Return the complete response bytes and synchronize cancellation at EOF,
// before the caller can process the readback. No timing assumptions.
type readbackTransport struct {
	body  string
	onEOF func()
}

func (rt readbackTransport) transport(*actionGuard, *http.Request) http.RoundTripper { return rt }

func (rt readbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body := readbackReader(func(p []byte) (int, error) {
		n := copy(p, rt.body)
		rt.onEOF()
		<-req.Context().Done()
		return n, io.EOF
	})
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
}

type readbackReader func([]byte) (int, error)

func (read readbackReader) Read(p []byte) (int, error) { return read(p) }

func TestCanceledPreReadRetainsLimits(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	plan, snap := planned(t, c)
	ts := c.stream.thermostats[heater]
	ts.verifiedGen = snap.generation
	ts.approved = plan.Approval
	ts.targetAmbiguous = true
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.actionTransport = readbackTransport{
		body:  `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20,"max_temp":20}}`,
		onEOF: cancel,
	}.transport
	// A canceled pre-read may narrow the range but cannot authorize a no-op.
	got := c.ExecuteThermostatAction(ctx, allowWrite, "heater", thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("20"),
	})
	if got.Outcome != OutcomeNotSent || !errors.Is(got.Err, context.Canceled) ||
		got.Approval.Range.Max != "20" || ts.currentApproval().Range.Max != "20" {
		t.Fatalf("unexpected canceled pre-read: %+v", got)
	}
}

func TestCanceledConfirmationRetainsLimits(t *testing.T) {
	for _, tc := range []struct {
		name         string
		cancelParent bool
	}{
		{"matching_stream", false},
		{"caller_canceled", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The next action sees a wider maximum again. It must still be
			// clamped to the narrower limit learned from the canceled GET.
			c, ts, basis, w := pendingWrite(t, func(rw http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodGet {
					io.WriteString(rw, `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":19,"max_temp":23}}`)
					return
				}
				var write thermostat.Write
				if json.NewDecoder(req.Body).Decode(&write) != nil || write.Temperature != "20" {
					t.Errorf("unexpected follow-up write: %+v", write)
				}
				io.WriteString(rw, `[{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":20}}]`)
			})
			ctx, cancel := WithBudget(t.Context())
			defer cancel()
			match := heaterUpdate(t, c, `{"temperature":20.5}`)
			transport := c.actionTransport
			c.actionTransport = readbackTransport{
				body: `{"entity_id":"climate.heater","state":"heat","attributes":{"temperature":19,"max_temp":20}}`,
				onEOF: func() {
					if tc.cancelParent {
						cancel()
					} else {
						c.stream.publish(match)
					}
				},
			}.transport
			outcome, src, err := c.confirmThermostatWrite(ctx, allowWrite, heater, ts, basis, w.plan, w.mode, nil, w)
			result := c.finishThermostatWrite(ctx, heater, ts, basis, w, outcome, src, err)
			if result.Outcome != OutcomeUncertain || result.Approval.Range.Max != "20" || ts.currentApproval().Range.Max != "20" {
				t.Fatalf("lost completed readback: %+v", result)
			}
			if tc.cancelParent && !errors.Is(result.Err, context.Canceled) {
				t.Fatalf("lost parent cancellation: %v", result.Err)
			}
			c.actionTransport = transport
			next := c.ExecuteThermostatAction(t.Context(), allowWrite, "heater", thermostat.Request{
				Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("22"),
			})
			if next.Outcome != OutcomeDone || next.Target != "20" || next.Approval.Range.Max != "20" {
				t.Fatalf("follow-up ignored the narrower limit: %+v", next)
			}
		})
	}
}

// A canceled transport may end a partial HTTP body with EOF. The decoder
// cannot establish a malformed HA response from that prefix.
func TestCanceledPartialServiceBody(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	plan, basis := planned(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.actionTransport = readbackTransport{body: "[", onEOF: cancel}.transport
	if _, err := c.setTemperature(ctx, "heater", plan, basis, allowWrite, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation on incomplete service body: %v", err)
	}
}

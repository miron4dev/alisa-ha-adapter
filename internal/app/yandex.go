package app

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const (
	maxQueryBody    = 64 << 10
	rangeCapability = "devices.capabilities.range"
)

type queryRequest struct {
	Devices []struct {
		ID     string         `json:"id"`
		Custom jsontext.Value `json:"custom_data"`
	} `json:"devices"`
}

type queryDevice struct {
	ID           string                `json:"id"`
	Capabilities []queryCapability     `json:"capabilities,omitempty"`
	Properties   []climate.Measurement `json:"properties,omitempty"`
	ErrorCode    string                `json:"error_code,omitempty"`
}

type queryCapability struct {
	Type  string `json:"type"`
	State any    `json:"state"`
}

type rangeQueryState struct {
	Instance device.Property `json:"instance"`
	Value    json.Number     `json:"value"`
}

func (a *adapter) authorizeUser(ctx context.Context, id oauth.Identity) error {
	if a.grants == nil {
		return oauth.ErrDenied
	}
	return a.grants.Dispatch(ctx, id, func() error { return nil })
}

// Recheck the original bearer after all waits, including descriptor updates.
// Refresh can invalidate it without canceling the request context.
func (a *adapter) writeAuthorizedJSON(ctx context.Context, w http.ResponseWriter, id oauth.Identity, body []byte) {
	if err := a.authorizeUser(ctx, id); err != nil {
		writeAuthError(ctx, w, err)
		return
	}
	writeJSONBody(w, body)
}

func writeJSONBody(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body) //nolint:gosec // JSON-encoded API response with Content-Type: application/json and X-Content-Type-Options: nosniff.
}

func writeAuthError(ctx context.Context, w http.ResponseWriter, err error) {
	// A store wait may return ctx.Err() while OAuth supplies the reason
	// through context.Cause. Only a genuine denial warrants a challenge.
	cause := context.Cause(ctx)
	denied := errors.Is(err, oauth.ErrDenied) || (errors.Is(err, context.Canceled) && errors.Is(cause, oauth.ErrDenied))
	if denied && (cause == nil || errors.Is(cause, oauth.ErrDenied)) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

// discovery serves GET /v1.0/user/devices from the compiled registry and
// persisted/validated thermostat approvals. It never contacts HA and never
// truncates responses.
func (a *adapter) discovery(w http.ResponseWriter, r *http.Request, id oauth.Identity) {
	reqID := r.Header.Get("X-Request-Id")
	if reqID == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := a.authorizeUser(r.Context(), id); err != nil {
		writeAuthError(r.Context(), w, err)
		return
	}
	if a.broker != nil {
		if _, confirmed := a.brokerConfirmed(); !confirmed {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}
	a.descriptorMu.Lock()
	approvals, changed, err := a.syncLimits(r.Context())
	if err != nil {
		a.descriptorMu.Unlock()
		if authErr := a.authorizeUser(r.Context(), id); authErr != nil {
			writeAuthError(r.Context(), w, authErr)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ranges := thermostat.Ranges(a.reg, approvals)
	body, fp, err := a.reg.DiscoveryWithFingerprint(reqID, ranges)
	if err != nil {
		a.descriptorMu.Unlock()
		if changed {
			a.checkDiscoveryChange(context.WithoutCancel(r.Context()), a.savedApprovals())
		}
		if a.log != nil {
			if errors.Is(err, device.ErrNoDescriptor) {
				a.log.Warn("discovery_unavailable", "reason", "range_unvalidated")
			} else {
				a.log.Error("discovery_failed", "reason", "invalid_descriptor")
			}
		}
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if err := a.grants.RecordDescriptor(r.Context(), id, fp); err != nil {
		a.descriptorMu.Unlock()
		if changed {
			a.checkDiscoveryChange(context.WithoutCancel(r.Context()), a.savedApprovals())
		}
		writeAuthError(r.Context(), w, err)
		return
	}
	a.discoveryMu.Lock()
	if a.signaledDiscovery == fp {
		a.signaledDiscovery = storage.Digest{}
	}
	a.discoveryMu.Unlock()
	a.descriptorMu.Unlock()

	// Re-check against the latest saved approvals in case HA narrowed while
	// this response established or updated the baseline.
	a.checkDiscoveryChange(context.WithoutCancel(r.Context()), a.savedApprovals())
	if a.broker != nil {
		err := a.grants.Dispatch(r.Context(), id, func() error {
			if _, confirmed := a.brokerConfirmed(); !confirmed {
				return errUnconfirmedMapping
			}
			return nil
		})
		if errors.Is(err, errUnconfirmedMapping) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			writeAuthError(r.Context(), w, err)
			return
		}
		writeJSONBody(w, body)
		return
	}
	a.writeAuthorizedJSON(r.Context(), w, id, body)
}

// query serves POST /v1.0/user/devices/query from one immutable live snapshot,
// preserving request order and ignoring custom_data for routing.
func (a *adapter) query(w http.ResponseWriter, r *http.Request, id oauth.Identity) {
	reqID := r.Header.Get("X-Request-Id")
	if reqID == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxQueryBody+1))
	if err != nil || len(data) > maxQueryBody {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var req queryRequest
	if jsonv2.Unmarshal(data, &req, jsonv2.RejectUnknownMembers(true)) != nil || len(req.Devices) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	for _, item := range req.Devices {
		if strings.TrimSpace(item.ID) == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	results := make([]queryDevice, 0, len(req.Devices))
	if a.broker != nil {
		snap, _ := a.brokerSnapshot()
		for _, item := range req.Devices {
			results = append(results, a.mapBrokerQueryDevice(item.ID, snap))
		}
	} else {
		snap, unit := a.ha.LiveSnapshot()
		live := snap.Climate(unit)
		for _, item := range req.Devices {
			results = append(results, a.mapQueryDevice(item.ID, live))
		}
	}
	body, err := encodeQueryResponse(reqID, results)
	if errors.Is(err, device.ErrTooLarge) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	a.writeAuthorizedJSON(r.Context(), w, id, body)
}

func (a *adapter) mapQueryDevice(id string, live *climate.Snapshot) queryDevice {
	d, err := a.reg.Lookup(id)
	if err != nil {
		return queryDevice{ID: id, ErrorCode: "DEVICE_NOT_FOUND"}
	}
	switch d.Type() {
	case device.Thermostat:
		entity, _, _ := d.Thermostat()
		if live == nil {
			return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
		}
		e, present := live.Entities[entity]
		if !present {
			return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
		}
		target, err := thermostat.Query(thermostat.Snapshot{
			Current:    true,
			Unit:       live.TemperatureUnit,
			State:      e.State,
			Attributes: e.Attributes,
		})
		if err != nil {
			return queryDevice{ID: id, ErrorCode: queryErrorCode(err)}
		}
		return queryDevice{
			ID: id,
			Capabilities: []queryCapability{{
				Type: rangeCapability,
				State: rangeQueryState{
					Instance: device.Temperature,
					Value:    target,
				},
			}},
		}
	case device.ClimateSensor:
		state, _ := climate.Map(d, live)
		if !state.Online() {
			return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
		}
		return queryDevice{
			ID:         id,
			Properties: state.Measurements,
		}
	}
	return queryDevice{ID: id, ErrorCode: "DEVICE_UNREACHABLE"}
}

func queryErrorCode(err error) string {
	switch {
	case errors.Is(err, thermostat.ErrOff):
		return "DEVICE_OFF"
	case errors.Is(err, thermostat.ErrUnavailable), errors.Is(err, thermostat.ErrUnconfirmed), errors.Is(err, thermostat.ErrMode):
		return "DEVICE_UNREACHABLE"
	default:
		return "INTERNAL_ERROR"
	}
}

func encodeQueryResponse(requestID string, devices []queryDevice) ([]byte, error) {
	var resp struct {
		RequestID string `json:"request_id"`
		Payload   struct {
			Devices []queryDevice `json:"devices"`
		} `json:"payload"`
	}
	resp.RequestID = requestID
	resp.Payload.Devices = devices
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) > device.MaxResponse {
		return nil, device.ErrTooLarge
	}
	return out, nil
}

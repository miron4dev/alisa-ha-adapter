// Package brokerproto defines the versioned wire DTOs and strict encoding/json/v2
// codecs shared between the DMZ Adapter client (internal/brokerclient) and the
// private HA Broker server (internal/broker). It performs no I/O.
package brokerproto

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const (
	// ProtocolVersion is the only wire protocol version accepted by v1 endpoints.
	ProtocolVersion = 1

	// MaxSnapshotBytes bounds a single /v1/stream snapshot or /v1/check response.
	MaxSnapshotBytes = 64 << 10
	// MaxActionFrameBytes bounds any /v1/actions JSON frame.
	MaxActionFrameBytes = 16 << 10

	// DefaultPermitTTL is the provisional per-permit validity window (ADR-0007 §5.1).
	DefaultPermitTTL = 100 * time.Millisecond
	// MaxPermitTTL is the upper bound Adapter accepts on permit_request.ttl_ms.
	MaxPermitTTL = 100 * time.Millisecond
	// MaxActionBudgetMS is the shared HA budget ceiling in milliseconds.
	MaxActionBudgetMS = 1500
)

var (
	// ErrProtocol indicates a malformed, oversized, or unsupported wire frame.
	ErrProtocol = errors.New("invalid broker wire frame")

	identRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
)

// WireLimits is the explicit lowercase JSON encoding of device.Limits.
type WireLimits struct {
	Min  string `json:"min"`
	Max  string `json:"max"`
	Step string `json:"step,omitempty"`
}

// WireRange is the explicit lowercase JSON encoding of device.Range.
type WireRange struct {
	Min       string `json:"min"`
	Max       string `json:"max"`
	Precision string `json:"precision"`
}

// WireApproval is the explicit lowercase wire representation of thermostat.Approval.
type WireApproval struct {
	Limits WireLimits `json:"limits"`
	Range  WireRange  `json:"range"`
}

// ToWireApproval converts an internal thermostat.Approval into its wire DTO.
func ToWireApproval(a thermostat.Approval) *WireApproval {
	if a == (thermostat.Approval{}) {
		return nil
	}
	return &WireApproval{
		Limits: WireLimits{Min: a.Limits.Min, Max: a.Limits.Max, Step: a.Limits.Step},
		Range:  WireRange{Min: a.Range.Min, Max: a.Range.Max, Precision: a.Range.Precision},
	}
}

// FromWireApproval validates and converts a wire DTO into thermostat.Approval.
func FromWireApproval(w *WireApproval) (thermostat.Approval, error) {
	if w == nil {
		return thermostat.Approval{}, nil
	}
	a := thermostat.Approval{
		Limits: device.Limits{Min: w.Limits.Min, Max: w.Limits.Max, Step: w.Limits.Step},
		Range:  device.Range{Min: w.Range.Min, Max: w.Range.Max, Precision: w.Range.Precision},
	}
	return a.Validate(a.Limits)
}

// ThermostatView holds sanitized logical thermostat state for /v1/stream and /v1/check.
type ThermostatView struct {
	State     string        `json:"state,omitempty"`
	Target    *json.Number  `json:"target,omitempty"`
	ErrorCode string        `json:"error_code,omitempty"`
	Approval  *WireApproval `json:"approval,omitempty"`
}

// WireProperty is the explicit lowercase wire representation of climate.Measurement.
type WireProperty struct {
	Instance device.Property `json:"instance"`
	Value    json.Number     `json:"value"`
}

// ToWireProperties converts climate measurements into explicit wire DTOs.
func ToWireProperties(ms []climate.Measurement) []WireProperty {
	if len(ms) == 0 {
		return nil
	}
	out := make([]WireProperty, len(ms))
	for i, m := range ms {
		out[i] = WireProperty{Instance: m.Property, Value: m.Value}
	}
	return out
}

// FromWireProperties validates and converts wire property DTOs to climate.Measurement.
func FromWireProperties(ps []WireProperty) ([]climate.Measurement, error) {
	if len(ps) == 0 {
		return nil, nil
	}
	seen := make(map[device.Property]bool, len(ps))
	out := make([]climate.Measurement, len(ps))
	for i, p := range ps {
		switch p.Instance {
		case device.Temperature, device.Humidity, device.CO2:
		default:
			return nil, ErrProtocol
		}
		if seen[p.Instance] || strings.TrimSpace(p.Value.String()) == "" {
			return nil, ErrProtocol
		}
		seen[p.Instance] = true
		out[i] = climate.Measurement{Property: p.Instance, Value: p.Value}
	}
	return out, nil
}

// SnapshotDevice is one sanitized logical device in a broker snapshot.
// Raw HA entity IDs, attributes, and per-source diagnostics are never included.
type SnapshotDevice struct {
	ID         string          `json:"id"`
	Type       device.Type     `json:"type"`
	MappingFP  storage.Digest  `json:"mapping_fp"`
	Online     bool            `json:"online"`
	Fault      string          `json:"fault"`
	Thermostat *ThermostatView `json:"thermostat,omitempty"`
	Properties []WireProperty  `json:"properties,omitempty"`
}

// SnapshotFrame is pushed over /v1/stream and returned by /v1/check.
type SnapshotFrame struct {
	ProtocolVersion int              `json:"protocol_version"`
	Type            string           `json:"type"`
	InstallationFP  storage.Digest   `json:"installation_fp"`
	Generation      int64            `json:"generation"`
	Ready           bool             `json:"ready"`
	Fault           string           `json:"fault"`
	Devices         []SnapshotDevice `json:"devices"`
}

// ActionStart is the first client frame on /v1/actions.
type ActionStart struct {
	ProtocolVersion int            `json:"protocol_version"`
	Type            string         `json:"type"`
	DeviceID        string         `json:"device_id"`
	InstallationFP  storage.Digest `json:"installation_fp"`
	MappingFP       storage.Digest `json:"mapping_fp"`
	Capability      string         `json:"capability"`
	Instance        string         `json:"instance"`
	Value           json.Number    `json:"value"`
	Relative        *bool          `json:"relative,omitempty"`
	BudgetMS        int            `json:"budget_ms"`
}

// CancelFrame is sent by Adapter on /v1/actions to cancel gwCtx while keeping
// the connection open for Broker's final ActionResultFrame.
type CancelFrame struct {
	Type string `json:"type"`
}

// PermitRequest is sent by Broker to Adapter on /v1/actions before HA access.
type PermitRequest struct {
	Type     string                      `json:"type"`
	ActionID string                      `json:"action_id"`
	Seq      uint32                      `json:"seq"`
	Stage    homeassistant.DispatchStage `json:"stage"`
	TTLMS    uint32                      `json:"ttl_ms"`
}

// PermitReply is sent by Adapter in response to PermitRequest.
type PermitReply struct {
	Type   string `json:"type"`
	Seq    uint32 `json:"seq"`
	Allow  bool   `json:"allow"`
	Reason string `json:"reason,omitempty"`
}

// ActionResultFrame is the mandatory terminal frame emitted by Broker on /v1/actions.
type ActionResultFrame struct {
	Type           string         `json:"type"`
	ActionID       string         `json:"action_id"`
	HandedOff      bool           `json:"handed_off"`
	Outcome        string         `json:"outcome"`
	Code           string         `json:"code,omitempty"`
	ErrKind        string         `json:"err_kind,omitempty"`
	Target         json.Number    `json:"target,omitempty"`
	Approval       *WireApproval  `json:"approval,omitempty"`
	InstallationFP storage.Digest `json:"installation_fp"`
	MappingFP      storage.Digest `json:"mapping_fp,omitzero"`
}

// Outcome wire names.
const (
	OutcomeDone      = "done"
	OutcomeNotSent   = "not_sent"
	OutcomeRejected  = "rejected"
	OutcomeUncertain = "uncertain"
)

// Error kind wire names.
const (
	ErrKindDenied                = "denied"
	ErrKindAdapterStorageInvalid = "adapter_storage_invalid"
	ErrKindBrokerStorageInvalid  = "broker_storage_invalid"
	ErrKindStaleMapping          = "stale_mapping"
	ErrKindInstallationChanged   = "installation_changed"
	ErrKindRateLimited           = "rate_limited"
	ErrKindWritesLocked          = "writes_locked"
)

// Permit reason wire names.
const (
	PermitReasonDenied                = "denied"
	PermitReasonAdapterStorageInvalid = "adapter_storage_invalid"
)

// OutcomeToWire maps an internal homeassistant.ActionOutcome to its wire token.
func OutcomeToWire(o homeassistant.ActionOutcome) string {
	switch o {
	case homeassistant.OutcomeDone:
		return OutcomeDone
	case homeassistant.OutcomeNotSent:
		return OutcomeNotSent
	case homeassistant.OutcomeRejected:
		return OutcomeRejected
	default:
		return OutcomeUncertain
	}
}

// WireToOutcome maps a wire outcome token to homeassistant.ActionOutcome.
func WireToOutcome(s string) homeassistant.ActionOutcome {
	switch s {
	case OutcomeDone:
		return homeassistant.OutcomeDone
	case OutcomeNotSent:
		return homeassistant.OutcomeNotSent
	case OutcomeRejected:
		return homeassistant.OutcomeRejected
	default:
		return homeassistant.OutcomeUncertain
	}
}

func validStage(s homeassistant.DispatchStage) bool {
	switch s {
	case homeassistant.StageQueued, homeassistant.StageG0Dial, homeassistant.StageG0Write,
		homeassistant.StageNoOp, homeassistant.StagePostDial, homeassistant.StagePostWrite,
		homeassistant.StageGDial, homeassistant.StageGWrite:
		return true
	default:
		return false
	}
}

func validHexID(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

// DecodeSnapshotFrame strictly decodes and validates a SnapshotFrame.
func DecodeSnapshotFrame(data []byte) (SnapshotFrame, error) {
	if len(data) == 0 || len(data) > MaxSnapshotBytes {
		return SnapshotFrame{}, ErrProtocol
	}
	var f SnapshotFrame
	if err := jsonv2.Unmarshal(data, &f, jsonv2.RejectUnknownMembers(true)); err != nil {
		return SnapshotFrame{}, ErrProtocol
	}
	if f.ProtocolVersion != ProtocolVersion || f.Type != "snapshot" || f.InstallationFP == (storage.Digest{}) || f.Generation < 0 {
		return SnapshotFrame{}, ErrProtocol
	}
	seen := make(map[string]bool, len(f.Devices))
	for _, d := range f.Devices {
		if strings.TrimSpace(d.ID) == "" || seen[d.ID] || d.MappingFP == (storage.Digest{}) {
			return SnapshotFrame{}, ErrProtocol
		}
		seen[d.ID] = true
		switch d.Type {
		case device.Thermostat:
			if d.Thermostat == nil || len(d.Properties) > 0 {
				return SnapshotFrame{}, ErrProtocol
			}
			if _, err := FromWireApproval(d.Thermostat.Approval); err != nil {
				return SnapshotFrame{}, ErrProtocol
			}
		case device.ClimateSensor:
			if d.Thermostat != nil {
				return SnapshotFrame{}, ErrProtocol
			}
			if _, err := FromWireProperties(d.Properties); err != nil {
				return SnapshotFrame{}, ErrProtocol
			}
		default:
			return SnapshotFrame{}, ErrProtocol
		}
	}
	return f, nil
}

// DecodeActionStart strictly decodes and validates an ActionStart frame.
func DecodeActionStart(data []byte) (ActionStart, error) {
	if len(data) == 0 || len(data) > MaxActionFrameBytes {
		return ActionStart{}, ErrProtocol
	}
	var a ActionStart
	if err := jsonv2.Unmarshal(data, &a, jsonv2.RejectUnknownMembers(true)); err != nil {
		return ActionStart{}, ErrProtocol
	}
	if a.ProtocolVersion != ProtocolVersion || a.Type != "action_start" ||
		len(a.DeviceID) > config.MaxBrokerDeviceID || !identRe.MatchString(a.DeviceID) ||
		a.InstallationFP == (storage.Digest{}) || a.MappingFP == (storage.Digest{}) ||
		a.BudgetMS < 1 || a.BudgetMS > MaxActionBudgetMS ||
		strings.TrimSpace(a.Value.String()) == "" {
		return ActionStart{}, ErrProtocol
	}
	return a, nil
}

// ClientActionFrame holds one decoded post-start frame from Adapter on /v1/actions.
type ClientActionFrame struct {
	Cancel bool
	Reply  *PermitReply
}

// DecodeClientActionFrame decodes either a cancel frame or a permit_reply frame.
func DecodeClientActionFrame(data []byte) (ClientActionFrame, error) {
	if len(data) == 0 || len(data) > MaxActionFrameBytes {
		return ClientActionFrame{}, ErrProtocol
	}
	var head struct {
		Type string `json:"type"`
	}
	if err := jsonv2.Unmarshal(data, &head); err != nil {
		return ClientActionFrame{}, ErrProtocol
	}
	switch head.Type {
	case "cancel":
		var c CancelFrame
		if err := jsonv2.Unmarshal(data, &c, jsonv2.RejectUnknownMembers(true)); err != nil || c.Type != "cancel" {
			return ClientActionFrame{}, ErrProtocol
		}
		return ClientActionFrame{Cancel: true}, nil
	case "permit_reply":
		var r PermitReply
		if err := jsonv2.Unmarshal(data, &r, jsonv2.RejectUnknownMembers(true)); err != nil || r.Type != "permit_reply" || r.Seq == 0 {
			return ClientActionFrame{}, ErrProtocol
		}
		if r.Allow {
			if r.Reason != "" {
				return ClientActionFrame{}, ErrProtocol
			}
		} else {
			if r.Reason != PermitReasonDenied && r.Reason != PermitReasonAdapterStorageInvalid {
				return ClientActionFrame{}, ErrProtocol
			}
		}
		return ClientActionFrame{Reply: &r}, nil
	default:
		return ClientActionFrame{}, ErrProtocol
	}
}

// ServerActionFrame holds one decoded frame from Broker on /v1/actions.
type ServerActionFrame struct {
	Permit *PermitRequest
	Result *ActionResultFrame
}

// DecodeServerActionFrame decodes either a permit_request or action_result frame.
func DecodeServerActionFrame(data []byte) (ServerActionFrame, error) {
	if len(data) == 0 || len(data) > MaxActionFrameBytes {
		return ServerActionFrame{}, ErrProtocol
	}
	var head struct {
		Type      string `json:"type"`
		HandedOff *bool  `json:"handed_off"`
	}
	if err := jsonv2.Unmarshal(data, &head); err != nil {
		return ServerActionFrame{}, ErrProtocol
	}
	switch head.Type {
	case "permit_request":
		var p PermitRequest
		if err := jsonv2.Unmarshal(data, &p, jsonv2.RejectUnknownMembers(true)); err != nil {
			return ServerActionFrame{}, ErrProtocol
		}
		if p.Type != "permit_request" || !validHexID(p.ActionID, 32) || p.Seq == 0 || !validStage(p.Stage) || p.TTLMS == 0 || p.TTLMS > uint32(MaxPermitTTL/time.Millisecond) {
			return ServerActionFrame{}, ErrProtocol
		}
		return ServerActionFrame{Permit: &p}, nil
	case "action_result":
		// A missing or null field cannot acknowledge a permit as explicitly unused.
		if head.HandedOff == nil {
			return ServerActionFrame{}, ErrProtocol
		}
		var r ActionResultFrame
		if err := jsonv2.Unmarshal(data, &r, jsonv2.RejectUnknownMembers(true)); err != nil {
			return ServerActionFrame{}, ErrProtocol
		}
		if r.Type != "action_result" || !validHexID(r.ActionID, 32) || r.InstallationFP == (storage.Digest{}) {
			return ServerActionFrame{}, ErrProtocol
		}
		switch r.Outcome {
		case OutcomeDone, OutcomeNotSent, OutcomeRejected, OutcomeUncertain:
		default:
			return ServerActionFrame{}, ErrProtocol
		}
		switch r.ErrKind {
		case "", ErrKindDenied, ErrKindAdapterStorageInvalid, ErrKindBrokerStorageInvalid,
			ErrKindStaleMapping, ErrKindInstallationChanged, ErrKindRateLimited, ErrKindWritesLocked:
		default:
			return ServerActionFrame{}, ErrProtocol
		}
		if _, err := FromWireApproval(r.Approval); err != nil {
			return ServerActionFrame{}, ErrProtocol
		}
		return ServerActionFrame{Result: &r}, nil
	default:
		return ServerActionFrame{}, ErrProtocol
	}
}

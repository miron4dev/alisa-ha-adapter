package brokerproto

import (
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func TestWireProtocolStrictDecoding(t *testing.T) {
	instFP := storage.Digest(sha256.Sum256([]byte("inst")))
	mapFP := storage.Digest(sha256.Sum256([]byte("map")))
	aid := "0123456789abcdef0123456789abcdef"

	appr := thermostat.Approval{
		Limits: device.Limits{Min: "16", Max: "24", Step: "0.5"},
		Range:  device.Range{Min: "17", Max: "22", Precision: "0.5"},
	}
	target := json.Number("20.5")
	snap := SnapshotFrame{
		ProtocolVersion: ProtocolVersion,
		Type:            "snapshot",
		InstallationFP:  instFP,
		Generation:      3,
		Ready:           true,
		Devices: []SnapshotDevice{
			{
				ID:        "living-thermostat",
				Type:      device.Thermostat,
				Online:    true,
				MappingFP: mapFP,
				Thermostat: &ThermostatView{
					State:    "heat",
					Target:   &target,
					Approval: ToWireApproval(appr),
				},
			},
			{
				ID:         "living-sensor",
				Type:       device.ClimateSensor,
				Online:     true,
				MappingFP:  mapFP,
				Properties: ToWireProperties([]climate.Measurement{{Property: device.Temperature, Value: "21.5"}}),
			},
		},
	}
	rawSnap, err := jsonv2.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	gotSnap, err := DecodeSnapshotFrame(rawSnap)
	if err != nil {
		t.Fatalf("DecodeSnapshotFrame valid: %v", err)
	}
	gotAppr, err := FromWireApproval(gotSnap.Devices[0].Thermostat.Approval)
	if err != nil || gotAppr != appr {
		t.Fatalf("approval round-trip mismatch: got=%+v err=%v", gotAppr, err)
	}
	if ToWireApproval(thermostat.Approval{}) != nil {
		t.Fatal("zero approval must convert to nil")
	}
	if ToWireProperties(nil) != nil {
		t.Fatal("nil measurements must convert to nil")
	}

	// Reject unknown field "sources" on SnapshotFrame (ADR-0007 §5.2).
	withSources := strings.Replace(string(rawSnap), `"ready":true`, `"ready":true,"sources":[]`, 1)
	if _, err := DecodeSnapshotFrame([]byte(withSources)); err == nil {
		t.Fatalf("expected SnapshotFrame with sources field to be rejected")
	}
	badVer := strings.Replace(string(rawSnap), `"protocol_version":1`, `"protocol_version":2`, 1)
	if _, err := DecodeSnapshotFrame([]byte(badVer)); err == nil {
		t.Fatalf("expected wrong protocol_version to be rejected")
	}
	for _, badSnap := range []SnapshotFrame{
		{ProtocolVersion: 1, Type: "snapshot", InstallationFP: instFP, Devices: []SnapshotDevice{{ID: "t", Type: device.Thermostat, MappingFP: mapFP}}},
		{ProtocolVersion: 1, Type: "snapshot", InstallationFP: instFP, Devices: []SnapshotDevice{{ID: "t", Type: device.Thermostat, MappingFP: mapFP, Thermostat: &ThermostatView{}, Properties: []WireProperty{{Instance: device.Temperature, Value: "20"}}}}},
		{ProtocolVersion: 1, Type: "snapshot", InstallationFP: instFP, Devices: []SnapshotDevice{{ID: "s", Type: device.ClimateSensor, MappingFP: mapFP, Thermostat: &ThermostatView{State: "heat"}}}},
		{ProtocolVersion: 1, Type: "snapshot", InstallationFP: instFP, Devices: []SnapshotDevice{{ID: "s", Type: "bogus", MappingFP: mapFP}}},
		{ProtocolVersion: 1, Type: "snapshot", InstallationFP: instFP, Devices: []SnapshotDevice{{ID: "s", Type: device.ClimateSensor, MappingFP: mapFP}, {ID: "s", Type: device.ClimateSensor, MappingFP: mapFP}}},
		{ProtocolVersion: 1, Type: "snapshot", InstallationFP: instFP, Devices: []SnapshotDevice{{ID: "s", Type: device.ClimateSensor, MappingFP: storage.Digest{}}}},
	} {
		rawBad, _ := jsonv2.Marshal(badSnap)
		if _, err := DecodeSnapshotFrame(rawBad); err == nil {
			t.Fatalf("expected malformed SnapshotFrame to be rejected: %s", string(rawBad))
		}
	}

	// ActionStart strict validation.
	rel := false
	as := ActionStart{
		ProtocolVersion: ProtocolVersion,
		Type:            "action_start",
		DeviceID:        "living-thermostat",
		InstallationFP:  instFP,
		MappingFP:       mapFP,
		Capability:      "devices.capabilities.range",
		Instance:        "temperature",
		Value:           json.Number("21"),
		Relative:        &rel,
		BudgetMS:        1500,
	}
	rawAS, _ := jsonv2.Marshal(as)
	if _, err := DecodeActionStart(rawAS); err != nil {
		t.Fatalf("DecodeActionStart valid: %v", err)
	}
	for _, id := range []string{"bad id", "a\nb", strings.Repeat("x", 129)} {
		invalid := as
		invalid.DeviceID = id
		raw, _ := jsonv2.Marshal(invalid)
		if _, err := DecodeActionStart(raw); err == nil {
			t.Error("accepted invalid device id")
		}
	}
	badBudget := strings.Replace(string(rawAS), `"budget_ms":1500`, `"budget_ms":9999`, 1)
	if _, err := DecodeActionStart([]byte(badBudget)); err == nil {
		t.Fatalf("expected excessive budget_ms to be rejected")
	}

	// ClientActionFrame: cancel & permit_reply.
	if cf, err := DecodeClientActionFrame([]byte(`{"type":"cancel"}`)); err != nil || !cf.Cancel {
		t.Fatalf("DecodeClientActionFrame cancel: cf=%+v err=%v", cf, err)
	}
	if cf, err := DecodeClientActionFrame([]byte(`{"type":"permit_reply","seq":1,"allow":true}`)); err != nil || cf.Reply == nil || !cf.Reply.Allow {
		t.Fatalf("DecodeClientActionFrame permit_reply allow: cf=%+v err=%v", cf, err)
	}
	if _, err := DecodeClientActionFrame([]byte(`{"type":"permit_reply","seq":1,"allow":true,"reason":"denied"}`)); err == nil {
		t.Fatalf("expected allow=true with reason to be rejected")
	}
	if _, err := DecodeClientActionFrame([]byte(`{"type":"permit_reply","seq":1,"allow":false,"reason":"bogus"}`)); err == nil {
		t.Fatalf("expected unknown deny reason to be rejected")
	}
	if cf, err := DecodeClientActionFrame([]byte(`{"type":"permit_reply","seq":2,"allow":false,"reason":"adapter_storage_invalid"}`)); err != nil || cf.Reply.Reason != PermitReasonAdapterStorageInvalid {
		t.Fatalf("DecodeClientActionFrame adapter_storage_invalid: cf=%+v err=%v", cf, err)
	}

	// ServerActionFrame: permit_request & action_result.
	prOK, _ := jsonv2.Marshal(PermitRequest{
		Type: "permit_request", ActionID: aid, Seq: 1, Stage: homeassistant.StagePostWrite, TTLMS: 100,
	})
	if sf, err := DecodeServerActionFrame(prOK); err != nil || sf.Permit == nil || sf.Permit.Stage != homeassistant.StagePostWrite {
		t.Fatalf("DecodeServerActionFrame valid permit_request: sf=%+v err=%v", sf, err)
	}
	if _, err := DecodeServerActionFrame([]byte(fmt.Sprintf(`{"type":"permit_request","action_id":%q,"seq":1,"stage":"post_write","ttl_ms":0}`, aid))); err == nil {
		t.Fatalf("expected ttl_ms=0 to be rejected")
	}
	if _, err := DecodeServerActionFrame([]byte(fmt.Sprintf(`{"type":"permit_request","action_id":%q,"seq":1,"stage":"post_write","ttl_ms":500}`, aid))); err == nil {
		t.Fatalf("expected ttl_ms>MaxPermitTTL to be rejected")
	}
	arOK, _ := jsonv2.Marshal(ActionResultFrame{
		Type: "action_result", ActionID: aid, HandedOff: true, Outcome: OutcomeDone, Target: json.Number("21"), InstallationFP: instFP, MappingFP: mapFP,
	})
	if sf, err := DecodeServerActionFrame(arOK); err != nil || sf.Result == nil || !sf.Result.HandedOff {
		t.Fatalf("DecodeServerActionFrame valid action_result: sf=%+v err=%v", sf, err)
	}

	// Outcome helpers & wire property validation.
	for _, tc := range []struct {
		o homeassistant.ActionOutcome
		w string
	}{
		{homeassistant.OutcomeDone, OutcomeDone},
		{homeassistant.OutcomeNotSent, OutcomeNotSent},
		{homeassistant.OutcomeRejected, OutcomeRejected},
		{homeassistant.OutcomeUncertain, OutcomeUncertain},
	} {
		if OutcomeToWire(tc.o) != tc.w || WireToOutcome(tc.w) != tc.o {
			t.Fatalf("outcome round-trip mismatch: %v <-> %q", tc.o, tc.w)
		}
	}
	if _, err := FromWireProperties([]WireProperty{{Instance: "bad", Value: "1"}}); err == nil {
		t.Fatalf("expected invalid property instance error")
	}
	if _, err := FromWireProperties([]WireProperty{{Instance: device.Temperature, Value: "20"}, {Instance: device.Temperature, Value: "21"}}); err == nil {
		t.Fatalf("expected duplicate property error")
	}
	for _, bad := range []string{
		`{}`,
		`{"type":"unknown"}`,
		fmt.Sprintf(`{"type":"action_result","action_id":%q,"handed_off":false,"outcome":"bogus","installation_fp":%q}`, aid, strings.Repeat("a", 64)),
		fmt.Sprintf(`{"type":"action_result","action_id":%q,"handed_off":true,"outcome":"done","err_kind":"bogus","installation_fp":%q}`, aid, strings.Repeat("a", 64)),
		`{"type":"permit_request","action_id":"short","seq":1,"stage":"queued","ttl_ms":50}`,
	} {
		if _, err := DecodeServerActionFrame([]byte(bad)); err == nil {
			t.Fatalf("expected DecodeServerActionFrame error for %s", bad)
		}
	}
	for _, bad := range []string{`{}`, `{"type":"cancel","extra":1}`, `{"type":"permit_reply","seq":0,"allow":true}`, `{"type":"other"}`} {
		if _, err := DecodeClientActionFrame([]byte(bad)); err == nil {
			t.Fatalf("expected DecodeClientActionFrame error for %s", bad)
		}
	}
}

func FuzzBrokerWireFrames(f *testing.F) {
	f.Add([]byte(`{"type":"cancel"}`))
	f.Add([]byte(`{"type":"permit_reply","seq":1,"allow":true}`))
	f.Add([]byte(`{"protocol_version":1,"type":"snapshot"}`))
	f.Add([]byte(`{"protocol_version":1,"type":"action_start"}`))
	f.Add([]byte(`{"type":"action_result","handed_off":false,"outcome":"not_sent"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxSnapshotBytes+1024 {
			return
		}
		if snap, err := DecodeSnapshotFrame(data); err == nil {
			if snap.ProtocolVersion != ProtocolVersion || snap.InstallationFP == (storage.Digest{}) {
				t.Fatalf("accepted invalid SnapshotFrame: %+v", snap)
			}
		}
		if start, err := DecodeActionStart(data); err == nil {
			if start.BudgetMS < 1 || start.BudgetMS > MaxActionBudgetMS {
				t.Fatalf("accepted out-of-range ActionStart budget: %d", start.BudgetMS)
			}
		}
		_, _ = DecodeClientActionFrame(data)
		if sf, err := DecodeServerActionFrame(data); err == nil {
			if sf.Permit != nil && (sf.Permit.TTLMS == 0 || sf.Permit.TTLMS > uint32(MaxPermitTTL/time.Millisecond)) {
				t.Fatalf("accepted invalid permit TTL: %d", sf.Permit.TTLMS)
			}
		}
	})
}

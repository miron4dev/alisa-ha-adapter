//go:build unix

package broker

import (
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func TestParseAndLoadConfig(t *testing.T) {
	now := time.Now()
	f := newBrokerTestFiles(t, "", nil, now)

	cfg, err := LoadConfig(f.configPath)
	if err != nil {
		t.Fatalf("LoadConfig valid: %v", err)
	}
	if cfg.AllowedClientDNS != "adapter.broker.local" {
		t.Fatalf("AllowedClientDNS = %q", cfg.AllowedClientDNS)
	}
	if cfg.Limits.PermitTTLMS != 100 || cfg.Limits.DailyWrites != 100 || cfg.Limits.ActionStartBurst != 8 {
		t.Fatalf("unexpected default limits: %+v", cfg.Limits)
	}
	if cfg.String() != "[redacted]" || cfg.GoString() != "[redacted]" || cfg.LogValue().String() != "[redacted]" {
		t.Fatalf("Config must redact String/GoString/LogValue")
	}
	if cfg.HomeAssistant.String() != "[redacted]" || cfg.HomeAssistant.GoString() != "[redacted]" || cfg.HomeAssistant.LogValue().String() != "[redacted]" {
		t.Fatalf("BrokerHA must redact String/GoString/LogValue")
	}
	if len(cfg.ClientRootIDs) != 1 {
		t.Fatalf("expected 1 client root digest, got %d", len(cfg.ClientRootIDs))
	}

	// Empty CA file MUST fail closed (never produce nil RootPool).
	emptyCA := filepath.Join(f.dir, "empty-ca.crt")
	writePrivateFile(t, emptyCA, []byte("# no certs here\n"), 0o644)
	if _, _, err := loadCABundle("client_ca_file", emptyCA, now); err == nil {
		t.Fatalf("expected error on empty CA bundle")
	}

	// World-readable token file must fail closed.
	if err := os.Chmod(f.haTokenFile, 0o644); err != nil {
		t.Fatalf("chmod token: %v", err)
	}
	if _, err := LoadConfig(f.configPath); err == nil {
		t.Fatalf("expected LoadConfig to reject 0644 token file")
	}
	_ = os.Chmod(f.haTokenFile, 0o600)

	// Overlapping state_dir and installation_dir must fail.
	raw, err := os.ReadFile(f.configPath)
	if err != nil {
		t.Fatalf("read cfg: %v", err)
	}
	overlap := strings.Replace(string(raw), f.instDir, filepath.Join(f.stateDir, "sub"), 1)
	if _, err := ParseConfig([]byte(overlap)); err == nil {
		t.Fatalf("expected overlapping dirs error")
	}

	// Missing home_assistant.installation_id must fail.
	noInstallID := strings.Replace(string(raw), `installation_id: "home-test-1"`, `installation_id: ""`, 1)
	if _, err := ParseConfig([]byte(noInstallID)); err == nil {
		t.Fatalf("expected missing installation_id error")
	}

	// Wildcard allowed_client_dns must fail.
	wildcard := strings.Replace(string(raw), `"adapter.broker.local"`, `"*.broker.local"`, 1)
	if _, err := ParseConfig([]byte(wildcard)); err == nil {
		t.Fatalf("expected wildcard allowed_client_dns error")
	}

	// Unknown YAML field must fail.
	if _, err := ParseConfig(append(raw, []byte("\nextra_unknown: 1\n")...)); err == nil {
		t.Fatalf("expected unknown YAML field error")
	}

	// Non-UTF-8 and multi-document YAML must fail.
	if _, err := ParseConfig([]byte{0xff, 0xfe}); err == nil {
		t.Fatalf("expected invalid UTF-8 error")
	}
	if _, err := ParseConfig(append(raw, []byte("\n---\nlisten: \":8443\"\n")...)); err == nil {
		t.Fatalf("expected multi-document YAML error")
	}

	// Invalid permit_ttl_ms above ceiling must fail.
	badLimit := string(raw) + "\nlimits:\n  permit_ttl_ms: 999\n"
	if _, err := ParseConfig([]byte(badLimit)); err == nil {
		t.Fatalf("expected permit_ttl_ms ceiling error")
	}

	// YAML anchors, duplicate keys, bad listen, IP as allowed_client_dns, non-int limit, non-0700 state dir.
	for _, bad := range []string{
		"listen: &a \"127.0.0.1:8443\"\n",
		"listen: \"127.0.0.1:8443\"\nlisten: \"127.0.0.1:8444\"\n",
		strings.Replace(string(raw), `"127.0.0.1:8443"`, `"badlisten"`, 1),
		strings.Replace(string(raw), `"adapter.broker.local"`, `"127.0.0.1"`, 1),
		strings.Replace(string(raw), `min: 16`, `min: "nan"`, 1),
		string(raw) + "\nlimits:\n  write_per_min: \"six\"\n",
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Fatalf("expected ParseConfig error for %q", bad[:min(40, len(bad))])
		}
	}
	if err := os.Chmod(f.stateDir, 0o755); err != nil {
		t.Fatalf("chmod stateDir: %v", err)
	}
	if _, err := LoadConfig(f.configPath); err == nil {
		t.Fatalf("expected LoadConfig to reject 0755 state_dir")
	}
	_ = os.Chmod(f.stateDir, 0o700)

	// Invalid CA PEM (not a CA certificate) must fail.
	nonCAFile := filepath.Join(f.dir, "non-ca.crt")
	writePrivateFile(t, nonCAFile, f.clientLeaf.certPEM, 0o644)
	if _, _, err := loadCABundle("client_ca_file", nonCAFile, now); err == nil {
		t.Fatalf("expected non-CA certificate to be rejected")
	}
}

func FuzzBrokerConfig(f *testing.F) {
	if data, err := os.ReadFile("../../examples/broker.yaml"); err == nil {
		f.Add(data)
	}
	f.Add([]byte("listen: \"127.0.0.1:8443\"\n"))
	f.Add([]byte("listen: \":0\"\nallowed_client_dns: \"*.example\"\n"))
	f.Add([]byte(""))
	f.Add([]byte("\xff\xfe"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ParseConfig(data)
	})
}

func TestWireProtocolStrictDecoding(t *testing.T) {
	instFP := storage.Digest(sha256.Sum256([]byte("inst")))
	mapFP := storage.Digest(sha256.Sum256([]byte("map")))
	aid := "0123456789abcdef0123456789abcdef"

	// Snapshot round-trip + approval round-trip.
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

	// Reject unknown field "sources" on SnapshotFrame (ADR-0007 §5.2).
	withSources := strings.Replace(string(rawSnap), `"ready":true`, `"ready":true,"sources":[]`, 1)
	if _, err := DecodeSnapshotFrame([]byte(withSources)); err == nil {
		t.Fatalf("expected SnapshotFrame with sources field to be rejected")
	}

	// Reject wrong protocol_version and malformed SnapshotFrame device entries.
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

	// ServerActionFrame: permit_request TTL clamp (reject 0 and > MaxPermitTTL).
	prOK, _ := jsonv2.Marshal(PermitRequest{
		Type:     "permit_request",
		ActionID: aid,
		Seq:      1,
		Stage:    homeassistant.StagePostWrite,
		TTLMS:    100,
	})
	if sf, err := DecodeServerActionFrame(prOK); err != nil || sf.Permit == nil || sf.Permit.Stage != homeassistant.StagePostWrite {
		t.Fatalf("DecodeServerActionFrame valid permit_request: sf=%+v err=%v", sf, err)
	}
	prZero := fmt.Sprintf(`{"type":"permit_request","action_id":%q,"seq":1,"stage":"post_write","ttl_ms":0}`, aid)
	if _, err := DecodeServerActionFrame([]byte(prZero)); err == nil {
		t.Fatalf("expected ttl_ms=0 to be rejected")
	}
	prHuge := fmt.Sprintf(`{"type":"permit_request","action_id":%q,"seq":1,"stage":"post_write","ttl_ms":500}`, aid)
	if _, err := DecodeServerActionFrame([]byte(prHuge)); err == nil {
		t.Fatalf("expected ttl_ms>250 to be rejected")
	}

	// ServerActionFrame: action_result.
	arOK, _ := jsonv2.Marshal(ActionResultFrame{
		Type:           "action_result",
		ActionID:       aid,
		HandedOff:      true,
		Outcome:        OutcomeDone,
		Target:         json.Number("21"),
		InstallationFP: instFP,
		MappingFP:      mapFP,
	})
	if sf, err := DecodeServerActionFrame(arOK); err != nil || sf.Result == nil || !sf.Result.HandedOff {
		t.Fatalf("DecodeServerActionFrame valid action_result: sf=%+v err=%v", sf, err)
	}

	// Additional protocol / fault mapping coverage.
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{homeassistant.ErrUnauthorized, "ha_unauthorized"},
		{homeassistant.ErrForbidden, "ha_forbidden"},
		{homeassistant.ErrTLS, "ha_tls"},
		{homeassistant.ErrSubscription, "ha_subscription"},
		{homeassistant.ErrHeartbeat, "ha_heartbeat"},
		{homeassistant.ErrRedirect, "ha_redirect"},
		{homeassistant.ErrResponse, "ha_invalid_response"},
		{homeassistant.ErrMessageTimeout, "ha_timeout"},
		{thermostat.ErrUnavailable, "unavailable"},
		{thermostat.ErrUnconfirmed, "invalid_value"},
		{thermostat.ErrMode, "unsupported_mode"},
		{thermostat.ErrMetadata, "incompatible_metadata"},
		{ErrProtocol, "ha_unavailable"},
	} {
		if got := haFaultCode(tc.err); got != tc.want {
			t.Fatalf("haFaultCode(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
	if thermostatQueryError(thermostat.ErrOff) != "DEVICE_OFF" ||
		thermostatQueryError(thermostat.ErrUnavailable) != "DEVICE_UNREACHABLE" ||
		thermostatQueryError(thermostat.ErrMetadata) != "INTERNAL_ERROR" {
		t.Fatalf("thermostatQueryError mapping mismatch")
	}
	if outcomeToWire(homeassistant.OutcomeDone) != OutcomeDone ||
		outcomeToWire(homeassistant.OutcomeNotSent) != OutcomeNotSent ||
		outcomeToWire(homeassistant.OutcomeRejected) != OutcomeRejected ||
		outcomeToWire(homeassistant.OutcomeUncertain) != OutcomeUncertain {
		t.Fatalf("outcomeToWire mapping mismatch")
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
	// Invalid StoreData invariants.
	goodFP := storage.Digest(sha256.Sum256([]byte("k")))
	if (StoreData{}).valid() {
		t.Fatalf("empty StoreData must be invalid")
	}
	if (StoreData{FPKey: goodFP, HAGeneration: 1, LastHAIdentity: goodFP, AllowedSPKIs: map[string]SPKIEntry{"bad": {}}}).valid() {
		t.Fatalf("StoreData with invalid SPKI key must be invalid")
	}
	if (StoreData{FPKey: goodFP, HAGeneration: 1, LastHAIdentity: goodFP, AllowedSPKIs: map[string]SPKIEntry{strings.Repeat("a", 64): {RotationStarted: 1}}}).valid() {
		t.Fatalf("StoreData with Expiry=0 and RotationStarted!=0 must be invalid")
	}
	if (StoreData{FPKey: goodFP, HAGeneration: 1, LastHAIdentity: goodFP, Mappings: map[string]MappingRecord{"": {Generation: 1, LastHash: goodFP}}}).valid() {
		t.Fatalf("StoreData with empty mapping key must be invalid")
	}
	if (StoreData{FPKey: goodFP, HAGeneration: 1, LastHAIdentity: goodFP, ConfirmedThermostats: map[string]storage.Digest{"t1": {}}}).valid() {
		t.Fatalf("StoreData with zero confirmed digest must be invalid")
	}
	if (StoreData{FPKey: goodFP, HAGeneration: 1, LastHAIdentity: goodFP, WriteWindows: map[string][]int64{"t1": {0}}}).valid() {
		t.Fatalf("StoreData with non-positive write timestamp must be invalid")
	}
}

func FuzzBrokerWireFrames(f *testing.F) {
	f.Add([]byte(`{"type":"cancel"}`))
	f.Add([]byte(`{"type":"permit_reply","seq":1,"allow":true}`))
	f.Add([]byte(`{"protocol_version":1,"type":"snapshot"}`))
	f.Add([]byte(`{"protocol_version":1,"type":"action_start"}`))
	f.Add([]byte(`{"type":"action_result","handed_off":false,"outcome":"not_sent"}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = DecodeSnapshotFrame(data)
		_, _ = DecodeActionStart(data)
		_, _ = DecodeClientActionFrame(data)
		_, _ = DecodeServerActionFrame(data)
	})
}

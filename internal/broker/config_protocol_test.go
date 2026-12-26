//go:build unix

package broker

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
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

func TestBrokerFaultMappingAndStoreValidation(t *testing.T) {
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
		{brokerproto.ErrProtocol, "ha_unavailable"},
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

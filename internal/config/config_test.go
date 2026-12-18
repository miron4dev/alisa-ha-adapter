package config

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func example(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../examples/" + name + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func replace(t *testing.T, src, old, new string) string {
	t.Helper()
	if !strings.Contains(src, old) {
		t.Fatalf("fixture missing %q", old)
	}
	return strings.Replace(src, old, new, 1)
}

func TestStrictConfig(t *testing.T) {
	base := example(t, "household")
	for _, tc := range []struct{ name, old, new, want string }{
		{"unknown", "listen:", "private-marker: 1\nlisten:", "unknown"},
		{"duplicate", "listen:", "listen: test\nlisten:", "duplicate"},
		{"nested duplicate", "min: 16", "min: 17\n    min: 16", "duplicate"},
		{"nested unknown", "sensor.switchbot_co2}", "sensor.switchbot_co2, template: private-marker}", "unknown"},
		{"misplaced key", "min: 16", "attribute: private-marker\n    min: 16", "unknown"},
		{"unknown mapping", "min: 16", "private-marker: {}\n    min: 16", "unknown"},
		{"explicit tag", "Heating", "!!str Heating", "tag"},
		{"null fallback", "{entity: sensor.switchbot_humidity}", "null", "line"},
		{"invalid origin", "https://ha.example.org", "https://private-marker@ha", "home_assistant.url"},
		{"syntax", "Heating", "[private-marker", "YAML"},
		{"multi-document", "listen:", "private-marker\n---\nlisten:", "document"},
		{"trailing", "sensor.switchbot_co2}", "sensor.switchbot_co2}\n---\n[", "YAML"},
		{"encoding", "Heating", "\xff", "UTF-8"},
		{"alias", "Heating", "&temp Heating", "anchor"},
		{"merge", "min: 16", "<<: {min: 16}", "key"},
		{"wrong scalar", "Heating", "true", "string"},
		{"null", "Heating", "null", "name"},
		{"port", ":8443", ":99999", "listen"},
		{"listen URL", ":8443", "https://ha.example.org:8443", "listen"},
		{"storage", "/var/lib/alisa-ha-installation", "/var/lib/alisa-ha-adapter/other", "installation_dir"},
		{"missing storage", "state_dir: /var/lib/alisa-ha-adapter", "", "state_dir"},
		{"skill id", "example-skill", "a b", "skill_id"},
		{"client id", "alisa-ha-adapter\n  oauth", "abc/def\n  oauth", "oauth_client_id"},
		{"invalid id", "living-heat", "a/b", "id"},
		{"missing id", "living-heat", "''", "id"},
		{"duplicate id", "living-air", "living-heat", "duplicate"},
		{"type", "thermostat", "switch", "type"},
		{"missing name", "name: Heating", "", "name"},
		{"empty room", "Living room", "'   '", "room"},
		{"control", "Heating", `"Hea\nting"`, "name"},
		{"writer domain", "climate.living_room", "sensor.living_room", "entity"},
		{"invalid object", "climate.living_room", "climate.A.b", "entity"},
		{"writer properties", "min: 16", "properties: {}\n    min: 16", "properties"},
		{"reader entity", "name: Room climate", "entity: climate.living_room\n    name: Room climate", "entity"},
		{"reader limits", "name: Room climate", "step: 1\n    name: Room climate", "step"},
		{"no min", "min: 16", "", "min"},
		{"no max", "max: 24", "", "max"},
		{"equal", "min: 16", "min: 24", "min"},
		{"reverse", "min: 16", "min: 25", "min"},
		{"nonfinite", "min: 16", "min: -.inf", "min"},
		{"quoted", "min: 16", "min: '16'", "min"},
		{"octal", "min: 16", "min: 016", "min"},
		{"NaN", "max: 24", "max: .nan", "max"},
		{"zero step", "min: 16", "min: 16\n    step: 0", "step"},
		{"negative step", "min: 16", "min: 16\n    step: -1", "step"},
		{"huge step", "min: 16", "min: 16\n    step: 8.001", "step"},
		{"property", "co2_level:", "pressure:", "properties"},
		{"missing primary", "primary: {entity: sensor.switchbot_co2}", "fallback: {entity: sensor.switchbot_co2}", "primary"},
		{"wrong domain", "sensor.switchbot_co2", "switch.test", "co2_level"},
		{"sensor attribute", "sensor.switchbot_co2", "sensor.test, attribute: state", "co2_level"},
		{"co2 climate", "sensor.switchbot_co2", "climate.test, attribute: current_temperature", "co2_level"},
		{"target", "current_temperature", "temperature", "temperature"},
		{"wrong attribute", "current_temperature", "current_humidity", "temperature"},
		{"no attribute", ", attribute: current_temperature", "", "temperature"},
		{"duplicate selector", "sensor.switchbot_humidity", "sensor.tado_humidity", "fallback"},
		{"empty fallback", "{entity: sensor.switchbot_humidity}", "{}", "fallback"},
		{"empty CA", "token_file: /run/secrets/ha_token", "token_file: /run/secrets/ha_token\n  ca_file: ''", "ca_file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse([]byte(replace(t, base, tc.old, tc.new)))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-marker") {
				t.Errorf("want redacted error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestBindings(t *testing.T) {
	header, _, _ := strings.Cut(example(t, "household"), "devices:")
	const writer = `  - {id: heat, type: thermostat, name: Heating, room: Studio, entity: climate.test, min: 0.1, max: 0.3, step: 0.2}
`
	const reader = `  - id: read
    type: sensor.climate
    name: Air
    room: Studio
    properties:
      temperature:
        primary: {entity: climate.test, attribute: current_temperature}
`
	for _, list := range []string{writer, reader, writer + reader + strings.Replace(reader, "id: read", "id: other", 1)} {
		cfg, err := parse([]byte(header + "devices:\n" + list))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Devices[0].ID != "heat" && cfg.Devices[0].ID != "read" {
			t.Fatal("lost configured ID")
		}
	}
	for _, list := range []string{" []", "\n" + strings.Split(reader, "properties:")[0] + "properties: {}", "\n" + strings.Split(reader, "properties:")[0]} {
		if _, err := parse([]byte(header + "devices:" + list)); err == nil {
			t.Error("accepted empty list or properties")
		}
	}
	for _, min := range []string{"0.1", "0"} {
		other := strings.NewReplacer("id: heat", "id: second", "min: 0.1", "min: "+min).Replace(writer)
		_, err := parse([]byte(header + "devices:\n" + writer + reader + other))
		for _, want := range []string{"heat", "second", "climate.test"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("missing conflict detail %q in %v", want, err)
			}
		}
	}
}

func TestDeviceCount(t *testing.T) {
	header, _, _ := strings.Cut(example(t, "household"), "devices:")
	var doc strings.Builder
	doc.WriteString(header + "devices:\n")
	for i := 1; i <= 302; i++ {
		fmt.Fprintf(&doc, "  - {id: heat-%d, type: thermostat, name: Heating, room: Studio, entity: climate.test_%d, min: 0, max: 10}\n", i, i)
		if i >= 301 {
			_, err := parse([]byte(doc.String()))
			if i == 301 && err != nil || i == 302 && (err == nil || !strings.Contains(err.Error(), "301")) {
				t.Errorf("%d devices: %v", i, err)
			}
		}
	}
}

func TestOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"HTTPS://Ha.Example.org/":    "https://ha.example.org:443",
		"https://ha.example.org:443": "https://ha.example.org:443",
		"https://127.0.0.1:8123/":    "https://127.0.0.1:8123",
		"https://[2001:DB8::1]":      "https://[2001:db8::1]:443",
		"https://ha":                 "https://ha:443",
	} {
		if got, err := origin(raw); err != nil || got != want {
			t.Errorf("%q => %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{
		"", "http://ha", "ha:443", "https://", "https://:443", "https://ha:",
		"https://ha:0", "https://ha:65536", "https://ha:-1", "https://ha:0443", "https://ha:4:43",
		"https://private-marker@ha", "https://ha?", "https://ha#", "https://ha/?private-marker",
		"https://ha/path", "https://ha//", "https://ha/%2F", "https://ha.", "https://ha..local",
		"https://-ha", "https://ha_name", "https://ха", "https://127.1", "https://0127.0.0.1",
		"https://0x7f000001", "https://[ha]", "https://[fe80::1%25en0]", "https://::1",
		"https://[::ffff:127.0.0.1]", "https://[::ffff:127.0.0.1]:8443",
	} {
		if _, err := origin(raw); err == nil || strings.Contains(err.Error(), "private-marker") {
			t.Errorf("bad origin %q: %v", raw, err)
		}
	}
}

func TestValidListen(t *testing.T) {
	for _, addr := range []string{":8443", "127.0.0.1:8443", "[::1]:8443", "localhost:443", "HA.Local:8443"} {
		if !validListen(addr) {
			t.Errorf("validListen(%q) = false, want true", addr)
		}
	}
	for _, addr := range []string{"", "8443", ":0", ":08443", ":65536", "0127.0.0.1:8443", "127.1:8443", "ha..local:8443", "[::ffff:127.0.0.1]:8443", "https://localhost:8443"} {
		if validListen(addr) {
			t.Errorf("validListen(%q) = true, want false", addr)
		}
	}
}

package integration

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

// Stream only synthetic YAML to the offline helper. Keep both example
// mappings intact, changing just the origin and its trust root.
func examples() (map[string]string, error) {
	files := map[string]string{}
	for _, name := range []string{"household", "studio"} {
		data, err := os.ReadFile("../../examples/" + name + ".yaml")
		if err != nil {
			return nil, err
		}
		files[name] = strings.Replace(string(data), "https://ha.example.org", "https://ha.test\n  ca_file: /run/tls/ha-ca.pem", 1)
	}
	return files, nil
}

func (p *project) install(ctx context.Context, files map[string]string) error {
	var data bytes.Buffer
	archive := tar.NewWriter(&data)
	for name, body := range files {
		if err := archive.WriteHeader(&tar.Header{Name: name + ".yaml", Mode: 0600, Size: int64(len(body))}); err != nil {
			return err
		}
		if _, err := archive.Write([]byte(body)); err != nil {
			return err
		}
	}
	if err := archive.Close(); err != nil {
		return err
	}
	return p.offline(ctx, data.Bytes(), "tar -C /config -xf -")
}

func invalidConfigs(files map[string]string) map[string]string {
	base := files["household"]
	wants := map[string]string{}
	for _, tc := range []struct{ name, old, new, want string }{
		{"key", "min: 16", "min: 16\n    min: 17", "duplicate key"},
		{"id", "living-air", "living-heat", "duplicate device id"},
		{"type", "thermostat", "switch", "type must be"},
		{"missing", "name: Heating", "", "name and room"},
		{"domain", "climate.living_room", "light.test", "climate entity"},
		{"attribute", "current_temperature", "temperature", "invalid entity or attribute"},
		{"backup", "sensor.switchbot_humidity", "sensor.tado_humidity", "distinct from primary"},
		{"url", "https://ha.test", "https://mir38-private@ha.test", "home_assistant.url"},
		{"secret", "/run/secrets/ha_token", "/run/secrets/absent", "home_assistant.token_file"},
		{"range", "min: 16", "min: 24", "must exceed min"},
	} {
		files[tc.name] = strings.Replace(base, tc.old, tc.new, 1)
		wants[tc.name] = tc.want
	}
	prefix, _, _ := strings.Cut(base, "devices:")
	files["empty"] = prefix + "devices: []\n"
	wants["empty"] = "1 to 301"
	var many strings.Builder
	many.WriteString(prefix + "devices:\n")
	for i := 1; i <= 302; i++ {
		fmt.Fprintf(&many, "  - {id: test%d, type: thermostat, name: Test, room: Test, entity: climate.test%d, min: 16, max: 24}\n", i, i)
		if i == 301 {
			files["oversize"] = many.String()
			wants["oversize"] = "discovery response could exceed 5000 bytes"
		}
	}
	files["count"] = many.String()
	wants["count"] = "1 to 301"
	for i, min := range []int{16, 18} {
		name := fmt.Sprintf("writers%d", i)
		files[name] = base + fmt.Sprintf("  - {id: other, type: thermostat, name: Test, room: Test, entity: climate.living_room, min: %d, max: 24}\n", min)
		wants[name] = "living-heat and other both write to climate.living_room"
	}
	return wants
}

func bootstrap(ctx context.Context, p *project) error {
	files, err := examples()
	if err != nil {
		return err
	}
	invalid := invalidConfigs(files)
	files["shared"] = strings.Replace(files["studio"], "sensor.wall_probe", "climate.zone_7, attribute: current_temperature", 1)
	if err := p.install(ctx, files); err != nil {
		return err
	}
	if err := p.init(ctx); err != nil {
		return err
	}
	if err := p.offline(ctx, nil, "cp /state/state.json /offline/state && cp /installation/installation.json /offline/record"); err != nil {
		return err
	}
	for name, want := range invalid {
		for _, cmd := range []string{"check", "serve"} {
			if err := p.configCLI(ctx, cmd, name, 1, want); err != nil {
				return err
			}
		}
	}
	if err := p.runner(ctx, "silent"); err != nil {
		return err
	}
	const fallback = "humidity fallback sensor.switchbot_humidity (selected)"
	for _, tc := range []struct {
		name, file string
		code       int
		wants      []string
	}{
		{"studio", "studio", 0, []string{"studio-control target climate.zone_7.temperature effective range 18–22 °C, step 0.5", "sensor.wall_probe (selected)"}},
		{"household", "household", 0, []string{"living-heat target climate.living_room.temperature", "sensor.tado_humidity (selected)", "sensor.switchbot_co2 (selected)"}},
		{"shared", "shared", 0, []string{"climate.zone_7.current_temperature (selected)", "climate.zone_7.current_humidity (selected)"}},
		{"missing", "household", 1, []string{"HA entity missing", fallback}},
		{"unauthorized", "household", 1, []string{"HA authentication failed"}},
		{"incompatible", "household", 1, []string{"incompatible unit", fallback}},
		{"unavailable", "household", 0, []string{"warning: living-air humidity primary sensor.tado_humidity temporarily unavailable", fallback}},
	} {
		if err := p.runner(ctx, "check-"+tc.name); err != nil {
			return err
		}
		if err := p.configCLI(ctx, "check", tc.file, tc.code, tc.wants...); err != nil {
			p.stage = "check-" + tc.name
			return err
		}
		if err := p.runner(ctx, "checked-"+tc.name); err != nil {
			return err
		}
	}
	if err := p.offline(ctx, nil, "cmp /state/state.json /offline/state && cmp /installation/installation.json /offline/record"); err != nil {
		return err
	}
	if err := p.runner(ctx, "verify"); err != nil {
		return err
	}
	for _, name := range []string{"household", "studio", "shared"} {
		if err := p.runner(ctx, "begin-"+name); err != nil {
			return err
		}
		if err := p.serve(ctx, name); err != nil {
			return err
		}
		if err := p.await(ctx, name, 15*time.Second, func(h health) bool {
			if !h.Ready {
				return false
			}
			if name == "household" {
				return len(h.Sources) == 6 && h.has("sensor.tado_humidity", "primary", "", true)
			}
			return len(h.Sources) == 3 && h.has("climate.zone_7", "target", "", true) && h.has("climate.zone_7", "primary", "", true)
		}); err != nil {
			return err
		}
		if _, err := p.stop(ctx, false); err != nil {
			return err
		}
		if err := p.runner(ctx, "end-"+name); err != nil {
			return err
		}
	}
	return nil
}

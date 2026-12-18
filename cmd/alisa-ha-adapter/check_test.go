package main

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	configPath = "/api/config"
	states     = "/api/states/"
	heater     = states + "climate.living_room"
	tempBackup = states + "sensor.switchbot_temperature"
	humidity   = states + "sensor.tado_humidity"
	humBackup  = states + "sensor.switchbot_humidity"
	co2        = states + "sensor.switchbot_co2"
)

func responses(example string) map[string]string {
	data := map[string]string{configPath: `{"location_name":"private-marker","unit_system":{"temperature":"°C"}}`}
	if example == "studio" {
		data[states+"climate.zone_7"] = `"state":"heat","attributes":{"hvac_modes":["off","heat"],"supported_features":385,"min_temp":5,"max_temp":25,"temperature":20,"current_humidity":43}`
		data[states+"sensor.wall_probe"] = `"state":"20","attributes":{"unit_of_measurement":"°C"}`
	} else {
		data[heater] = `"state":"heat","attributes":{"hvac_modes":["off","heat"],"supported_features":385,"min_temp":5,"max_temp":25,"target_temp_step":0.5,"temperature":21,"current_temperature":20.4}`
		data[tempBackup] = `"state":"19.8","attributes":{"unit_of_measurement":"°C","device_class":"temperature"}`
		data[humidity] = `"state":"45","attributes":{"unit_of_measurement":"%","device_class":"humidity"}`
		data[humBackup] = data[humidity]
		data[co2] = `"state":"735","attributes":{"unit_of_measurement":"ppm","device_class":"carbon_dioxide"}`
	}
	for path, body := range data {
		if id, ok := strings.CutPrefix(path, states); ok {
			data[path] = fmt.Sprintf(`{"entity_id":%q,"private":"private-marker",%s}`, id, body)
		}
	}
	return data
}

func checkInputs(t *testing.T, example string, server *httptest.Server) string {
	t.Helper()
	dir, doc := localInputs(t, example)
	// A check must leave both records alone, even when HA narrows a range.
	for _, name := range []string{"state", "installation"} {
		root := filepath.Join(dir, name)
		path := filepath.Join(root, name+".json")
		const contents = `{"approval":{"min":16,"max":24},"grant":"private-marker"}`
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			entries, err := os.ReadDir(root)
			body, readErr := os.ReadFile(path)
			if err != nil || len(entries) != 1 || readErr != nil || string(body) != contents {
				t.Error("check changed persistent storage")
			}
		})
	}
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return strings.Replace(doc, "https://ha.example.org", server.URL+"\n  ca_file: "+ca, 1)
}

func runCheck(t *testing.T, doc string, want int, messages ...string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "check.yaml")
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	got := run([]string{"check", "--config", path}, &out, &diag)
	report := out.String() + diag.String()
	for line := range strings.Lines(diag.String()) {
		if len(line) > 256 {
			t.Fatal("oversized check diagnostic for synthetic binding")
		}
	}
	for _, secret := range []string{"private-marker", "synthetic-ha", "synthetic-oauth", "synthetic-notify", "entity_id"} {
		if strings.Contains(report, secret) {
			t.Fatal("private data in check output")
		}
	}
	wantWarning := strings.Contains(strings.Join(messages, " "), "warning:")
	if got != want || strings.Contains(diag.String(), "warning:") != wantWarning || (want == 0 && strings.Contains(diag.String(), "error:")) {
		t.Errorf("exit %d, want %d\n%s", got, want, report)
	}
	for _, message := range messages {
		if !strings.Contains(report, message) {
			t.Errorf("missing %q in\n%s", message, report)
		}
	}
}

func TestCheck(t *testing.T) {
	const selected = "temperature fallback sensor.switchbot_temperature (selected)"
	for _, tc := range []struct {
		name, example, path string
		status              int
		old, replacement    string
		code                int
		want                []string
	}{
		{name: "household", example: "household", want: []string{"living-heat target climate.living_room.temperature effective range 16–24 °C, step 0.5", "primary climate.living_room.current_temperature (selected)", "OK living-air temperature fallback sensor.switchbot_temperature", "co2_level primary sensor.switchbot_co2 (selected)"}},
		{name: "studio", example: "studio", want: []string{"studio-control target climate.zone_7.temperature effective range 17–23 °C, step 0.5", "studio-air humidity primary climate.zone_7.current_humidity (selected)", "sensor.wall_probe (selected)"}},
		{name: "missing shared entity", path: heater, status: 404, code: 1,
			want: []string{"living-heat target climate.living_room.temperature HA entity missing", "living-air temperature primary climate.living_room.current_temperature HA entity missing", selected}},
		{name: "rejected token", path: configPath, status: 401, code: 1,
			want: []string{"HA authentication failed", "humidity fallback sensor.switchbot_humidity HA authentication failed"}},
		{name: "token rejected during reads", path: co2, status: 401, code: 1,
			want: []string{"sensor.switchbot_co2 HA authentication failed", "sensor.tado_humidity HA authentication failed"}},
		{name: "empty state", path: heater, old: `"heat"`, replacement: `""`, code: 1,
			want: []string{"climate.living_room.temperature invalid HA response", selected}},
		{name: "denied fallback", path: tempBackup, status: 403, code: 1,
			want: []string{"temperature fallback sensor.switchbot_temperature HA permission denied", "current_temperature (selected)"}},
		{name: "redirect", path: co2, status: 302, code: 1, want: []string{"sensor.switchbot_co2 HA redirect refused"}},
		{name: "unit inaccessible", path: configPath, status: 403, code: 1, want: []string{"HA installation temperature unit: HA permission denied", selected}},
		{name: "unit unknown", path: configPath, old: "unit_system", replacement: "other", code: 1, want: []string{"HA installation temperature unit: invalid HA response", selected}},
		{name: "fahrenheit", path: configPath, old: "°C", replacement: "°F", code: 1, want: []string{"HA temperature unit is not °C", "current_temperature incompatible unit", selected}},
		{name: "unavailable", path: heater, old: "heat", replacement: "unavailable", want: []string{"warning: living-heat target", "warning: living-air temperature primary climate.living_room.current_temperature temporarily unavailable", selected}},
		{name: "unavailable fallback", path: humBackup, old: "45", replacement: "unavailable", want: []string{"warning: living-air humidity fallback sensor.switchbot_humidity temporarily unavailable", "sensor.tado_humidity (selected)"}},
		{name: "unverified fallback", path: humBackup, old: `"45","attributes":{"unit_of_measurement":"%"`, replacement: `"unavailable","attributes":{"other":"%"`, code: 1, want: []string{"humidity fallback sensor.switchbot_humidity incompatible unit"}},
		{name: "wrong class", path: humidity, old: `"device_class":"humidity"`, replacement: `"device_class":"private-marker"`, code: 1, want: []string{"sensor.tado_humidity incompatible device class", "sensor.switchbot_humidity (selected)"}},
		{name: "dual target", path: heater, old: "heat", replacement: "heat_cool", code: 1, want: []string{"dual-target or unsupported operation", "current_temperature (selected)"}},
		{name: "unadvertised active mode", path: heater, old: `["off","heat"]`, replacement: `["off","cool"]`,
			code: 1, want: []string{"living-heat target", "hvac_modes does not include active mode heat", "current_temperature (selected)"}},
		{name: "off with auto only", path: heater, old: `"state":"heat","attributes":{"hvac_modes":["off","heat"]`, replacement: `"state":"off","attributes":{"hvac_modes":["off","auto"]`,
			code: 1, want: []string{"living-heat target", "hvac_modes must include heat or cool", "current_temperature (selected)"}},
		{name: "missing step", path: heater, old: "target_temp_step", replacement: "other", code: 1, want: []string{"target_temp_step is missing"}},
		{name: "excessive precision", path: heater, old: `"min_temp":5`, replacement: `"min_temp":5.` + strings.Repeat("3", 256),
			code: 1, want: []string{"living-heat target", "min_temp", "current_temperature (selected)"}},
		{name: "short exponent with large expansion", path: heater, old: `"target_temp_step":0.5`, replacement: `"target_temp_step":1e308`,
			code: 1, want: []string{"fewer than two setpoints"}},
		{name: "narrowed", path: heater, old: `"min_temp":5,"max_temp":25`, replacement: `"min_temp":17,"max_temp":23`, want: []string{"effective range 17–23 °C, step 0.5 (configured 16–24)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.example == "" {
				tc.example = "household"
			}
			data := responses(tc.example)
			var mu sync.Mutex
			var paths, wantPaths []string
			for path := range data {
				wantPaths = append(wantPaths, path)
			}
			slices.Sort(wantPaths)
			if tc.status == 401 {
				wantPaths = wantPaths[:slices.Index(wantPaths, tc.path)+1]
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				paths = append(paths, r.RequestURI)
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer synthetic-ha" || r.ContentLength != 0 {
					t.Error("unexpected write, body or credential")
				}
				body := data[r.RequestURI]
				if tc.path == r.RequestURI {
					if tc.status != 0 {
						w.Header().Set("Location", "/private-marker")
						http.Error(w, "private-marker", tc.status)
						return
					}
					body = strings.Replace(body, tc.old, tc.replacement, 1)
				}
				fmt.Fprint(w, body)
			}))
			defer server.Close()
			doc := checkInputs(t, tc.example, server)
			runCheck(t, doc, tc.code, tc.want...)
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(paths, wantPaths) {
				t.Errorf("read paths %v, want %v", paths, wantPaths)
			}
		})
	}
}

func TestCheckOutageAndRecovery(t *testing.T) {
	data := responses("studio")
	var down atomic.Bool
	down.Store(true)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || data[r.RequestURI] == "" {
			t.Error("unexpected request during recovery")
		}
		if down.Load() {
			http.Error(w, "private-marker", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, data[r.RequestURI])
	}))
	defer server.Close()
	doc := checkInputs(t, "studio", server)
	runCheck(t, doc, 1, "studio-control target climate.zone_7.temperature unexpected HA status", "sensor.wall_probe unexpected HA status")
	down.Store(false)
	runCheck(t, doc, 0, "effective range 17–23 °C", "sensor.wall_probe (selected)")
	server.Close()
	runCheck(t, doc, 1, "HA communication failed")
}

func TestCheckDeadline(t *testing.T) {
	origBudget := checkBudget
	checkBudget = 200 * time.Millisecond
	t.Cleanup(func() { checkBudget = origBudget })
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.RequestURI != configPath {
			t.Error("unexpected request after budget exhausted")
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	runCheck(t, checkInputs(t, "household", server), 1,
		"living-heat target climate.living_room.temperature context deadline exceeded",
		"humidity fallback sensor.switchbot_humidity context deadline exceeded")
}

func TestCheckOnlyDeclaredReads(t *testing.T) {
	var reads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.Method != "GET" || r.RequestURI != co2 {
			t.Error("unexpected request for CO₂-only configuration")
		}
		fmt.Fprint(w, responses("household")[co2])
	}))
	defer server.Close()
	base, _, _ := strings.Cut(checkInputs(t, "household", server), "devices:")
	doc := base + `devices:
  - id: air
    type: sensor.climate
    name: Air
    room: Studio
    properties:
      co2_level:
        primary: {entity: sensor.switchbot_co2}
`
	runCheck(t, strings.Replace(doc, "name: Air", "name: "+strings.Repeat("x", 5000), 1), 1, "discovery response could exceed")
	if reads.Load() != 0 {
		t.Fatal("local error contacted HA")
	}
	runCheck(t, doc, 0, "air co2_level primary sensor.switchbot_co2 (selected)")
	if reads.Load() != 1 {
		t.Fatal("expected only a single state read")
	}
}

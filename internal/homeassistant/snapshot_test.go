package homeassistant

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
)

const initial = `{"a":{
    "climate.heater":{"s":"heat","a":{"temperature":21.00,"current_temperature":20},"c":"abc","lc":1234},
    "sensor.room":{"s":"20.25","a":{"unit_of_measurement":"°C","device_class":"temperature"}},
    "sensor.unconfigured":false
}}`

func TestSnapshot(t *testing.T) {
	reg := bindings(t)
	first, devices, err := apply(reg, nil, 1, []byte(initial))
	if err != nil || !slices.Equal(devices, []string{"room", "heater"}) || first.Generation() != 1 {
		t.Fatal(devices, err)
	}
	view := first.Climate("°C")
	if len(view.Entities) != 2 || (Snapshot{}).Climate("°C") != nil {
		t.Fatal("wrong entity set")
	}
	room, _ := reg.Lookup("room")
	mapped, _ := climate.Map(room, view)
	if len(mapped.Measurements) != 1 || mapped.Measurements[0].Value != "20.3" {
		t.Fatal(mapped)
	}
	view.Entities[heater].Attributes["temperature"][0] = '9'
	delete(view.Entities, sensor)
	copy, _ := first.Entity(heater)
	delete(copy.Attributes, "current_temperature")

	second, devices, err := apply(reg, first, 1, []byte(`{
      "a":{"climate.backup":{"s":"heat","a":{"current_temperature":18}}},
      "c":{"climate.heater":{"+":{"s":"off","a":{"temperature":19.500,"extra":null},"lu":12,"c":{"id":"a"}},"-":{"a":["current_temperature"]}}},
      "r":["sensor.room","climate.unconfigured"]
    }`))
	if err != nil || !slices.Equal(devices, []string{"room", "heater"}) {
		t.Fatal(devices, err)
	}
	if _, ok := second.Entity(sensor); ok {
		t.Fatal("removed sensor retained")
	}
	e, _ := second.Entity(heater)
	if e.State != "off" || string(e.Attributes["temperature"]) != "19.500" || string(e.Attributes["extra"]) != "null" || len(e.Attributes) != 2 {
		t.Fatal(e)
	}
	old, _ := first.Entity(heater)
	if old.State != "heat" || string(old.Attributes["temperature"]) != "21.00" || string(old.Attributes["current_temperature"]) != "20" {
		t.Fatal("old snapshot mutated")
	}
	mapped, _ = climate.Map(room, second.Climate("°C"))
	if len(mapped.Measurements) != 1 || mapped.Measurements[0].Value != "18.0" {
		t.Fatal(mapped)
	}
	third, devices, err := apply(reg, second, 1, []byte(`{"c":{"climate.heater":{"+":{"a":{"extra":2},"lr":9999,"future_meta":{"ok":true}},"-":{"a":["not_present"]}},"light.other":null}}`))
	if err != nil || !slices.Equal(devices, []string{"heater"}) {
		t.Fatal(devices, err)
	}
	e, _ = third.Entity(heater)
	if e.State != "off" || string(e.Attributes["temperature"]) != "19.500" || string(e.Attributes["extra"]) != "2" {
		t.Fatal(e)
	}
	ignored, devices, err := apply(reg, third, 1, []byte(`{"c":{"sensor.unconfigured":"garbage"}}`))
	if err != nil || ignored != third || len(devices) != 0 {
		t.Fatal("unrelated change delivered")
	}
}

func TestRepeatedTargetRemoval(t *testing.T) {
	entity := &climate.Entity{Attributes: fields{"temperature": json.RawMessage("19")}}
	patch := json.RawMessage(`{"-":{"a":["temperature"]}}`)
	next, first, err := compact(patch, entity)
	if err != nil || !first.controlChanged || !first.targetReported {
		t.Fatalf("first removal: event=%+v error=%v", first, err)
	}
	_, repeated, err := compact(patch, next)
	if err != nil || repeated.controlChanged || repeated.targetReported {
		t.Fatalf("repeated removal: event=%+v error=%v", repeated, err)
	}
}

func TestSnapshotFailsAtomically(t *testing.T) {
	reg := bindings(t)
	first, _, err := apply(reg, nil, 1, []byte(initial))
	if err != nil {
		t.Fatal(err)
	}
	invalid := func(base *Snapshot, generation int64, data string) {
		t.Helper()
		if got, devices, err := apply(reg, base, generation, []byte(data)); !errors.Is(err, ErrResponse) || got != nil || devices != nil {
			t.Errorf("accepted %q: %v", data, err)
		}
	}
	invalid(first, 2, `{"r":["climate.heater"]}`)
	for _, data := range []string{`{"c":{}}`, `{"a":{},"r":[]}`, `{"r":[]}`} {
		invalid(nil, 1, data)
	}
	for _, data := range []string{
		`{`, `null`, `{}`, `{"a":null}`, `{"r":null}`, `{"r":[null]}`, `{"r":["sensor.room","sensor.room"]}`, `{"other":{}}`,
		`{"a":{"climate.heater":{"s":null}}}`, `{"a":{"climate.heater":{"s":"off","s":"heat"}}}`,
		`{"a":{"climate.heater":{"s":"off","a":null}}}`, `{"a":{"climate.heater":{"a":{}}}}`,
		`{"c":{"climate.backup":{"+":{"s":"heat"}}}}`, `{"c":{"climate.heater":{"+":{"s":"off"}}},"r":["climate.heater"]}`,
	} {
		invalid(first, 1, data)
	}
	for _, patch := range []string{
		`null`, `{}`, `{"?":{}}`, `{"+":null}`, `{"+":{}}`, `{"+":{"s":2}}`, `{"+":{"a":[]}}`,
		`{"-":{"s":true}}`, `{"-":{"a":"temperature"}}`, `{"-":{"a":[null]}}`, `{"-":{"a":[""]}}`,
		`{"+":{"a":{"temperature":22}},"-":{"a":["temperature"]}}`,
	} {
		invalid(first, 1, `{"r":["sensor.room"],"c":{"climate.heater":`+patch+`}}`)
	}
	if _, ok := first.Entity(sensor); !ok {
		t.Fatal("invalid delta leaked a partial removal")
	}
	raw, _ := json.Marshal(strings.Repeat("x", maxResponse-first.size()))
	if _, _, err := apply(reg, first, 1, []byte(`{"c":{"climate.heater":{"+":{"a":{"data":`+string(raw)+`}}}}}`)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
}

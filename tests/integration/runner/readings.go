package main

import (
	"strconv"
	"strings"

	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

const (
	backupTemp     = "sensor.switchbot_temperature"
	backupHumidity = "sensor.switchbot_humidity"
	co2            = "sensor.switchbot_co2"
)

// Values are independent expectations for query and future notification checks.
// Empty strings mean omission, including zero humidity as a distinct valid value.
type roomValues struct{ temperature, humidity, carbon string }

func (v roomValues) device() string {
	var fields []string
	for _, p := range []struct{ name, value string }{{"temperature", v.temperature}, {"humidity", v.humidity}, {"co2_level", v.carbon}} {
		if p.value != "" {
			fields = append(fields, `{"type":"devices.properties.float","state":{"instance":"`+p.name+`","value":`+p.value+`}}`)
		}
	}
	if len(fields) == 0 {
		return `{"id":"living-air","error_code":"DEVICE_UNREACHABLE"}`
	}
	return `{"id":"living-air","properties":[` + strings.Join(fields, ",") + `]}`
}

func (a heating) room(target string, v roomValues) error {
	heat := item(heatID, `"value":`+target)
	if target == "" {
		heat = `{"id":"living-heat","error_code":"DEVICE_UNREACHABLE"}`
	}
	return awaitQueryMatch(a.client, a.Access, `{"devices":[{"id":"living-heat"},{"id":"absent"},{"id":"living-air","custom_data":{"id":"living-heat"}}]}`, `{"request_id":"poll-1",`+batch(heat, `{"id":"absent","error_code":"DEVICE_NOT_FOUND"}`, v.device())[1:])
}

func sensorState(id, state string) simulator.Frame {
	return simulator.CompactChangeFrame(id, map[string]any{"s": state})
}
func attribute(id, key string, value any) simulator.Frame {
	return simulator.CompactChangeFrame(id, map[string]any{"a": map[string]any{key: value}})
}

type readingFailure int

func (readingFailure) Error() string { return "reading mismatch" }

func (a heating) readings() error {
	primary := roomValues{"20.4", "45", "735"}
	if err := a.room("21", primary); err != nil {
		return readingFailure(0)
	}
	temp := func(value any) simulator.Frame { return attribute(living, "current_temperature", value) }
	hum := func(state string) simulator.Frame { return sensorState(humidity, state) }
	carbon := func(state string) simulator.Frame { return sensorState(co2, state) }
	type step struct {
		frame simulator.Frame
		want  roomValues
	}
	fallback := roomValues{"20.4", "46", "735"}
	steps := []step{
		{hum("unknown"), fallback}, {hum("45"), primary},
		{temp(nil), roomValues{"19.8", "45", "735"}},
		{hum("unavailable"), roomValues{"19.8", "46", "735"}},
		{hum("45"), roomValues{"19.8", "45", "735"}}, {temp(20.4), primary},
		{sensorState(backupTemp, "12"), primary},
		{simulator.CompactChangeFrame(living, nil, "current_temperature"), roomValues{"12.0", "45", "735"}},
		{temp("NaN"), roomValues{"12.0", "45", "735"}}, {temp("bad"), roomValues{"12.0", "45", "735"}},
		{temp(-2.25), roomValues{"-2.3", "45", "735"}}, {temp(20.35), primary}, {temp(20.44), primary},
		{simulator.CompactRemoveFrame(humidity), fallback},
		{simulator.CompactAddFrame(map[string]map[string]any{humidity: {"s": "46", "a": map[string]any{"unit_of_measurement": "%"}}}), fallback},
		{sensorState(backupHumidity, "30"), fallback},
		{attribute(humidity, "unit_of_measurement", "ppm"), roomValues{"20.4", "30", "735"}},
		{attribute(humidity, "unit_of_measurement", "%"), fallback},
		{attribute(humidity, "device_class", "temperature"), roomValues{"20.4", "30", "735"}},
		{attribute(humidity, "device_class", "humidity"), fallback},
		{hum("-1"), roomValues{"20.4", "30", "735"}}, {hum("0"), roomValues{"20.4", "0", "735"}},
		{hum("100"), roomValues{"20.4", "100", "735"}}, {hum("101"), roomValues{"20.4", "30", "735"}},
		{hum("44.5"), primary}, {carbon("734.5"), primary},
		{carbon("-1"), roomValues{"20.4", "45", ""}}, {carbon("0"), roomValues{"20.4", "45", ""}},
		{carbon("735"), primary}, {hum("NaN"), roomValues{"20.4", "30", "735"}},
		{sensorState(backupHumidity, "Infinity"), roomValues{"20.4", "", "735"}},
		{temp(nil), roomValues{"12.0", "", "735"}},
		{attribute(backupTemp, "unit_of_measurement", "°F"), roomValues{"", "", "735"}},
		{carbon("unavailable"), roomValues{}}, {carbon("735"), roomValues{"", "", "735"}},
		{temp(20.4), roomValues{"20.4", "", "735"}}, {hum("45"), primary},
	}
	// Keep the target fixed through both primary failures and recoveries.
	// Only change it when the readings alone cannot prove the patch arrived.
	previous, target := primary, 21
	for i, s := range steps {
		if err := pushFrame(s.frame); err != nil {
			return err
		}
		if previous == s.want {
			if target == 21 {
				target = 22
			} else {
				target = 21
			}
			if err := pushFrame(attribute(living, "temperature", target)); err != nil {
				return err
			}
		}
		if err := a.room(strconv.Itoa(target), s.want); err != nil {
			return readingFailure(i + 1)
		}
		previous = s.want
	}
	// Drop an incomplete event. The old generation must disappear before the
	// second subscription and must not contribute any readings to its snapshot.
	if err := push("interrupt"); err != nil {
		return err
	}
	if err := a.room("", roomValues{}); err != nil {
		return readingFailure(41)
	}
	if err := a.room("20", roomValues{"19.0", "50", ""}); err != nil {
		return readingFailure(42)
	}
	if err := pushFrame(temp(nil)); err != nil {
		return err
	}
	if err := a.room("20", roomValues{"20.0", "50", ""}); err != nil {
		return readingFailure(43)
	}
	if err := pushFrame(simulator.CompactAddFrame(map[string]map[string]any{
		co2: {"s": "735", "a": map[string]any{"unit_of_measurement": "ppm"}},
	})); err != nil {
		return err
	}
	if err := a.room("20", roomValues{"20.0", "50", "735"}); err != nil {
		return readingFailure(44)
	}
	return a.verifyReads("/api/config", "/api/config")
}

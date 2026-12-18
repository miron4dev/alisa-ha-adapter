package yandex

import (
	"encoding/json/v2"
	"testing"
)

func FuzzValidEnvelope(f *testing.F) {
	f.Add([]byte(`{"devices":[{"id":"living-heat"}]}`), false)
	f.Add([]byte(`{"devices":[{"id":"living-heat","custom_data":{"k":"v"}}]}`), false)
	f.Add([]byte(`{"devices":[]}`), false)
	f.Add([]byte(`{"devices":[{"id":"a","\u0069d":"b"}]}`), false)
	f.Add([]byte(`{"payload":{"devices":[{"id":"living-heat","capabilities":[{"type":"devices.capabilities.range","state":{"instance":"temperature","value":21,"relative":true}}]}]}}`), true)
	f.Add([]byte(`{"payload":{"devices":[]}}`), true)
	f.Add([]byte(`{}`), true)

	f.Fuzz(func(t *testing.T, data []byte, action bool) {
		if len(data) > maxBody {
			return
		}
		if !validEnvelope(data, action) {
			return
		}
		var raw any
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatalf("validEnvelope accepted invalid JSON: %v", err)
		}
	})
}

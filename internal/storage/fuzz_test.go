package storage

import (
	"encoding/json"
	"testing"
)

func FuzzCanonicalSnapshot(f *testing.F) {
	if raw, err := json.Marshal(fresh()); err == nil {
		f.Add(raw)
	}
	v := fresh()
	v.Data = linked()
	if raw, err := json.Marshal(v); err == nil {
		f.Add(raw)
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"version":1}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		var snap Snapshot
		if !canonical(data, &snap) {
			return
		}
		_ = snap.Data.valid()
	})
}

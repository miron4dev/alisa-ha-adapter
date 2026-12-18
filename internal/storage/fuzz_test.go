package storage

import (
	"testing"
)

func FuzzCanonicalSnapshot(f *testing.F) {
	if raw, err := marshalJSON(fresh()); err == nil {
		f.Add(raw)
	}
	v := fresh()
	v.Data = linked()
	if raw, err := marshalJSON(v); err == nil {
		f.Add(raw)
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"version":1}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		var snap Snapshot
		if strictUnmarshal(data, &snap) != nil {
			return
		}
		_ = snap.Data.valid()
	})
}

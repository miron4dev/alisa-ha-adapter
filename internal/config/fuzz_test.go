package config

import (
	"os"
	"testing"
)

func FuzzParse(f *testing.F) {
	for _, name := range []string{"household", "studio"} {
		if data, err := os.ReadFile("../../examples/" + name + ".yaml"); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte(""))
	f.Add([]byte("listen: \":8443\"\n"))
	f.Add([]byte("a: &x [1,2]\nb: *x\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		cfg, err := parse(data)
		if err != nil {
			return
		}
		if len(cfg.Devices) < 1 || len(cfg.Devices) > 301 {
			t.Fatalf("accepted invalid device count: %d", len(cfg.Devices))
		}
		if _, err := cfg.HomeAssistant.Origin(); err != nil {
			t.Fatalf("accepted invalid HA origin %q: %v", cfg.HomeAssistant.URL, err)
		}
	})
}

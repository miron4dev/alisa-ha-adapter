package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/yandex"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestSubscriptionUnitRejection(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			a, c := newTestAdapter(t)
			var calls atomic.Int32
			sim := simulator.New("fake", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/config" {
					t.Error("unexpected REST operation")
				}
				if calls.Add(1) == 1 {
					w.WriteHeader(code)
					return
				}
				fmt.Fprint(w, `{"unit_system":{"temperature":"°C"}}`)
			}))
			drop := make(chan struct{})
			frames := []simulator.Frame{simulator.ThermostatSnapshot("climate.test", 21)}
			sim.Reset([]simulator.Session{{Frames: frames, Close: drop}, {Frames: frames}})
			server := httptest.NewTLSServer(sim)
			defer server.Close()
			defer sim.Reset(nil)
			c.HomeAssistant.URL = server.URL
			c.HomeAssistant.Roots = x509.NewCertPool()
			c.HomeAssistant.Roots.AddCert(server.Certificate())
			var err error
			a.ha, err = homeassistant.New(c.HomeAssistant, a.reg)
			if err != nil {
				t.Fatal(err)
			}
			c.TLS.Certificate.Leaf = server.Certificate()
			a.public = yandex.NewServer(c, http.NotFoundHandler(), a.log)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			done := make(chan error, 1)
			go func() { done <- a.monitor(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			wait := func(fault, credential string, connected bool) {
				t.Helper()
				for {
					h := a.health(ctx)
					if h.Fault == fault && h.Credential == credential && h.Connected == connected && h.Ready == (fault == "") {
						return
					}
					select {
					case <-ctx.Done():
						t.Fatalf("fault=%q credential=%q connected=%v ready=%v", h.Fault, h.Credential, h.Connected, h.Ready)
					case <-time.After(10 * time.Millisecond):
					}
				}
			}
			if code == http.StatusForbidden {
				wait("ha_forbidden", "accepted", true)
				close(drop)
				wait("", "accepted", true)
				if calls.Load() != 2 || len(sim.Journal()) != 2 {
					t.Fatal("permission fault prevented recovery")
				}
				return
			}
			wait("ha_unauthorized", "rejected", false)
			close(drop)
			if _, err := a.ha.TemperatureUnit(ctx); !errors.Is(err, homeassistant.ErrUnauthorized) {
				t.Fatal("REST rejection forgotten")
			}
			for {
				err := a.ha.RunStream(ctx, nil)
				if errors.Is(err, homeassistant.ErrUnauthorized) {
					break
				}
				if !errors.Is(err, homeassistant.ErrStreamRunning) || ctx.Err() != nil {
					t.Fatalf("stream did not stop on rejection: %v", err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			wait("ha_unauthorized", "rejected", false)
			if calls.Load() != 1 || len(sim.Journal()) != 1 {
				t.Fatal("rejected credential retried")
			}
		})
	}
}

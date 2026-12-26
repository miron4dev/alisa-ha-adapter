//go:build unix

package broker

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/brokerclient"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func TestBrokerClientStreamCheckActionAndPermitIsolation(t *testing.T) {
	env := startE2EBroker(t, nil)
	ctx := context.Background()

	clientCertPath := env.files.dir + "/cli.crt"
	clientKeyPath := env.files.dir + "/cli.key"
	brokerCAPath := env.files.dir + "/srv-ca.crt"
	writePrivateFile(t, clientCertPath, env.files.clientLeaf.certPEM, 0o644)
	writePrivateFile(t, clientKeyPath, env.files.clientLeaf.keyPEM, 0o600)
	writePrivateFile(t, brokerCAPath, env.files.serverCA.pemData, 0o644)

	bCfg := config.Broker{
		URL:            "https://" + env.addr,
		CAFile:         brokerCAPath,
		ClientCertFile: clientCertPath,
		ClientKeyFile:  clientKeyPath,
		Roots:          env.serverCA,
		Certificate:    env.files.clientLeaf.tlsCert,
	}
	client, err := brokerclient.New(bCfg, brokerclient.ClientOptions{
		Now:          env.clk.Now,
		DrainWait:    150 * time.Millisecond,
		PingInterval: 100 * time.Millisecond,
		PongTimeout:  200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("brokerclient.New: %v", err)
	}
	if err := client.ReloadTLS(); err != nil {
		t.Fatalf("ReloadTLS: %v", err)
	}

	// Before admission: Check fails with ErrBrokerUnauthorized or ErrBrokerUnavailable (TLS alert).
	if _, err := client.Check(ctx); err == nil {
		t.Fatalf("expected Check to fail before client SPKI admission")
	}

	// Admit client & confirm thermostat limits on Broker.
	if err := ControlAdmitClient(env.files.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("ControlAdmitClient: %v", err)
	}
	view, err := ControlGetConfirmLimits()
	if err != nil {
		t.Fatalf("ControlGetConfirmLimits: %v", err)
	}
	if _, err := ControlPostConfirmLimits(ConfirmLimitsRequest{LimitsDigest: view.LimitsDigest}); err != nil {
		t.Fatalf("ControlPostConfirmLimits: %v", err)
	}
	env.clk.Advance(2 * time.Minute)

	// Offline Check succeeds with zero HA writes.
	checkSnap, err := client.Check(ctx)
	if err != nil || !checkSnap.Ready || checkSnap.InstallationFP != env.broker.InstallationFP() {
		t.Fatalf("client.Check: snap=%+v err=%v", checkSnap, err)
	}

	// Start RunStream and wait for live confirmed snapshot.
	streamCtx, stopStream := context.WithCancel(ctx)
	confirmedCh := make(chan brokerclient.StreamEvent, 8)
	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		_ = client.RunStream(streamCtx, func(ev brokerclient.StreamEvent) {
			select {
			case confirmedCh <- ev:
			default:
			}
		})
	}()
	t.Cleanup(func() {
		stopStream()
		<-streamDone
	})

	var firstEv brokerclient.StreamEvent
	select {
	case firstEv = <-confirmedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("client.RunStream did not deliver confirmed snapshot")
	}
	if !firstEv.Confirmed || firstEv.Frame == nil || !firstEv.Frame.Ready {
		t.Fatalf("unexpected first stream event: %+v", firstEv)
	}
	if conn, cred := client.StreamStatus(); !conn || cred != "accepted" {
		t.Fatalf("StreamStatus: conn=%v cred=%q", conn, cred)
	}

	// 1. ExecuteThermostatAction happy path: permit registered inside authorize callback -> HA POST -> DONE.
	env.clk.Advance(time.Minute)
	env.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
		simulator.ServiceChangesJSON(simulator.ClimateStateJSON("climate.living_thermostat", "heat", defaultClimateAttrs(21.0))),
	))
	mapFP, _ := env.broker.MappingFP("living-thermostat")
	gen := storage.Digest(sha256.Sum256([]byte("gen-1")))
	id := oauth.Identity{Binding: env.broker.InstallationFP(), Generation: gen}
	var authCalls atomic.Int32
	res := client.ExecuteThermostatAction(ctx, id, func(_ context.Context, check func() error) error {
		authCalls.Add(1)
		return check()
	}, "living-thermostat", env.broker.InstallationFP(), mapFP, thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("21"),
	})
	if res.Outcome != homeassistant.OutcomeDone || !res.HandedOff || res.Target != "21" || authCalls.Load() < 3 {
		t.Fatalf("happy ExecuteThermostatAction: res=%+v authCalls=%d", res, authCalls.Load())
	}

	// 2. adapter_storage_invalid propagates storage.ErrInvalid to Adapter while Broker stays Ready!
	env.clk.Advance(time.Minute)
	resAdapterErr := client.ExecuteThermostatAction(ctx, id, func(_ context.Context, _ func() error) error {
		return storage.ErrInvalid
	}, "living-thermostat", env.broker.InstallationFP(), mapFP, thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("22"),
	})
	if !errors.Is(resAdapterErr.Err, storage.ErrInvalid) || resAdapterErr.HandedOff {
		t.Fatalf("expected storage.ErrInvalid and HandedOff=false, got %+v", resAdapterErr)
	}
	if !env.broker.Health().Ready {
		t.Fatalf("Broker must remain healthy after adapter_storage_invalid")
	}

	// 3. broker_storage_invalid degrades Broker without returning storage.ErrInvalid on Adapter!
	env.clk.Advance(time.Minute)
	env.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
		simulator.ServiceChangesJSON(simulator.ClimateStateJSON("climate.living_thermostat", "heat", defaultClimateAttrs(22.5))),
	))
	env.store.syncFile = func(*os.File) error { return errors.New("broker disk fault") }
	resBrokerErr := client.ExecuteThermostatAction(ctx, id, func(_ context.Context, check func() error) error {
		return check()
	}, "living-thermostat", env.broker.InstallationFP(), mapFP, thermostat.Request{
		Capability: "devices.capabilities.range", Instance: "temperature", Value: json.RawMessage("22.5"),
	})
	if resBrokerErr.Outcome != homeassistant.OutcomeUncertain || resBrokerErr.HandedOff || len(env.sim.Posts()) != 1 || errors.Is(resBrokerErr.Err, storage.ErrInvalid) {
		t.Fatalf("broker_storage_invalid must NOT set storage.ErrInvalid on Adapter: %+v", resBrokerErr)
	}
}

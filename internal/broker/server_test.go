//go:build unix

package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/tests/simulator"
)

func newTestHAClient(t *testing.T, cfg *Config, reg *device.Registry) (*homeassistant.Client, error) {
	t.Helper()
	return homeassistant.New(cfg.HomeAssistant.HomeAssistant(), reg)
}

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type e2eBrokerEnv struct {
	sim      *simulator.Controlled
	live     *simulator.LiveSession
	files    *brokerTestFiles
	cfg      *Config
	reg      *device.Registry
	store    *Store
	broker   *Broker
	clk      *fakeClock
	opLog    *syncBuf
	auditLog *syncBuf
	addr     string
	serverCA *x509.CertPool
	cancel   context.CancelFunc
	serveErr chan error
	stopOnce sync.Once
}

func (e *e2eBrokerEnv) stop() {
	e.stopOnce.Do(func() {
		e.cancel()
		<-e.serveErr
	})
}

func defaultClimateAttrs(temp float64) map[string]any {
	return map[string]any{
		"temperature":        temp,
		"min_temp":           16.0,
		"max_temp":           24.0,
		"target_temp_step":   0.5,
		"supported_features": 1,
		"hvac_modes":         []string{"off", "heat"},
	}
}

func startE2EBroker(t *testing.T, initial map[string]map[string]any) *e2eBrokerEnv {
	t.Helper()
	if initial == nil {
		initial = map[string]map[string]any{
			"sensor.living_temp": {
				"s": "22.5",
				"a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"},
			},
			"sensor.living_humidity": {
				"s": "45",
				"a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"},
			},
			"climate.living_thermostat": {
				"s": "heat",
				"a": defaultClimateAttrs(20.0),
			},
		}
	}
	sim := simulator.NewControlled("test-ha-token-secret")
	t.Cleanup(sim.Close)
	sim.SetDefault(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON("°C")))
	live := sim.AddLiveSession(simulator.CompactAddFrame(initial))

	haCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sim.Server.Certificate().Raw})
	now := time.Now().Truncate(time.Second)
	clk := newFakeClock(now)
	f := newBrokerTestFiles(t, sim.URL(), haCAPEM, now)
	t.Setenv("ALISA_HA_BROKER_RUNTIME_DIR", f.runtimeDir)

	cfg, err := LoadConfig(f.configPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	reg, err := device.Compile(cfg.Devices)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := InitStore(cfg, reg); err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	st, err := OpenStore(cfg)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(st.Close)

	snap, err := st.ReconcileConfig(context.Background(), cfg, reg, now)
	if err != nil {
		t.Fatalf("ReconcileConfig: %v", err)
	}
	ha, err := homeassistant.New(cfg.HomeAssistant.HomeAssistant(), reg)
	if err != nil {
		t.Fatalf("homeassistant.New: %v", err)
	}
	opBuf := &syncBuf{}
	auditBuf := &syncBuf{}
	b, err := New(cfg, reg, ha, st, snap, Options{
		Now:                clk.Now,
		OperatorLog:        opBuf,
		AuditLog:           auditBuf,
		AuditFlushInterval: 20 * time.Millisecond,
		StreamPingInterval: 200 * time.Millisecond,
		StreamPongTimeout:  200 * time.Millisecond,
		ReloadInterval:     40 * time.Millisecond,
		PruneInterval:      40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	ctrlDir, err := LockControl()
	if err != nil {
		t.Fatalf("LockControl: %v", err)
	}
	t.Cleanup(func() { _ = ctrlDir.Close() })
	ctrlLn, err := ctrlDir.Listen(context.Background())
	if err != nil {
		t.Fatalf("ctrlDir.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ctrlLn.Close() })

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	mtlsLn := b.WrapListener(tcpLn)

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- b.ServeListeners(ctx, mtlsLn, ctrlLn)
	}()
	pool := x509.NewCertPool()
	pool.AddCert(f.serverCA.cert)

	env := &e2eBrokerEnv{
		sim:      sim,
		live:     live,
		files:    f,
		cfg:      cfg,
		reg:      reg,
		store:    st,
		broker:   b,
		clk:      clk,
		opLog:    opBuf,
		auditLog: auditBuf,
		addr:     tcpLn.Addr().String(),
		serverCA: pool,
		cancel:   cancel,
		serveErr: serveErr,
	}
	t.Cleanup(env.stop)

	// Wait until Broker HA monitor subscribes and verifies °C unit.
	select {
	case <-live.Subscribed:
	case <-time.After(5 * time.Second):
		t.Fatalf("simulator WS did not subscribe")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b.Health().Ready {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !b.Health().Ready {
		t.Fatalf("Broker did not become ready: %+v", b.Health())
	}

	return env
}

func (e *e2eBrokerEnv) dialWS(t *testing.T, ctx context.Context, path string, cert tls.Certificate) (*websocket.Conn, int, error) {
	t.Helper()
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			RootCAs:      e.serverCA,
			ServerName:   "broker.local",
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	conn, resp, err := websocket.Dial(ctx, "wss://"+e.addr+path, &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: tr},
	})
	status := 0
	if resp != nil {
		status = resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	return conn, status, err
}

func TestBrokerStreamCheckAndControlLifecycle(t *testing.T) {
	env := startE2EBroker(t, nil)
	ctx := context.Background()

	// Verify /healthz via private Unix control client!
	var healthOut bytes.Buffer
	ready, err := ControlHealth(&healthOut)
	if err != nil || !ready {
		t.Fatalf("ControlHealth: ready=%v err=%v out=%s", ready, err, healthOut.String())
	}
	if !strings.Contains(healthOut.String(), `"sources"`) {
		t.Fatalf("Broker /healthz should include per-source diagnostics: %s", healthOut.String())
	}

	// Admit client over private Unix control socket.
	if err := ControlAdmitClient(env.files.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("ControlAdmitClient: %v", err)
	}

	// Warm up cold-start limiters via fake clock.
	env.clk.Advance(2 * time.Minute)

	// /v1/check answers from live snapshot with ZERO extra HA REST dials!
	restBefore := len(env.sim.Requests())
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			RootCAs:      env.serverCA,
			ServerName:   "broker.local",
			Certificates: []tls.Certificate{env.files.clientLeaf.tlsCert},
			MinVersion:   tls.VersionTLS13,
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 2 * time.Second}).Get("https://" + env.addr + "/v1/check")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/check: resp=%v err=%v", resp, err)
	}
	checkBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if len(env.sim.Requests()) != restBefore {
		t.Fatalf("/v1/check performed unexpected HA REST calls: before=%d after=%d", restBefore, len(env.sim.Requests()))
	}
	if strings.Contains(string(checkBody), `"sources"`) {
		t.Fatalf("/v1/check must NOT leak per-source HA diagnostics: %s", string(checkBody))
	}
	checkSnap, err := brokerproto.DecodeSnapshotFrame(checkBody)
	if err != nil || !checkSnap.Ready {
		t.Fatalf("brokerproto.DecodeSnapshotFrame(/v1/check): snap=%+v err=%v", checkSnap, err)
	}

	// Open /v1/stream and verify initial snapshot (no sources field!).
	sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
	defer scancel()
	ws1, _, err := env.dialWS(t, sctx, "/v1/stream", env.files.clientLeaf.tlsCert)
	if err != nil {
		t.Fatalf("dial /v1/stream: %v", err)
	}
	defer func() { _ = ws1.CloseNow() }()

	_, raw1, err := ws1.Read(sctx)
	if err != nil {
		t.Fatalf("read initial snapshot: %v", err)
	}
	if strings.Contains(string(raw1), `"sources"`) {
		t.Fatalf("/v1/stream must NEVER include sources field")
	}
	frame1, err := brokerproto.DecodeSnapshotFrame(raw1)
	if err != nil || !frame1.Ready || len(frame1.Devices) != 2 {
		t.Fatalf("initial stream frame invalid: frame=%+v err=%v", frame1, err)
	}

	// Second concurrent /v1/stream MUST be rejected with 409 Conflict!
	_, status2, err := env.dialWS(t, sctx, "/v1/stream", env.files.clientLeaf.tlsCert)
	if err == nil || status2 != http.StatusConflict {
		t.Fatalf("2nd /v1/stream: expected 409 Conflict, got status=%d err=%v", status2, err)
	}

	// Live HA state update arrives on /v1/stream.
	env.live.Push(simulator.CompactChangeFrame("sensor.living_temp", map[string]any{"s": "23.0"}))
	_, raw2, err := ws1.Read(sctx)
	if err != nil {
		t.Fatalf("read live update snapshot: %v", err)
	}
	if !strings.Contains(string(raw2), "23") {
		t.Fatalf("expected updated temperature 23 in snapshot: %s", string(raw2))
	}

	// Revoke over Unix control socket MUST sever live /v1/stream immediately and exit code 0 (0 writes handed off)!
	res, exitCode, err := ControlRevokeClient(env.files.clientLeaf.spkiHex)
	if err != nil || exitCode != 0 || !res.Persisted || res.Removed != 1 || res.ConnectionsClosed < 1 {
		t.Fatalf("ControlRevokeClient: res=%+v code=%d err=%v", res, exitCode, err)
	}
	if _, _, rerr := ws1.Read(sctx); rerr == nil {
		t.Fatalf("expected live /v1/stream to close after revoke-client")
	}
}

func TestBrokerConfirmLimitsAndInteractiveActionHandoff(t *testing.T) {
	env := startE2EBroker(t, nil)
	ctx := context.Background()

	if err := ControlAdmitClient(env.files.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("ControlAdmitClient: %v", err)
	}
	env.clk.Advance(2 * time.Minute)

	instFP := env.broker.InstallationFP()
	mapFP, _ := env.broker.MappingFP("living-thermostat")

	runAction := func(val string, onPermit func(p brokerproto.PermitRequest) (allow bool, reason string, sendCancel bool, delay func())) brokerproto.ActionResultFrame {
		t.Helper()
		actx, acancel := context.WithTimeout(ctx, 5*time.Second)
		defer acancel()
		ws, _, err := env.dialWS(t, actx, "/v1/actions", env.files.clientLeaf.tlsCert)
		if err != nil {
			t.Fatalf("dial /v1/actions: %v", err)
		}
		defer func() { _ = ws.CloseNow() }()

		startRaw, _ := jsonv2.Marshal(brokerproto.ActionStart{
			ProtocolVersion: brokerproto.ProtocolVersion,
			Type:            "action_start",
			DeviceID:        "living-thermostat",
			InstallationFP:  instFP,
			MappingFP:       mapFP,
			Capability:      "devices.capabilities.range",
			Instance:        "temperature",
			Value:           json.Number(val),
			BudgetMS:        1500,
		})
		if err := ws.Write(actx, websocket.MessageText, startRaw); err != nil {
			t.Fatalf("write action_start: %v", err)
		}
		for {
			_, data, err := ws.Read(actx)
			if err != nil {
				t.Fatalf("read /v1/actions frame: %v", err)
			}
			sf, err := brokerproto.DecodeServerActionFrame(data)
			if err != nil {
				t.Fatalf("brokerproto.DecodeServerActionFrame: %v (raw=%s)", err, string(data))
			}
			if sf.Result != nil {
				return *sf.Result
			}
			allow, reason, sendCancel, delay := onPermit(*sf.Permit)
			if delay != nil {
				delay()
			}
			if sendCancel {
				_ = ws.Write(actx, websocket.MessageText, []byte(`{"type":"cancel"}`))
				continue
			}
			repRaw, _ := jsonv2.Marshal(brokerproto.PermitReply{
				Type:   "permit_reply",
				Seq:    sf.Permit.Seq,
				Allow:  allow,
				Reason: reason,
			})
			if err := ws.Write(actx, websocket.MessageText, repRaw); err != nil {
				t.Fatalf("write permit_reply: %v", err)
			}
		}
	}

	// 1. Before confirm-limits: write MUST be refused with writes_locked and ZERO HA POSTs!
	resLocked := runAction("21", func(brokerproto.PermitRequest) (bool, string, bool, func()) {
		return true, "", false, nil
	})
	if resLocked.HandedOff || resLocked.Outcome != brokerproto.OutcomeNotSent || resLocked.ErrKind != brokerproto.ErrKindWritesLocked || resLocked.Code != "DEVICE_UNREACHABLE" {
		t.Fatalf("expected writes_locked / DEVICE_UNREACHABLE before confirm-limits, got %+v", resLocked)
	}
	if len(env.sim.Posts()) != 0 {
		t.Fatalf("expected 0 HA POSTs while writes locked, got %d", len(env.sim.Posts()))
	}

	// 2. GET /confirm-limits shows HA entity & effective range; wrong digest fails with ErrConflict!
	view, err := ControlGetConfirmLimits()
	if err != nil || len(view.Devices) != 1 || view.Devices[0].Entity != "climate.living_thermostat" || !view.Devices[0].Online {
		t.Fatalf("ControlGetConfirmLimits: view=%+v err=%v", view, err)
	}
	if _, err := ControlPostConfirmLimits(ConfirmLimitsRequest{LimitsDigest: instFP}); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong limits_digest: got %v want ErrConflict", err)
	}
	nConf, err := ControlPostConfirmLimits(ConfirmLimitsRequest{LimitsDigest: view.LimitsDigest, Devices: []string{"living-thermostat"}})
	if err != nil || nConf != 1 {
		t.Fatalf("ControlPostConfirmLimits: n=%d err=%v", nConf, err)
	}

	// 3. Full interactive permit handoff with confirming G exercises all 5 stages (queued, post_dial, post_write, g_dial, g_write)!
	env.clk.Advance(time.Minute)
	env.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse("[]"))
	env.sim.Queue(http.MethodGet, "/api/states/climate.living_thermostat", simulator.JSONResponse(
		simulator.ClimateStateJSON("climate.living_thermostat", "heat", defaultClimateAttrs(21.0)),
	))
	var seenStages []homeassistant.DispatchStage
	resOK := runAction("21", func(p brokerproto.PermitRequest) (bool, string, bool, func()) {
		seenStages = append(seenStages, p.Stage)
		if p.Stage == homeassistant.StageGDial {
			assertCrashWriteCharge(t, env.cfg, env.clk.Now())
		}
		return true, "", false, nil
	})
	wantStages := []homeassistant.DispatchStage{
		homeassistant.StageQueued,
		homeassistant.StagePostDial,
		homeassistant.StagePostWrite,
		homeassistant.StageGDial,
		homeassistant.StageGWrite,
	}
	if !resOK.HandedOff || resOK.Outcome != brokerproto.OutcomeDone || resOK.Target != "21" || len(env.sim.Posts()) != 1 || !slices.Equal(seenStages, wantStages) {
		t.Fatalf("expected successful write+confirming-G: res=%+v posts=%d stages=%v", resOK, len(env.sim.Posts()), seenStages)
	}

	// Only the confirmed POST reached handoff. Verify its identity and order
	// after shutdown drains both queues.
	defer func() {
		env.stop()
		logs := env.auditLog.String()
		if strings.Count(logs, `"event":"handed_off"`) != 1 {
			t.Fatal("expected exactly one POST handoff event")
		}
		var events []string
		for line := range strings.SplitSeq(logs, "\n") {
			var entry struct {
				ActionID string `json:"action_id"`
				Event    string `json:"event"`
				SPKI     string `json:"spki"`
			}
			if line == "" {
				continue
			}
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				t.Fatal(err)
			}
			if entry.ActionID == resOK.ActionID {
				if entry.SPKI != env.files.clientLeaf.spkiHex[:12] {
					t.Error("wrong client prefix")
				}
				events = append(events, entry.Event)
			}
		}
		if !slices.Equal(events, []string{"action_start", "handed_off", "action_result"}) {
			t.Errorf("wrong lifecycle: %v", events)
		}
	}()

	// 4. Cancel frame at post_write cancels gwCtx while connCtx delivers action_result{handed_off: false}!
	env.clk.Advance(time.Minute)
	resCancel := runAction("22", func(p brokerproto.PermitRequest) (bool, string, bool, func()) {
		if p.Stage == homeassistant.StagePostWrite {
			return false, "", true, nil
		}
		return true, "", false, nil
	})
	if resCancel.HandedOff || resCancel.Outcome != brokerproto.OutcomeNotSent || len(env.sim.Posts()) != 1 {
		t.Fatalf("cancel at post_write must not send POST: res=%+v posts=%d", resCancel, len(env.sim.Posts()))
	}

	// 5. Delayed post_write permit past permitTTL is rejected inside PreWrite (0 POSTs, handed_off: false)!
	env.clk.Advance(time.Minute)
	resLate := runAction("22", func(p brokerproto.PermitRequest) (bool, string, bool, func()) {
		if p.Stage == homeassistant.StagePostWrite {
			return true, "", false, func() {
				env.clk.Advance(200 * time.Millisecond) // exceeds 100ms permitTTL!
			}
		}
		return true, "", false, nil
	})
	if resLate.HandedOff || resLate.Outcome != brokerproto.OutcomeNotSent || resLate.ErrKind != brokerproto.ErrKindDenied || len(env.sim.Posts()) != 1 {
		t.Fatalf("late post_write permit must be rejected in PreWrite: res=%+v posts=%d", resLate, len(env.sim.Posts()))
	}

	// 6. adapter_storage_invalid aborts ONLY that action and keeps Broker healthy (ADR-0007 §5.4.4)!
	env.clk.Advance(time.Minute)
	resAdapterInvalid := runAction("22", func(brokerproto.PermitRequest) (bool, string, bool, func()) {
		return false, brokerproto.PermitReasonAdapterStorageInvalid, false, nil
	})
	if resAdapterInvalid.HandedOff || resAdapterInvalid.ErrKind != brokerproto.ErrKindAdapterStorageInvalid {
		t.Fatalf("expected adapter_storage_invalid, got %+v", resAdapterInvalid)
	}
	if !env.broker.Health().Ready {
		t.Fatalf("Broker must remain healthy after adapter_storage_invalid")
	}

	snap, err := env.store.Snapshot()
	if err != nil || len(snap.Data.WriteWindows["living-thermostat"]) != 1 {
		t.Fatal("cancelled or late permits spent daily quota")
	}
	// 7. A completed write no longer contributes to the in-flight warning.
	revRes, revCode, err := ControlRevokeClient("all")
	if err != nil || revCode != 0 || revRes.WritesAlreadyHandedOff != 0 {
		t.Fatalf("expected clean revoke after completed write: res=%+v code=%d err=%v", revRes, revCode, err)
	}
}

func TestBrokerHostilePostDialFloodAndClockJumpStreamClose(t *testing.T) {
	env := startE2EBroker(t, nil)
	ctx := context.Background()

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

	instFP := env.broker.InstallationFP()
	mapFP, _ := env.broker.MappingFP("living-thermostat")

	// Hostile adapter allows post_dial then denies post_write repeatedly:
	// Non-refundable dial limiter MUST throttle after DialBurst tokens with ZERO HA POSTs!
	rateLimited := 0
	for range 6 {
		actx, acancel := context.WithTimeout(ctx, 3*time.Second)
		ws, _, err := env.dialWS(t, actx, "/v1/actions", env.files.clientLeaf.tlsCert)
		if err != nil {
			acancel()
			t.Fatalf("dial /v1/actions: %v", err)
		}
		startRaw, _ := jsonv2.Marshal(brokerproto.ActionStart{
			ProtocolVersion: brokerproto.ProtocolVersion,
			Type:            "action_start",
			DeviceID:        "living-thermostat",
			InstallationFP:  instFP,
			MappingFP:       mapFP,
			Capability:      "devices.capabilities.range",
			Instance:        "temperature",
			Value:           json.Number("22"),
			BudgetMS:        1500,
		})
		_ = ws.Write(actx, websocket.MessageText, startRaw)
		for {
			_, data, rerr := ws.Read(actx)
			if rerr != nil {
				break
			}
			sf, perr := brokerproto.DecodeServerActionFrame(data)
			if perr != nil {
				break
			}
			if sf.Result != nil {
				if sf.Result.ErrKind == brokerproto.ErrKindRateLimited {
					rateLimited++
				}
				break
			}
			allow := sf.Permit.Stage != homeassistant.StagePostWrite
			reason := ""
			if !allow {
				reason = brokerproto.PermitReasonDenied
			}
			repRaw, _ := jsonv2.Marshal(brokerproto.PermitReply{Type: "permit_reply", Seq: sf.Permit.Seq, Allow: allow, Reason: reason})
			_ = ws.Write(actx, websocket.MessageText, repRaw)
		}
		_ = ws.CloseNow()
		acancel()
	}
	if rateLimited == 0 {
		t.Fatalf("hostile post_dial-only flood was not throttled by non-refundable dial limiter!")
	}
	if len(env.sim.Posts()) != 0 {
		t.Fatalf("hostile post_dial-only flood must cause 0 HA POSTs, got %d", len(env.sim.Posts()))
	}

	// Clock jump past cert NotAfter closes live /v1/stream on next snapshot/ping!
	env.clk.Advance(time.Minute)
	sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
	defer scancel()
	ws, _, err := env.dialWS(t, sctx, "/v1/stream", env.files.clientLeaf.tlsCert)
	if err != nil {
		t.Fatalf("dial /v1/stream: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	if _, _, err := ws.Read(sctx); err != nil {
		t.Fatalf("initial stream snapshot: %v", err)
	}
	// Jump clock +48h past 24h clientLeaf.NotAfter.
	env.clk.Advance(48 * time.Hour)
	env.live.Push(simulator.CompactChangeFrame("sensor.living_temp", map[string]any{"s": "24.0"}))
	if _, _, rerr := ws.Read(sctx); rerr == nil {
		t.Fatalf("expected /v1/stream to close immediately after clock jump past cert NotAfter")
	}
}

func TestBrokerStoreFailureAfterPostLatchesFatal(t *testing.T) {
	env := startE2EBroker(t, nil)
	ctx := context.Background()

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

	env.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse(
		simulator.ServiceChangesJSON(simulator.ClimateStateJSON("climate.living_thermostat", "heat", defaultClimateAttrs(21.5))),
	))

	// Inject persistent disk failure on Broker store right before POST state persistence!
	var failDisk atomic.Bool
	env.store.syncFile = func(file *os.File) error {
		if failDisk.Load() {
			return errors.New("injected broker disk error")
		}
		return file.Sync()
	}

	actx, acancel := context.WithTimeout(ctx, 5*time.Second)
	defer acancel()
	ws, _, err := env.dialWS(t, actx, "/v1/actions", env.files.clientLeaf.tlsCert)
	if err != nil {
		t.Fatalf("dial /v1/actions: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()

	mapFP, _ := env.broker.MappingFP("living-thermostat")
	startRaw, _ := jsonv2.Marshal(brokerproto.ActionStart{
		ProtocolVersion: brokerproto.ProtocolVersion,
		Type:            "action_start",
		DeviceID:        "living-thermostat",
		InstallationFP:  env.broker.InstallationFP(),
		MappingFP:       mapFP,
		Capability:      "devices.capabilities.range",
		Instance:        "temperature",
		Value:           json.Number("21.5"),
		BudgetMS:        1500,
	})
	_ = ws.Write(actx, websocket.MessageText, startRaw)

	var result brokerproto.ActionResultFrame
	for {
		_, data, rerr := ws.Read(actx)
		if rerr != nil {
			t.Fatalf("read action frame: %v", rerr)
		}
		sf, perr := brokerproto.DecodeServerActionFrame(data)
		if perr != nil {
			t.Fatalf("decode frame: %v", perr)
		}
		if sf.Result != nil {
			result = *sf.Result
			break
		}
		if sf.Permit.Stage == homeassistant.StagePostWrite {
			failDisk.Store(true)
		}
		repRaw, _ := jsonv2.Marshal(brokerproto.PermitReply{Type: "permit_reply", Seq: sf.Permit.Seq, Allow: true})
		_ = ws.Write(actx, websocket.MessageText, repRaw)
	}
	if !result.HandedOff || result.Outcome != brokerproto.OutcomeUncertain || result.ErrKind != brokerproto.ErrKindBrokerStorageInvalid {
		t.Fatalf("expected handed_off=true + broker_storage_invalid + uncertain: %+v", result)
	}
	select {
	case <-env.broker.Fatal():
	case <-time.After(2 * time.Second):
		t.Fatalf("expected Broker to latch terminal failure after store error")
	}
}

func TestBrokerOfflineThermostatExcludedFromConfirmLimits(t *testing.T) {
	// Start HA with thermostat entity missing -> ConfirmLimitsSnapshot must report Online=false!
	initial := map[string]map[string]any{
		"sensor.living_temp": {
			"s": "22.5",
			"a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"},
		},
		"sensor.living_humidity": {
			"s": "45",
			"a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"},
		},
	}
	_ = startE2EBroker(t, initial)
	view, err := ControlGetConfirmLimits()
	if err != nil {
		t.Fatalf("ControlGetConfirmLimits: %v", err)
	}
	if len(view.Devices) != 1 || view.Devices[0].Online || view.Devices[0].EffectiveRange != nil {
		t.Fatalf("offline thermostat must not be marked online/confirmable: %+v", view.Devices)
	}
	if _, err := ControlPostConfirmLimits(ConfirmLimitsRequest{LimitsDigest: view.LimitsDigest}); !errors.Is(err, ErrConflict) {
		t.Fatalf("confirming 0 online thermostats must return ErrConflict, got %v", err)
	}
}

func TestBrokerActionValidationErrorsControlErrorsAndServe(t *testing.T) {
	env := startE2EBroker(t, nil)
	ctx := context.Background()

	// Control socket error paths: invalid JSON, unknown SPKI 404, extend permanent 409, bad query string.
	if err := ControlAdmitClient("not-hex", 0); err == nil {
		t.Fatalf("expected error on invalid SPKI admit")
	}
	if err := ControlAdmitClient(env.files.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("ControlAdmitClient: %v", err)
	}
	if err := ControlExtendRotation(env.files.clientLeaf.spkiHex, time.Hour); !errors.Is(err, ErrConflict) {
		t.Fatalf("extend permanent via control: got %v want ErrConflict", err)
	}
	if err := ControlExtendRotation(strings.Repeat("b", 64), time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("extend unknown via control: got %v want ErrNotFound", err)
	}
	if _, code, err := ControlRevokeClient(strings.Repeat("b", 64)); !errors.Is(err, ErrNotFound) || code != 1 {
		t.Fatalf("revoke unknown via control: code=%d err=%v", code, err)
	}

	// Warm up limiters.
	env.clk.Advance(2 * time.Minute)
	instFP := env.broker.InstallationFP()
	mapFP, _ := env.broker.MappingFP("living-thermostat")

	sendOneStart := func(as brokerproto.ActionStart) brokerproto.ActionResultFrame {
		t.Helper()
		actx, acancel := context.WithTimeout(ctx, 3*time.Second)
		defer acancel()
		ws, _, err := env.dialWS(t, actx, "/v1/actions", env.files.clientLeaf.tlsCert)
		if err != nil {
			t.Fatalf("dial /v1/actions: %v", err)
		}
		defer func() { _ = ws.CloseNow() }()
		raw, _ := jsonv2.Marshal(as)
		_ = ws.Write(actx, websocket.MessageText, raw)
		_, data, err := ws.Read(actx)
		if err != nil {
			t.Fatalf("read action_result: %v", err)
		}
		sf, err := brokerproto.DecodeServerActionFrame(data)
		if err != nil || sf.Result == nil {
			t.Fatalf("expected brokerproto.ActionResultFrame, got sf=%+v err=%v", sf, err)
		}
		return *sf.Result
	}

	// Wrong installation_fp -> installation_changed.
	badInst := instFP
	badInst[0] ^= 0xff
	if res := sendOneStart(brokerproto.ActionStart{
		ProtocolVersion: brokerproto.ProtocolVersion, Type: "action_start", DeviceID: "living-thermostat",
		InstallationFP: badInst, MappingFP: mapFP, Capability: "devices.capabilities.range",
		Instance: "temperature", Value: "21", BudgetMS: 1500,
	}); res.ErrKind != brokerproto.ErrKindInstallationChanged {
		t.Fatalf("expected installation_changed, got %+v", res)
	}

	// Unknown device -> DEVICE_NOT_FOUND.
	if res := sendOneStart(brokerproto.ActionStart{
		ProtocolVersion: brokerproto.ProtocolVersion, Type: "action_start", DeviceID: "synthetic-unknown-device-marker",
		InstallationFP: instFP, MappingFP: mapFP, Capability: "devices.capabilities.range",
		Instance: "temperature", Value: "21", BudgetMS: 1500,
	}); res.Code != "DEVICE_NOT_FOUND" {
		t.Fatalf("expected DEVICE_NOT_FOUND, got %+v", res)
	}

	// Climate sensor (not a thermostat) -> INVALID_ACTION + rejected audit event.
	if res := sendOneStart(brokerproto.ActionStart{
		ProtocolVersion: brokerproto.ProtocolVersion, Type: "action_start", DeviceID: "living-climate",
		InstallationFP: instFP, MappingFP: mapFP, Capability: "devices.capabilities.range",
		Instance: "temperature", Value: "21", BudgetMS: 1500,
	}); res.Code != "INVALID_ACTION" {
		t.Fatalf("expected INVALID_ACTION for sensor, got %+v", res)
	}
	if logs := env.auditLog.String(); !strings.Contains(logs, `"event":"rejected"`) || !strings.Contains(logs, `"device":"living-climate"`) || !strings.Contains(logs, `"code":"INVALID_ACTION"`) {
		t.Fatalf("expected rejected audit event for non-thermostat action, logs=%s", logs)
	}

	// Stale mapping_fp -> stale_mapping.
	badMap := mapFP
	badMap[0] ^= 0xff
	if res := sendOneStart(brokerproto.ActionStart{
		ProtocolVersion: brokerproto.ProtocolVersion, Type: "action_start", DeviceID: "living-thermostat",
		InstallationFP: instFP, MappingFP: badMap, Capability: "devices.capabilities.range",
		Instance: "temperature", Value: "21", BudgetMS: 1500,
	}); res.ErrKind != brokerproto.ErrKindStaleMapping {
		t.Fatalf("expected stale_mapping, got %+v", res)
	}

	// Unsupported capability -> INVALID_ACTION.
	if res := sendOneStart(brokerproto.ActionStart{
		ProtocolVersion: brokerproto.ProtocolVersion, Type: "action_start", DeviceID: "living-thermostat",
		InstallationFP: instFP, MappingFP: mapFP, Capability: "devices.capabilities.on_off",
		Instance: "on", Value: "21", BudgetMS: 1500,
	}); res.Code != "INVALID_ACTION" {
		t.Fatalf("expected INVALID_ACTION for bad capability, got %+v", res)
	}

	// Rate-limiting /v1/check (burst 2 -> 3rd returns 429).
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			RootCAs:      env.serverCA,
			ServerName:   "broker.local",
			Certificates: []tls.Certificate{env.files.clientLeaf.tlsCert},
			MinVersion:   tls.VersionTLS13,
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	got429 := false
	for range 4 {
		resp, err := hc.Get("https://" + env.addr + "/v1/check")
		if err != nil {
			t.Fatalf("check: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
		}
	}
	if !got429 {
		t.Fatalf("expected /v1/check rate limit 429 after burst 2")
	}

	// ConnPanic audit logging does not latch fatal.
	env.broker.Audit().ConnPanic("test_scope")
	if env.broker.FatalReason() != "" {
		t.Fatalf("ConnPanic must not latch terminal failure")
	}

	// Control socket EOF when Broker is stopped returns persisted=false, exit code 1.
	env.stop()
	resEOF, codeEOF, errEOF := ControlRevokeClient("all")
	if errEOF == nil || codeEOF != 1 || resEOF.Persisted || resEOF.ActionRequired == "" {
		t.Fatalf("control socket EOF must return persisted=false code=1: res=%+v code=%d err=%v", resEOF, codeEOF, errEOF)
	}
	env.broker.Audit().Close(ctx)
	if strings.Contains(env.auditLog.String(), "synthetic-unknown-device-marker") {
		t.Error("audit contains caller-supplied ID")
	}

}

func TestBrokerServeDirectEntrypoint(t *testing.T) {
	sim := simulator.NewControlled("test-ha-token-secret")
	defer sim.Close()
	sim.SetDefault(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON("°C")))
	_ = sim.AddLiveSession(simulator.CompactAddFrame(map[string]map[string]any{
		"sensor.living_temp":     {"s": "21.0", "a": map[string]any{"unit_of_measurement": "°C", "device_class": "temperature"}},
		"sensor.living_humidity": {"s": "50", "a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"}},
		"climate.living_thermostat": {
			"s": "heat",
			"a": defaultClimateAttrs(20.0),
		},
	}))
	haCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sim.Server.Certificate().Raw})
	now := time.Now().Truncate(time.Second)
	f := newBrokerTestFiles(t, sim.URL(), haCAPEM, now)
	// Replace fixed port 8443 with an ephemeral free port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	rawCfg, _ := os.ReadFile(f.configPath)
	_ = os.WriteFile(f.configPath, []byte(strings.Replace(string(rawCfg), "127.0.0.1:8443", addr, 1)), 0o644)
	t.Setenv("ALISA_HA_BROKER_RUNTIME_DIR", f.runtimeDir)

	cfg, err := LoadConfig(f.configPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	reg, err := device.Compile(cfg.Devices)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := InitStore(cfg, reg); err != nil {
		t.Fatalf("InitStore: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- Serve(ctx, f.configPath, io.Discard, io.Discard)
	}()
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		var buf bytes.Buffer
		if ok, err := ControlHealth(&buf); err == nil && ok {
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		cancel()
		t.Fatalf("Serve never became ready (err=%v)", <-errCh)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Serve shutdown: %v", err)
	}
}

func TestBrokerControlValidationStreamLimitsAndConnExpiryTimer(t *testing.T) {
	env := startE2EBroker(t, nil)
	ctx := context.Background()

	// Invalid control socket requests: query string, empty body, unknown JSON field.
	for _, tc := range []struct {
		path string
		body any
	}{
		{"/admit-client?x=1", AdmitClientRequest{SPKI: env.files.clientLeaf.spkiHex}},
		{"/admit-client", nil},
		{"/admit-client", map[string]any{"unknown": 1}},
	} {
		_, status, err := brokerControlDo(http.MethodPost, tc.path, tc.body)
		if err != nil || status != http.StatusBadRequest {
			t.Fatalf("bad control req %s: status=%d err=%v", tc.path, status, err)
		}
	}

	// Runtime dir validation: relative path and 0755 dir fail closed.
	origDir := os.Getenv("ALISA_HA_BROKER_RUNTIME_DIR")
	t.Setenv("ALISA_HA_BROKER_RUNTIME_DIR", "relative/dir")
	if _, err := LockControl(); err == nil {
		t.Fatalf("expected LockControl to reject relative runtime dir")
	}
	badDir := t.TempDir()
	_ = os.Chmod(badDir, 0o755)
	t.Setenv("ALISA_HA_BROKER_RUNTIME_DIR", badDir)
	if _, err := LockControl(); err == nil {
		t.Fatalf("expected LockControl to reject 0755 runtime dir")
	}
	t.Setenv("ALISA_HA_BROKER_RUNTIME_DIR", origDir)
	// Second LockControl on already-locked runtime dir fails.
	if _, err := LockControl(); err == nil {
		t.Fatalf("expected LockControl to fail when already locked")
	}

	// Admit client and test /v1/stream open rate limiter (burst 2 -> 3rd returns 429).
	if err := ControlAdmitClient(env.files.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("ControlAdmitClient: %v", err)
	}
	env.clk.Advance(2 * time.Minute)
	sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
	defer scancel()
	for i := range 2 {
		ws, _, err := env.dialWS(t, sctx, "/v1/stream", env.files.clientLeaf.tlsCert)
		if err != nil {
			t.Fatalf("stream open %d: %v", i+1, err)
		}
		_, _, _ = ws.Read(sctx)
		_ = ws.CloseNow()
		// Wait briefly for server handler to release streamActive.
		deadline := time.Now().Add(time.Second)
		for env.broker.streamActive.Load() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if _, status, err := env.dialWS(t, sctx, "/v1/stream", env.files.clientLeaf.tlsCert); err == nil || status != http.StatusTooManyRequests {
		t.Fatalf("3rd rapid /v1/stream open: expected 429, got status=%d err=%v", status, err)
	}

	// Verify armConnTimerLocked closes a live connection automatically when SPKI rotation expires!
	env.clk.Advance(2 * time.Minute)
	leaf2 := env.files.clientCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns: []string{"adapter.broker.local"}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		notBefore: env.clk.Now().Add(-time.Hour), notAfter: env.clk.Now().Add(48 * time.Hour), serial: 99,
	})
	ws, _, err := env.dialWS(t, sctx, "/v1/stream", env.files.clientLeaf.tlsCert)
	if err != nil {
		t.Fatalf("open stream before short rotation: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()
	if _, _, err := ws.Read(sctx); err != nil {
		t.Fatalf("read initial snapshot: %v", err)
	}
	// Rotate with 1s TTL on old key1 -> armConnTimerLocked re-arms timer for 1s -> closes ws!
	if err := ControlAdmitClient(leaf2.spkiHex, time.Second); err != nil {
		t.Fatalf("rotate with 1s TTL: %v", err)
	}
	if _, _, rerr := ws.Read(sctx); rerr == nil {
		t.Fatalf("expected live /v1/stream to close automatically when rotation TTL expired")
	}

	// Action G0 + No-Op flow (after an uncertain 500 POST): exercises g0_dial, g0_write, no_op.
	env.clk.Advance(2 * time.Minute)
	view, err := ControlGetConfirmLimits()
	if err != nil {
		t.Fatalf("ControlGetConfirmLimits: %v", err)
	}
	if _, err := ControlPostConfirmLimits(ConfirmLimitsRequest{LimitsDigest: view.LimitsDigest}); err != nil {
		t.Fatalf("ControlPostConfirmLimits: %v", err)
	}
	mapFP, _ := env.broker.MappingFP("living-thermostat")
	runSimple := func(val string) brokerproto.ActionResultFrame {
		actx, acancel := context.WithTimeout(ctx, 5*time.Second)
		defer acancel()
		aws, _, err := env.dialWS(t, actx, "/v1/actions", leaf2.tlsCert)
		if err != nil {
			t.Fatalf("dial /v1/actions: %v", err)
		}
		defer func() { _ = aws.CloseNow() }()
		startRaw, _ := jsonv2.Marshal(brokerproto.ActionStart{
			ProtocolVersion: brokerproto.ProtocolVersion, Type: "action_start", DeviceID: "living-thermostat",
			InstallationFP: env.broker.InstallationFP(), MappingFP: mapFP,
			Capability: "devices.capabilities.range", Instance: "temperature",
			Value: json.Number(val), BudgetMS: 1500,
		})
		_ = aws.Write(actx, websocket.MessageText, startRaw)
		for {
			_, data, rerr := aws.Read(actx)
			if rerr != nil {
				t.Fatalf("read action frame: %v", rerr)
			}
			sf, perr := brokerproto.DecodeServerActionFrame(data)
			if perr != nil {
				t.Fatalf("decode: %v", perr)
			}
			if sf.Result != nil {
				return *sf.Result
			}
			rep, _ := jsonv2.Marshal(brokerproto.PermitReply{Type: "permit_reply", Seq: sf.Permit.Seq, Allow: true})
			_ = aws.Write(actx, websocket.MessageText, rep)
		}
	}
	env.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.StatusResponse(http.StatusInternalServerError, ""))
	r1 := runSimple("21")
	if !r1.HandedOff || r1.Outcome != brokerproto.OutcomeUncertain {
		t.Fatalf("expected uncertain on 500 POST: %+v", r1)
	}
	env.clk.Advance(time.Minute)
	env.sim.Queue(http.MethodGet, "/api/states/climate.living_thermostat", simulator.JSONResponse(
		simulator.ClimateStateJSON("climate.living_thermostat", "heat", defaultClimateAttrs(21.0)),
	))
	r2 := runSimple("21")
	if r2.HandedOff || r2.Outcome != brokerproto.OutcomeDone || r2.Target != "21" {
		t.Fatalf("expected G0+no-op done with handed_off=false: %+v", r2)
	}

	// Verify RunMaintenance prunes expired key1 automatically and reloads Client CA bundle.
	env.clk.Advance(2 * time.Hour)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, exists := env.broker.Trust().Snapshot().Allowed[env.files.clientLeaf.spki]; !exists {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, exists := env.broker.Trust().Snapshot().Allowed[env.files.clientLeaf.spki]; exists {
		t.Fatalf("expected RunMaintenance to prune expired key1")
	}

	// Verify client disconnect mid-action cancels gwCtx and permit seq mismatch closes connection safely.
	env.clk.Advance(2 * time.Minute)
	actx, acancel := context.WithTimeout(ctx, 3*time.Second)
	defer acancel()
	aws, _, err := env.dialWS(t, actx, "/v1/actions", leaf2.tlsCert)
	if err != nil {
		t.Fatalf("dial /v1/actions for seq mismatch: %v", err)
	}
	startRaw, _ := jsonv2.Marshal(brokerproto.ActionStart{
		ProtocolVersion: brokerproto.ProtocolVersion, Type: "action_start", DeviceID: "living-thermostat",
		InstallationFP: env.broker.InstallationFP(), MappingFP: mapFP,
		Capability: "devices.capabilities.range", Instance: "temperature",
		Value: json.Number("22"), BudgetMS: 1500,
	})
	_ = aws.Write(actx, websocket.MessageText, startRaw)
	if _, _, err := aws.Read(actx); err != nil {
		t.Fatalf("read first permit: %v", err)
	}
	// Send wrong seq (999) -> Broker rejects & aborts action cleanly with 0 POSTs.
	badRep, _ := jsonv2.Marshal(brokerproto.PermitReply{Type: "permit_reply", Seq: 999, Allow: true})
	_ = aws.Write(actx, websocket.MessageText, badRep)
	_, _, _ = aws.Read(actx)
	_ = aws.CloseNow()

	// Incompatible HA temperature unit (°F) keeps Broker unready with incompatible_unit fault.
	env.sim.SetDefault(http.MethodGet, "/api/config", simulator.JSONResponse(simulator.ConfigUnitJSON("°F")))
	_ = env.sim.AddLiveSession(simulator.CompactAddFrame(map[string]map[string]any{
		"sensor.living_temp":        {"s": "72", "a": map[string]any{"unit_of_measurement": "°F", "device_class": "temperature"}},
		"sensor.living_humidity":    {"s": "50", "a": map[string]any{"unit_of_measurement": "%", "device_class": "humidity"}},
		"climate.living_thermostat": {"s": "heat", "a": defaultClimateAttrs(70.0)},
	}))
	env.live.Drop()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if env.broker.Health().Fault == "incompatible_unit" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if h := env.broker.Health(); h.Ready || h.Fault != "incompatible_unit" {
		t.Fatalf("expected unready with incompatible_unit fault, got %+v", h)
	}
}

func assertCrashWriteCharge(t *testing.T, cfg *Config, now time.Time) {
	t.Helper()
	crash := *cfg
	crash.StateDir = t.TempDir()
	crash.InstallationDir = t.TempDir()
	mkdirPrivate(t, crash.StateDir)
	mkdirPrivate(t, crash.InstallationDir)
	for src, dst := range map[string]string{cfg.StateDir + "/state.json": crash.StateDir + "/state.json", cfg.InstallationDir + "/installation.json": crash.InstallationDir + "/installation.json"} {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		writePrivateFile(t, dst, data, 0600)
	}
	crash.Limits.DailyWrites = 1
	const id = "living-thermostat"
	for range 2 {
		st, err := OpenStore(&crash)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := st.Snapshot()
		st.Close()
		if err != nil {
			t.Fatal(err)
		}
		clk := newFakeClock(now)
		ls := NewLimiterSet(crash.Limits, []string{id}, snap.Data.WriteWindows, clk.Now)
		clk.Advance(time.Minute)
		if ls.CanWrite(id) {
			t.Fatal("daily charge missing between POST and confirming GET")
		}
	}
}

func TestBrokerControlPathsAndCancellation(t *testing.T) {
	env := startE2EBroker(t, nil)
	for _, path := range []string{"/healthz?x=1", "/confirm-limits?"} {
		_, status, err := brokerControlDo(http.MethodGet, path, nil)
		if err != nil || status != http.StatusBadRequest {
			t.Fatalf("GET %s: %v %d", path, err, status)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	view, _ := env.broker.ConfirmLimitsSnapshot()
	cancel()
	if _, err := env.broker.ConfirmLimits(ctx, ConfirmLimitsRequest{LimitsDigest: view.LimitsDigest}); !errors.Is(err, context.Canceled) || env.broker.FatalReason() != "" {
		t.Fatalf("cancelled confirmation: %v", err)
	}
	if err := ControlAdmitClient(env.files.clientLeaf.spkiHex, 0); err != nil {
		t.Fatal(err)
	}
	var other, active atomic.Bool
	other.Store(true)
	active.Store(true)
	defer env.broker.trust.trackAction(env.files.serverLeaf.spki, &other)()
	defer env.broker.trust.trackAction(env.files.clientLeaf.spki, &active)()
	res, code, err := ControlRevokeClient(env.files.clientLeaf.spkiHex)
	if err != nil || code != 3 || res.WritesAlreadyHandedOff != 1 {
		t.Fatalf("scoped warning: %+v %d %v", res, code, err)
	}
}

func TestControlDirPreservesReplacements(t *testing.T) {
	dir := newBrokerTestFiles(t, "", nil, time.Now()).runtimeDir
	t.Setenv("ALISA_HA_BROKER_RUNTIME_DIR", dir)
	d, err := LockControl()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	path := filepath.Join(dir, controlSocketName)
	writePrivateFile(t, path, []byte("keep"), 0600)
	if _, err := d.Listen(t.Context()); !errors.Is(err, errControl) {
		t.Fatalf("overwrote a regular file: %v", err)
	}
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	ln, err := d.Listen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := dialBrokerControl(t.Context(), "", ""); !errors.Is(err, errControl) {
		t.Fatalf("accepted unsafe socket: %v", err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	writePrivateFile(t, path, []byte("keep"), 0600)
	_ = ln.Close()
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
		t.Fatal("listener deleted replacement")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Listen(t.Context()); !errors.Is(err, errRuntimeDir) {
		t.Fatal("accepted changed directory")
	}
}

func TestBrokerTLSReloadRetainsLastGoodPair(t *testing.T) {
	env := startE2EBroker(t, nil)
	b := env.broker
	original := b.serverCert.Load().Leaf
	roots := maps.Clone(b.trust.Snapshot().RootDigests)
	// Let the production maintenance loop own reloads. A second manual
	// reload can race publication of an earlier tick's status.
	waitReload := func(failed bool) {
		t.Helper()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		deadline := time.After(3 * time.Second)
		for {
			h := b.Health()
			if !h.Ready || !b.serverCert.Load().Leaf.Equal(original) || !maps.Equal(roots, b.trust.Snapshot().RootDigests) {
				t.Fatal("lost readiness or last valid TLS credentials")
			}
			if h.TLSReloadFailed == failed && h.ClientCAReloadFailed == failed {
				return
			}
			select {
			case <-tick.C:
			case <-deadline:
				t.Fatalf("reload flags: server=%t client CA=%t, want both %t", h.TLSReloadFailed, h.ClientCAReloadFailed, failed)
			}
		}
	}
	files := map[string][]byte{}
	for _, path := range []string{env.files.serverCert, env.files.clientCAFile} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		files[path] = data
		writePrivateFile(t, path, []byte("invalid"), 0644)
	}
	waitReload(true)
	for path, data := range files {
		writePrivateFile(t, path, data, 0644)
	}
	waitReload(false)
	srv := b.NewHTTPServer()
	if srv.Protocols.HTTP2() || !srv.Protocols.HTTP1() || !slices.Equal(srv.TLSConfig.NextProtos, []string{"http/1.1"}) {
		t.Fatal("unexpected application protocols")
	}
}

func TestBrokerLateActionSettlement(t *testing.T) {
	env := startE2EBroker(t, nil)
	const id = "living-thermostat"
	ctx := t.Context()
	first := env.clk.Now().Unix()
	a, err := env.broker.reserveDailyWrite(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	env.clk.Advance(time.Minute)
	second := env.clk.Now().Unix()
	b, err := env.broker.reserveDailyWrite(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.broker.persistActionState(ctx, id, b, second); err != nil {
		t.Fatal(err)
	}
	env.live.Push(simulator.CompactChangeFrame("climate.living_thermostat", map[string]any{"a": map[string]any{"max_temp": 22}}))
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(3 * time.Second)
	for {
		snap, err := env.store.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		if snap.Data.Approvals[id].Range.Max == "22" {
			break
		}
		select {
		case <-deadline:
			t.Fatal("stream did not narrow limits")
		case <-tick.C:
		}
	}
	if err := env.broker.persistActionState(ctx, id, a, first); err != nil {
		t.Fatal(err)
	}
	env.stop()
	if logs := env.auditLog.String(); strings.Count(logs, `"event":"approval_narrowed"`) != 1 || !strings.Contains(logs, `"device":"living-thermostat"`) || strings.Contains(logs, "climate.living_thermostat") {
		t.Error("expected one sanitized narrowing record after durable commit")
	}
	env.store.Close()
	for range 2 {
		st, err := OpenStore(env.cfg)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := st.Snapshot()
		st.Close()
		if err != nil || snap.Data.Approvals[id].Range.Max != "22" || !slices.Equal(snap.Data.WriteWindows[id], []int64{first, second}) {
			t.Fatalf("late settlement lost narrowing or charge: %v %v", err, snap.Data.WriteWindows[id])
		}
	}
}

func TestAuditApprovalReset(t *testing.T) {
	env := startE2EBroker(t, nil)
	const id = "living-thermostat"
	// Simulate the first durable approval after an operator changes limits.
	err := env.broker.updateApprovals(t.Context(), func(d *StoreData) error {
		a := d.Approvals[id]
		a.Limits.Max = "25"
		a.Range.Max = "25"
		d.Approvals[id] = a
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	env.stop()
	if strings.Contains(env.auditLog.String(), "approval_narrowed") {
		t.Fatal("configuration reset reported as narrowing")
	}
}

func TestAuditBinaryActionFrame(t *testing.T) {
	env := startE2EBroker(t, nil)
	if err := ControlAdmitClient(env.files.clientLeaf.spkiHex, 0); err != nil {
		t.Fatal(err)
	}
	env.clk.Advance(time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ws, _, err := env.dialWS(t, ctx, "/v1/actions", env.files.clientLeaf.tlsCert)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	if err := ws.Write(ctx, websocket.MessageBinary, []byte("synthetic-frame-marker")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ws.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("expected invalid frame to close connection")
	}
	env.stop()
	if logs := env.auditLog.String(); !strings.Contains(logs, `"reason":"invalid_frame"`) || strings.Contains(logs, "synthetic-frame-marker") {
		t.Fatal("missing sanitized invalid frame summary")
	}
}

func TestBrokerPreWriteGuards(t *testing.T) {
	for _, tc := range []struct {
		name          string
		triggerStage  homeassistant.DispatchStage
		queuePost     bool
		trigger       func(env *e2eBrokerEnv, permitTTL time.Duration) func()
		wantHandedOff bool
		wantPosts     int
		wantErrKind   string
	}{
		{
			name:         "peer_revoked_before_prewrite",
			triggerStage: homeassistant.StagePostWrite,
			trigger: func(env *e2eBrokerEnv, _ time.Duration) func() {
				// Hold controlMu so background PruneExpired cannot sever the WS
				// before PreWrite runs; simulate RevokeClient step 1 removing the
				// peer in memory right after authorize(post_write) passed.
				env.broker.trust.controlMu.Lock()
				cur := env.broker.trust.Snapshot()
				env.broker.trust.trust.Store(&TrustSnapshot{
					Epoch:       cur.Epoch + 1,
					Allowed:     nil,
					Roots:       cur.Roots,
					RootDigests: cur.RootDigests,
				})
				return func() { env.broker.trust.controlMu.Unlock() }
			},
			wantErrKind: brokerproto.ErrKindDenied,
		},
		{
			name:         "write_budget_exhausted_before_prewrite",
			triggerStage: homeassistant.StagePostWrite,
			trigger: func(env *e2eBrokerEnv, _ time.Duration) func() {
				// Exhaust the write bucket between StagePostDial CanWrite and PreWrite ConsumeWrite.
				drained := false
				for i := 0; i < 64; i++ {
					if _, ok := env.broker.limits.ConsumeWrite("living-thermostat"); !ok {
						drained = true
						break
					}
				}
				if !drained {
					t.Error("expected ConsumeWrite loop to exhaust write budget")
				}
				return func() {}
			},
			wantErrKind: brokerproto.ErrKindRateLimited,
		},
		{
			name:         "post_write_permit_expired_at_ttl_boundary",
			triggerStage: homeassistant.StagePostWrite,
			trigger: func(env *e2eBrokerEnv, permitTTL time.Duration) func() {
				// Advance exactly permitTTL so elapsed == ttl is rejected before POST write.
				env.clk.Advance(permitTTL)
				return func() {}
			},
			wantErrKind: brokerproto.ErrKindDenied,
		},
		{
			name:          "g_write_permit_expired_at_ttl_boundary",
			triggerStage:  homeassistant.StageGWrite,
			queuePost:     true,
			wantHandedOff: true,
			wantPosts:     1,
			trigger: func(env *e2eBrokerEnv, permitTTL time.Duration) func() {
				// Advance exactly permitTTL on a non-POST stage so PreWrite rejects
				// elapsed == ttl before writing the confirming GET to HA.
				env.clk.Advance(permitTTL)
				return func() {}
			},
			wantErrKind: brokerproto.ErrKindDenied,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := startE2EBroker(t, nil)
			if err := ControlAdmitClient(env.files.clientLeaf.spkiHex, 0); err != nil {
				t.Fatal(err)
			}
			view, _ := env.broker.ConfirmLimitsSnapshot()
			if _, err := env.broker.ConfirmLimits(t.Context(), ConfirmLimitsRequest{LimitsDigest: view.LimitsDigest}); err != nil {
				t.Fatal(err)
			}
			env.clk.Advance(2 * time.Minute)
			if tc.queuePost {
				env.sim.Queue(http.MethodPost, "/api/services/climate/set_temperature", simulator.JSONResponse("[]"))
			}
			var mapFP [32]byte
			for _, d := range env.broker.latestSnap.Load().Devices {
				if d.ID == "living-thermostat" {
					mapFP = d.MappingFP
					break
				}
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ws, _, err := env.dialWS(t, ctx, "/v1/actions", env.files.clientLeaf.tlsCert)
			if err != nil {
				t.Fatalf("dial /v1/actions: %v", err)
			}
			defer ws.CloseNow()
			startRaw, _ := jsonv2.Marshal(brokerproto.ActionStart{
				ProtocolVersion: brokerproto.ProtocolVersion, Type: "action_start", DeviceID: "living-thermostat",
				InstallationFP: env.broker.InstallationFP(), MappingFP: mapFP,
				Capability: "devices.capabilities.range", Instance: "temperature",
				Value: json.Number("22"), BudgetMS: 1500,
			})
			if err := ws.Write(ctx, websocket.MessageText, startRaw); err != nil {
				t.Fatal(err)
			}
			var release func()
			defer func() {
				if release != nil {
					release()
				}
			}()
			var result *brokerproto.ActionResultFrame
			for {
				_, raw, err := ws.Read(ctx)
				if err != nil {
					t.Fatalf("ws.Read: %v", err)
				}
				frame, err := brokerproto.DecodeServerActionFrame(raw)
				if err != nil {
					t.Fatalf("brokerproto.DecodeServerActionFrame: %v", err)
				}
				if frame.Result != nil {
					result = frame.Result
					break
				}
				if frame.Permit.Stage == tc.triggerStage {
					release = tc.trigger(env, time.Duration(frame.Permit.TTLMS)*time.Millisecond)
				}
				rep, _ := jsonv2.Marshal(brokerproto.PermitReply{Type: "permit_reply", Seq: frame.Permit.Seq, Allow: true})
				if err := ws.Write(ctx, websocket.MessageText, rep); err != nil {
					t.Fatal(err)
				}
			}
			if result.HandedOff != tc.wantHandedOff || result.ErrKind != tc.wantErrKind {
				t.Fatalf("%s: result=%+v, want HandedOff=%v ErrKind=%q", tc.name, result, tc.wantHandedOff, tc.wantErrKind)
			}
			if len(env.sim.Posts()) != tc.wantPosts {
				t.Fatalf("%s: HA POSTs=%d, want %d", tc.name, len(env.sim.Posts()), tc.wantPosts)
			}
			for _, req := range env.sim.Requests() {
				if req.Method == http.MethodGet && req.Path == "/api/states/climate.living_thermostat" {
					t.Fatalf("%s: PreWrite allowed HA state GET despite denial", tc.name)
				}
			}
		})
	}
}

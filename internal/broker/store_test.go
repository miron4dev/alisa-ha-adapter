//go:build unix

package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func TestStoreLifecycleReconcileAndFailClosed(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	f := newBrokerTestFiles(t, "", nil, now)
	cfg, err := LoadConfig(f.configPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	reg, err := device.Compile(cfg.Devices)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// OpenStore fails before init.
	if _, err := OpenStore(cfg); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("OpenStore before init: got %v want ErrStoreInvalid", err)
	}

	// InitStore creates empty allowlist and empty confirmed_thermostats.
	if err := InitStore(cfg, reg); err != nil {
		t.Fatalf("InitStore: %v", err)
	}
	// Second InitStore fails with ErrStoreNotEmpty.
	if err := InitStore(cfg, reg); !errors.Is(err, ErrStoreNotEmpty) {
		t.Fatalf("InitStore twice: got %v want ErrStoreNotEmpty", err)
	}

	st, err := OpenStore(cfg)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	snap0, err := st.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap0.Data.AllowedSPKIs) != 0 || len(snap0.Data.ConfirmedThermostats) != 0 {
		t.Fatalf("init store must start with empty allowlist and empty confirmed_thermostats: %+v", snap0.Data)
	}
	// Concurrent OpenStore fails with ErrStoreBusy.
	if _, err := OpenStore(cfg); !errors.Is(err, ErrStoreBusy) {
		t.Fatalf("second OpenStore while locked: got %v want ErrStoreBusy", err)
	}
	st.Close()

	// Offline admit & revoke.
	spki1 := f.clientLeaf.spkiHex
	if err := OfflineAdmitClient(cfg, strings.ToUpper(spki1), 0, now); err == nil {
		t.Fatalf("expected non-canonical uppercase SPKI to be rejected")
	}
	if err := OfflineAdmitClient(cfg, spki1, 0, now); err != nil {
		t.Fatalf("OfflineAdmitClient: %v", err)
	}
	removed, rem, err := OfflineRevokeClient(cfg, spki1)
	if err != nil || removed != 1 || rem != 0 {
		t.Fatalf("OfflineRevokeClient: removed=%d rem=%d err=%v", removed, rem, err)
	}
	if _, _, err := OfflineRevokeClient(cfg, spki1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("OfflineRevokeClient second time: got %v want ErrNotFound", err)
	}

	// ReconcileConfig: A -> B -> A increments HAGeneration so installation_fp NEVER reverts!
	st, err = OpenStore(cfg)
	if err != nil {
		t.Fatalf("OpenStore reopen: %v", err)
	}
	ctx := context.Background()
	snapA1, err := st.ReconcileConfig(ctx, cfg, reg, now)
	if err != nil {
		t.Fatalf("ReconcileConfig A1: %v", err)
	}
	fpA1 := ComputeInstallationFP(snapA1.Data.FPKey, snapA1.Data.HAGeneration, cfg.HomeAssistant.URL, cfg.HomeAssistant.InstallationID)

	// Confirm thermostat while on A1.
	tDev, _ := reg.Lookup("living-thermostat")
	mapFP1 := ComputeMappingFP(snapA1.Data.FPKey, tDev, snapA1.Data.Mappings["living-thermostat"].Generation)
	_, err = st.Update(ctx, false, func(d *StoreData) error {
		d.ConfirmedThermostats = map[string]storage.Digest{"living-thermostat": mapFP1}
		d.Approvals = map[string]thermostat.Approval{
			"living-thermostat": {
				Limits: device.Limits{Min: "16", Max: "24", Step: "0.5"},
				Range:  device.Range{Min: "17", Max: "21", Precision: "0.5"},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed confirmed thermostat: %v", err)
	}

	// Switch to HA installation B, then back to A.
	cfgB := *cfg
	cfgB.HomeAssistant.InstallationID = "home-test-2"
	snapB, err := st.ReconcileConfig(ctx, &cfgB, reg, now)
	if err != nil {
		t.Fatalf("ReconcileConfig B: %v", err)
	}
	if snapB.Data.HAGeneration != snapA1.Data.HAGeneration+1 {
		t.Fatalf("HAGeneration did not increment on A->B: %d vs %d", snapB.Data.HAGeneration, snapA1.Data.HAGeneration)
	}
	if len(snapB.Data.ConfirmedThermostats) != 0 || len(snapB.Data.Approvals) != 0 {
		t.Fatalf("HA switch must clear confirmed_thermostats and approvals")
	}

	snapA2, err := st.ReconcileConfig(ctx, cfg, reg, now)
	if err != nil {
		t.Fatalf("ReconcileConfig A2: %v", err)
	}
	fpA2 := ComputeInstallationFP(snapA2.Data.FPKey, snapA2.Data.HAGeneration, cfg.HomeAssistant.URL, cfg.HomeAssistant.InstallationID)
	if fpA2 == fpA1 {
		t.Fatalf("A->B->A produced identical installation_fp; generation counter failed")
	}

	// Device remove and re-add retains & increments mapping_generation so mapping_fp NEVER reverts!
	regNoThermo, err := device.Compile(cfg.Devices[:1])
	if err != nil {
		t.Fatalf("Compile without thermostat: %v", err)
	}
	snapRemoved, err := st.ReconcileConfig(ctx, cfg, regNoThermo, now)
	if err != nil {
		t.Fatalf("ReconcileConfig remove thermostat: %v", err)
	}
	recRemoved := snapRemoved.Data.Mappings["living-thermostat"]
	if recRemoved.Present || recRemoved.Generation == 0 {
		t.Fatalf("removed device must keep Generation>0 with Present=false: %+v", recRemoved)
	}
	snapReadded, err := st.ReconcileConfig(ctx, cfg, reg, now)
	if err != nil {
		t.Fatalf("ReconcileConfig re-add thermostat: %v", err)
	}
	recReadded := snapReadded.Data.Mappings["living-thermostat"]
	if !recReadded.Present || recReadded.Generation <= recRemoved.Generation {
		t.Fatalf("re-added device must increment Generation: before=%+v after=%+v", recRemoved, recReadded)
	}
	mapFP2 := ComputeMappingFP(snapReadded.Data.FPKey, tDev, recReadded.Generation)
	if mapFP2 == mapFP1 {
		t.Fatalf("remove+re-add produced identical mapping_fp")
	}
	// Device mapping change M1 -> M2 -> M1 also increments generation.
	modDevices := append([]config.Device(nil), cfg.Devices...)
	modDevices[1].Entity = "climate.living_thermostat_alt"
	regAlt, err := device.Compile(modDevices)
	if err != nil {
		t.Fatalf("Compile alt: %v", err)
	}
	_, err = st.Update(ctx, false, func(d *StoreData) error {
		d.ConfirmedThermostats = map[string]storage.Digest{"living-thermostat": mapFP2}
		d.Approvals = map[string]thermostat.Approval{"living-thermostat": {
			Limits: device.Limits{Min: "16", Max: "24", Step: "0.5"}, Range: device.Range{Min: "17", Max: "21", Precision: "0.5"},
		}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	snapM2, err := st.ReconcileConfig(ctx, cfg, regAlt, now)
	if err != nil {
		t.Fatalf("ReconcileConfig M2: %v", err)
	}
	if len(snapM2.Data.ConfirmedThermostats) != 0 || snapM2.Data.Approvals["living-thermostat"].Range.Max != "21" {
		t.Fatal("replacement must require confirmation and retain narrowed household limits")
	}
	snapM1Again, err := st.ReconcileConfig(ctx, cfg, reg, now)
	if err != nil {
		t.Fatalf("ReconcileConfig M1 again: %v", err)
	}
	if snapM1Again.Data.Mappings["living-thermostat"].Generation <= snapM2.Data.Mappings["living-thermostat"].Generation {
		t.Fatalf("M1->M2->M1 must increment mapping_generation")
	}
	// Startup ReconcileConfig prunes expired rotation SPKIs and stale >24h WriteWindows.
	_, err = st.Update(ctx, false, func(d *StoreData) error {
		d.AllowedSPKIs = map[string]SPKIEntry{spki1: {Expiry: now.Add(-time.Minute).Unix(), RotationStarted: now.Add(-2 * time.Hour).Unix()}}
		d.WriteWindows = map[string][]int64{"living-thermostat": {now.Add(-48 * time.Hour).Unix()}}
		return nil
	})
	if err != nil {
		t.Fatalf("seed stale SPKI/WriteWindows: %v", err)
	}
	snapPruned, err := st.ReconcileConfig(ctx, cfg, reg, now)
	if err != nil {
		t.Fatalf("ReconcileConfig prune: %v", err)
	}
	if len(snapPruned.Data.AllowedSPKIs) != 0 || len(snapPruned.Data.WriteWindows) != 0 {
		t.Fatalf("expected expired SPKI and stale WriteWindows to be pruned: %+v", snapPruned.Data)
	}
	st.Close()

	// OfflineRevokeClient("all") on empty vs populated store.
	if remv, rem, err := OfflineRevokeClient(cfg, "all"); err != nil || remv != 0 || rem != 0 {
		t.Fatalf("OfflineRevokeClient(all) on empty: remv=%d rem=%d err=%v", remv, rem, err)
	}
	if err := OfflineAdmitClient(cfg, spki1, 0, now); err != nil {
		t.Fatalf("OfflineAdmitClient before revoke all: %v", err)
	}
	if remv, rem, err := OfflineRevokeClient(cfg, "all"); err != nil || remv != 1 || rem != 0 {
		t.Fatalf("OfflineRevokeClient(all) on populated: remv=%d rem=%d err=%v", remv, rem, err)
	}

	// Leftover .tmp file or "revoking" marker fails closed until RecoverStore!
	tmpPath := filepath.Join(f.stateDir, ".state.json.tmp")
	writePrivateFile(t, tmpPath, []byte("{}"), 0o600)
	if _, err := OpenStore(cfg); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("expected ErrStoreInvalid with leftover .tmp, got %v", err)
	}
	_ = os.Remove(tmpPath)

	instPath := filepath.Join(f.instDir, "installation.json")
	instRaw, err := os.ReadFile(instPath)
	if err != nil {
		t.Fatalf("read installation.json: %v", err)
	}
	writePrivateFile(t, instPath, bytes.Replace(instRaw, []byte(`"clean"`), []byte(`"revoking"`), 1), 0o600)
	if _, err := OpenStore(cfg); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("expected ErrStoreInvalid with revoking marker, got %v", err)
	}

	// RecoverStore resets storage, rotates fp_key, clears allowlist & confirmed_thermostats.
	oldFPKey := snapA1.Data.FPKey
	if err := RecoverStore(cfg, reg); err != nil {
		t.Fatalf("RecoverStore: %v", err)
	}
	st, err = OpenStore(cfg)
	if err != nil {
		t.Fatalf("OpenStore after RecoverStore: %v", err)
	}
	defer st.Close()
	recSnap, err := st.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot after RecoverStore: %v", err)
	}
	if recSnap.Data.FPKey == oldFPKey {
		t.Fatalf("RecoverStore must rotate fp_key")
	}
	if len(recSnap.Data.AllowedSPKIs) != 0 || len(recSnap.Data.ConfirmedThermostats) != 0 || len(recSnap.Data.Approvals) != 0 {
		t.Fatalf("RecoverStore must leave allowlist, confirmed_thermostats, and approvals empty")
	}
}

func TestLimiterSetColdStartDialReservationAndDailyCap(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	cfg := RateLimitConfig{}
	if err := cfg.applyDefaults(); err != nil {
		t.Fatalf("applyDefaults: %v", err)
	}
	cfg.DailyWrites = 3

	ls := NewLimiterSet(cfg, []string{"t1", "t2"}, nil, clk.Now)

	// Cold start: 0 tokens immediately at startup!
	if ls.AllowActionStart() || ls.AllowStreamOpen() || ls.AllowCheck() || ls.ConsumeDial("t1") || ls.CanWrite("t1") {
		t.Fatalf("expected all buckets to start cold (0 tokens)")
	}

	// Advance 2 minutes: buckets fill to burst.
	clk.Advance(2 * time.Minute)
	if !ls.AllowStreamOpen() {
		t.Fatalf("streamOpens 1 should succeed")
	}
	if !ls.AllowStreamOpen() {
		t.Fatalf("streamOpens 2 should succeed")
	}
	if ls.AllowStreamOpen() {
		t.Fatalf("streamOpens 3 should deny after burst 2")
	}
	if !ls.AllowCheck() {
		t.Fatalf("checkCalls 1 should succeed")
	}
	if !ls.AllowCheck() {
		t.Fatalf("checkCalls 2 should succeed")
	}
	if ls.AllowCheck() {
		t.Fatalf("checkCalls 3 should deny after burst 2")
	}

	// Non-refundable POST dial + confirming-GET reservation:
	// DialBurst is 4. Consuming POST+reserve G takes 2 tokens.
	// Releasing G refunds only 1 token (POST dial is NEVER refunded!).
	resv1, ok := ls.ConsumePostDialAndReserveG("t1")
	if !ok {
		t.Fatalf("first ConsumePostDialAndReserveG failed")
	}
	resv1.Release() // 1 dial spent (POST), 3 remaining.
	resv2, ok := ls.ConsumePostDialAndReserveG("t1")
	if !ok {
		t.Fatalf("second ConsumePostDialAndReserveG failed")
	}
	resv2.Release() // 2 spent, 2 remaining.
	resv3, ok := ls.ConsumePostDialAndReserveG("t1")
	if !ok {
		t.Fatalf("third ConsumePostDialAndReserveG failed")
	}
	resv3.Release() // 3 spent, 1 remaining -> cannot reserve POST+G (needs 2)!
	if _, ok := ls.ConsumePostDialAndReserveG("t1"); ok {
		t.Fatalf("fourth ConsumePostDialAndReserveG must fail after 3 non-refundable POST dials")
	}

	// Daily write cap (3 writes / 24h) survives restart via persisted write_windows!
	var persisted []int64
	for i := range 3 {
		clk.Advance(time.Minute)
		win, ok := ls.ConsumeWrite("t1")
		if !ok {
			t.Fatalf("ConsumeWrite %d failed", i+1)
		}
		persisted = win
	}
	clk.Advance(time.Minute)
	if _, ok := ls.ConsumeWrite("t1"); ok {
		t.Fatalf("4th write within 24h must be blocked by daily cap")
	}

	// Restart with persisted windows: still blocked until 24h elapses!
	lsRestart := NewLimiterSet(cfg, []string{"t1"}, map[string][]int64{"t1": persisted}, clk.Now)
	clk.Advance(5 * time.Minute)
	if lsRestart.CanWrite("t1") {
		t.Fatalf("restarted LimiterSet must still enforce persisted 24h daily cap")
	}
	clk.Advance(24 * time.Hour)
	if !lsRestart.CanWrite("t1") {
		t.Fatalf("expected daily cap to expire after 24h")
	}
}

type blockingWriter struct {
	mu      sync.Mutex
	blockCh chan struct{}
	writes  int
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	<-w.blockCh
	w.mu.Lock()
	w.writes++
	w.mu.Unlock()
	return len(p), nil
}

type shortAuditWriter struct{}

func (shortAuditWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestAuditSinkFailures(t *testing.T) {
	reader, writer := io.Pipe()
	_ = reader.Close()
	defer writer.Close()
	a := NewAuditLogger(writer, shortAuditWriter{}, time.Hour)
	a.Operator("revoke_client", "all", 1, 1, 0, true)
	a.StreamEvent("open", storage.Digest{})
	a.Refusal(ReasonTLSError)
	a.Close(t.Context())
	if a.opQueue.writeFailures.Load() != 1 || a.auditQueue.writeFailures.Load() != 2 {
		t.Error("sink failures must be counted separately from queue drops")
	}
	if a.DroppedLogEntries() != 3 || a.DroppedAuditEntries() != 2 {
		t.Fatalf("closed operator sink + two short audit writes: total=%d audit=%d", a.DroppedLogEntries(), a.DroppedAuditEntries())
	}
}

func TestAuditLoggerNonBlockingAndTierIsolation(t *testing.T) {
	var opBuf bytes.Buffer
	blockedAudit := &blockingWriter{blockCh: make(chan struct{})}

	a := NewAuditLogger(&opBuf, blockedAudit, 10*time.Millisecond)

	// Flood Tier 3 refusals and Tier 2 action events while audit sink is completely blocked!
	spki := storage.Digest(sha256.Sum256([]byte("client-spki")))
	for range 1000 {
		a.Refusal(ReasonSPKINotAdmit)
		a.ActionEvent("action_start", "0123456789abcdef0123456789abcdef", "t1", spki, false, "", "", "")
	}
	// Tier 1 operator control event MUST NOT block and MUST NOT be evicted by audit flood!
	a.Operator("revoke_client", hex.EncodeToString(spki[:]), 1, 2, 0, true)

	// Unblock audit sink and close cleanly.
	close(blockedAudit.blockCh)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	a.Close(ctx)

	if !strings.Contains(opBuf.String(), `"op":"revoke_client"`) {
		t.Fatalf("Tier 1 operator log missing revoke_client record: %s", opBuf.String())
	}
	if a.DroppedAuditEntries() == 0 {
		t.Fatalf("expected Tier 2 audit drops when sink was blocked under 1000-event flood")
	}
	if a.opQueue.dropped.Load() != 0 {
		t.Fatalf("expected 0 Tier 1 operator log drops, got %d", a.opQueue.dropped.Load())
	}
	if a.DroppedLogEntries() != a.DroppedAuditEntries() {
		t.Fatalf("expected total dropped (%d) == audit dropped (%d)", a.DroppedLogEntries(), a.DroppedAuditEntries())
	}
}

func TestColdBucketDefersRefillAfterClockRollback(t *testing.T) {
	clk := newFakeClock(time.Now().Truncate(time.Second))
	b := newColdBucket(1, 1, clk.Now)
	b.SeedLastWrite(clk.Now().Add(time.Minute).Unix())
	clk.Advance(time.Minute)
	if b.Peek() {
		t.Fatal("write allowed before the persisted interval")
	}
	clk.Advance(time.Minute)
	if !b.Allow() {
		t.Fatal("refill did not resume")
	}
}

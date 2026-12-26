//go:build unix

package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

func setupTrustFixture(t *testing.T) (*brokerTestFiles, *Config, *Store, *TrustManager, *fakeClock, *bytes.Buffer, *atomic.Bool) {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	clk := newFakeClock(now)
	f := newBrokerTestFiles(t, "", nil, now)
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

	var opBuf, auditBuf bytes.Buffer
	audit := NewAuditLogger(&opBuf, &auditBuf, 10*time.Millisecond)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		audit.Close(ctx)
	})
	var fatalCalled atomic.Bool
	snap, err := st.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	tm := NewTrustManager(cfg, st, snap.Data.AllowedSPKIs, audit, clk.Now, func(string) {
		fatalCalled.Store(true)
	})
	return f, cfg, st, tm, clk, &opBuf, &fatalCalled
}

func TestTrustRotationExtendPruneAndExpiry(t *testing.T) {
	f, _, st, tm, clk, _, _ := setupTrustFixture(t)
	ctx := context.Background()

	// Issue a second client key for rotation and a third to test 2-slot cap.
	now := clk.Now()
	leaf2 := f.clientCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns: []string{"adapter.broker.local"}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		notBefore: now.Add(-time.Hour), notAfter: now.Add(96 * time.Hour), serial: 21,
	})
	leaf3 := f.clientCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns: []string{"adapter.broker.local"}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		notBefore: now.Add(-time.Hour), notAfter: now.Add(96 * time.Hour), serial: 22,
	})

	// 1. Admit key1 -> permanent (Expiry == 0).
	if err := tm.AdmitClient(ctx, f.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("admit key1: %v", err)
	}
	if e := tm.Snapshot().Allowed[f.clientLeaf.spki]; e.Expiry != 0 {
		t.Fatalf("expected key1 permanent, got %+v", e)
	}
	// ExtendRotation on permanent key must fail with ErrConflict!
	if err := tm.ExtendRotation(ctx, f.clientLeaf.spkiHex, 12*time.Hour); !errors.Is(err, ErrConflict) {
		t.Fatalf("extend permanent key: got %v want ErrConflict", err)
	}

	// 2. Admit key2 with --rotate-ttl 24h -> key2 is permanent, key1 gets Expiry = now+24h!
	if err := tm.AdmitClient(ctx, leaf2.spkiHex, 24*time.Hour); err != nil {
		t.Fatalf("admit key2: %v", err)
	}
	snap := tm.Snapshot()
	if snap.Allowed[leaf2.spki].Expiry != 0 {
		t.Fatalf("new key2 must be permanent, got %+v", snap.Allowed[leaf2.spki])
	}
	e1 := snap.Allowed[f.clientLeaf.spki]
	wantExp1 := now.Unix() + int64((24*time.Hour)/time.Second)
	if e1.Expiry != wantExp1 || e1.RotationStarted != now.Unix() {
		t.Fatalf("old key1 expiry mismatch: got %+v want exp=%d start=%d", e1, wantExp1, now.Unix())
	}

	// 3. Re-running admit-client with key2 and a longer TTL must NEVER extend key1 (uses min())!
	clk.Advance(time.Hour)
	if err := tm.AdmitClient(ctx, leaf2.spkiHex, 48*time.Hour); err != nil {
		t.Fatalf("re-admit key2 with 48h: %v", err)
	}
	if got := tm.Snapshot().Allowed[f.clientLeaf.spki].Expiry; got != wantExp1 {
		t.Fatalf("repeat admit-client must not extend old key: got %d want %d", got, wantExp1)
	}
	// Re-running admit-client with key1 (expiring old key) must return ErrConflict.
	if err := tm.AdmitClient(ctx, f.clientLeaf.spkiHex, 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("re-admitting expiring old key: got %v want ErrConflict", err)
	}
	// Admitting a 3rd key while 2 are live must fail with ErrConflict.
	if err := tm.AdmitClient(ctx, leaf3.spkiHex, 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("3rd key during rotation: got %v want ErrConflict", err)
	}

	// 4. ExtendRotation extends key1 within 72h cap from RotationStarted, rejects > 72h!
	if err := tm.ExtendRotation(ctx, f.clientLeaf.spkiHex, 72*time.Hour); !errors.Is(err, ErrConflict) {
		t.Fatalf("extend beyond 72h from RotationStarted: got %v want ErrConflict", err)
	}
	if err := tm.ExtendRotation(ctx, f.clientLeaf.spkiHex, 48*time.Hour); err != nil {
		t.Fatalf("extend within 72h cap: %v", err)
	}

	// 5. Advance clock past key1's expiry: CheckPeerAuthorized denies immediately,
	//    ExtendRotation refuses to revive expired key, and PruneExpired removes it durably.
	clk.Advance(60 * time.Hour)
	peer1 := PeerIdentity{SPKI: f.clientLeaf.spki, RootDigest: f.clientCA.digest, NotAfter: now.Add(96 * time.Hour)}
	if r := tm.CheckPeerAuthorized(peer1); r != ReasonExpired {
		t.Fatalf("CheckPeerAuthorized after expiry: got %q want %q", r, ReasonExpired)
	}
	if err := tm.ExtendRotation(ctx, f.clientLeaf.spkiHex, time.Hour); !errors.Is(err, ErrConflict) {
		t.Fatalf("extend already-expired key: got %v want ErrConflict", err)
	}
	if err := tm.PruneExpired(ctx); err != nil {
		t.Fatalf("PruneExpired: %v", err)
	}
	if _, ok := tm.Snapshot().Allowed[f.clientLeaf.spki]; ok {
		t.Fatalf("expired key1 still in memory after PruneExpired")
	}
	diskSnap, err := st.Snapshot()
	if err != nil {
		t.Fatalf("store Snapshot: %v", err)
	}
	if _, ok := diskSnap.Data.AllowedSPKIs[f.clientLeaf.spkiHex]; ok {
		t.Fatalf("expired key1 still on disk after PruneExpired")
	}
}

func TestTrustConcurrentRevokeVsAdmitExtendPruneAndCAReload(t *testing.T) {
	f, _, st, tm, clk, _, _ := setupTrustFixture(t)
	ctx := context.Background()
	now := clk.Now()

	leaf2 := f.clientCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns: []string{"adapter.broker.local"}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		notBefore: now.Add(-time.Hour), notAfter: now.Add(48 * time.Hour), serial: 30,
	})

	// Test 1: Stalled AdmitClient disk write MUST NOT block RevokeClient steps 1-3,
	// AND concurrent RevokeClient causes AdmitClient to return ErrConflict + restore disk!
	stalled := make(chan struct{})
	releaseStall := make(chan struct{})
	var stallOnce sync.Once
	st.syncFile = func(file *os.File) error {
		stallOnce.Do(func() {
			close(stalled)
			<-releaseStall
		})
		return file.Sync()
	}

	admitErrCh := make(chan error, 1)
	go func() {
		admitErrCh <- tm.AdmitClient(ctx, leaf2.spkiHex, 0)
	}()

	// Wait until AdmitClient is stalled inside store.Update holding controlMu!
	<-stalled

	// Attach a tracked connection for leaf2 while AdmitClient is mid-disk-write.
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	connCanceled := make(chan struct{})
	tm.admissionMu.Lock()
	tm.active[c1] = &activeConn{
		raw:    c1,
		peer:   PeerIdentity{SPKI: leaf2.spki, RootDigest: f.clientCA.digest, NotAfter: now.Add(48 * time.Hour)},
		cancel: func() { close(connCanceled) },
	}
	tm.admissionMu.Unlock()

	// Verify step 2 (socket closure) happens BEFORE step 3 (DispatchBarrier),
	// and BOTH execute while AdmitClient is STILL holding controlMu!
	barrierHit := make(chan struct{})
	var connClosedBeforeBarrier atomic.Bool
	revokeDone := make(chan struct {
		res RevokeResult
		err error
	}, 1)
	go func() {
		res, err := tm.RevokeClient(ctx, leaf2.spkiHex, func() {
			select {
			case <-connCanceled:
				connClosedBeforeBarrier.Store(true)
			default:
			}
			close(barrierHit)
		})
		revokeDone <- struct {
			res RevokeResult
			err error
		}{res, err}
	}()

	// Steps 1-3 MUST complete immediately even while AdmitClient stalls on disk!
	select {
	case <-barrierHit:
	case <-time.After(2 * time.Second):
		t.Fatalf("RevokeClient steps 1-3 blocked on stalled AdmitClient disk write!")
	}
	if !connClosedBeforeBarrier.Load() {
		t.Fatalf("expected step 2 socket closure to execute BEFORE step 3 DispatchBarrier")
	}

	// Now unblock disk; AdmitClient sees Epoch mismatch, restores disk, returns ErrConflict.
	// RevokeClient acquires controlMu in step 4, persists empty AllowedSPKIs, and returns nil (NOT 404 because conn was closed!).
	close(releaseStall)
	admitErr := <-admitErrCh
	if !errors.Is(admitErr, ErrConflict) {
		t.Fatalf("concurrent AdmitClient during RevokeClient: got %v want ErrConflict", admitErr)
	}
	rv := <-revokeDone
	if rv.err != nil || !rv.res.Persisted || rv.res.ConnectionsClosed != 1 {
		t.Fatalf("RevokeClient result: res=%+v err=%v", rv.res, rv.err)
	}
	if _, ok := tm.Snapshot().Allowed[leaf2.spki]; ok {
		t.Fatalf("revoked key resurrected in memory!")
	}
	diskSnap, err := st.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if _, ok := diskSnap.Data.AllowedSPKIs[leaf2.spkiHex]; ok {
		t.Fatalf("revoked key resurrected on disk!")
	}

	// Test 2: Adding a new CA while AdmitClient is running MUST NOT lose the new CA or fail AdmitClient!
	ca2 := newTestCA(t, "broker-client-ca-2", now)
	stalled2 := make(chan struct{})
	release2 := make(chan struct{})
	var once2 sync.Once
	st.syncFile = func(file *os.File) error {
		once2.Do(func() {
			close(stalled2)
			<-release2
		})
		return file.Sync()
	}
	go func() {
		admitErrCh <- tm.AdmitClient(ctx, f.clientLeaf.spkiHex, 0)
	}()
	<-stalled2
	pool := x509.NewCertPool()
	pool.AddCert(f.clientCA.cert)
	pool.AddCert(ca2.cert)
	tm.ReloadClientCAs(pool, map[storage.Digest]struct{}{f.clientCA.digest: {}, ca2.digest: {}})
	close(release2)
	if err := <-admitErrCh; err != nil {
		t.Fatalf("AdmitClient concurrent with CA add should succeed: %v", err)
	}
	snapAfterAdd := tm.Snapshot()
	if _, ok := snapAfterAdd.Allowed[f.clientLeaf.spki]; !ok {
		t.Fatalf("admitted key missing after concurrent CA add")
	}
	if _, ok := snapAfterAdd.RootDigests[ca2.digest]; !ok {
		t.Fatalf("newly added CA lost by concurrent AdmitClient!")
	}

	// Test 3: Removing ca2 severs live connections chained to ca2 while keeping ca1 conns alive!
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer func() { _ = a1.Close(); _ = a2.Close(); _ = b1.Close(); _ = b2.Close() }()
	var ca1Canceled, ca2Canceled atomic.Bool
	tm.admissionMu.Lock()
	tm.active[a1] = &activeConn{raw: a1, peer: PeerIdentity{SPKI: f.clientLeaf.spki, RootDigest: f.clientCA.digest, NotAfter: now.Add(48 * time.Hour)}, cancel: func() { ca1Canceled.Store(true) }}
	tm.active[b1] = &activeConn{raw: b1, peer: PeerIdentity{SPKI: f.clientLeaf.spki, RootDigest: ca2.digest, NotAfter: now.Add(48 * time.Hour)}, cancel: func() { ca2Canceled.Store(true) }}
	tm.admissionMu.Unlock()

	poolOnly1 := x509.NewCertPool()
	poolOnly1.AddCert(f.clientCA.cert)
	closed := tm.ReloadClientCAs(poolOnly1, map[storage.Digest]struct{}{f.clientCA.digest: {}})
	if closed != 1 || !ca2Canceled.Load() || ca1Canceled.Load() {
		t.Fatalf("ReloadClientCAs removal: closed=%d ca2Canceled=%v ca1Canceled=%v", closed, ca2Canceled.Load(), ca1Canceled.Load())
	}

	// Test 4: PruneExpired concurrent with RevokeClient("all") NEVER resurrects a revoked key on disk!
	st.syncFile = func(file *os.File) error { return file.Sync() }
	if err := tm.AdmitClient(ctx, leaf2.spkiHex, 2*time.Hour); err != nil {
		t.Fatalf("admit leaf2 rotating key1: %v", err)
	}
	// Advance clock so key1 is expired while leaf2 is permanent.
	clk.Advance(3 * time.Hour)
	pruneStalled := make(chan struct{})
	pruneRelease := make(chan struct{})
	var pruneOnce sync.Once
	st.syncFile = func(file *os.File) error {
		pruneOnce.Do(func() {
			close(pruneStalled)
			<-pruneRelease
		})
		return file.Sync()
	}
	pruneErrCh := make(chan error, 1)
	go func() {
		pruneErrCh <- tm.PruneExpired(ctx)
	}()
	<-pruneStalled
	// Revoke all while PruneExpired is mid-write!
	rvAllDone := make(chan error, 1)
	go func() {
		_, err := tm.RevokeClient(ctx, "all", nil)
		rvAllDone <- err
	}()
	// Wait until RevokeClient has cleared memory (step 1 runs without controlMu!).
	deadline := time.Now().Add(2 * time.Second)
	for len(tm.Snapshot().Allowed) > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(tm.Snapshot().Allowed) != 0 {
		t.Fatalf("RevokeClient(all) step 1 did not clear memory while PruneExpired held controlMu")
	}
	close(pruneRelease)
	if err := <-pruneErrCh; err != nil {
		t.Fatalf("PruneExpired: %v", err)
	}
	if err := <-rvAllDone; err != nil {
		t.Fatalf("RevokeClient(all): %v", err)
	}
	diskFinal, err := st.Snapshot()
	if err != nil {
		t.Fatalf("final Snapshot: %v", err)
	}
	if len(diskFinal.Data.AllowedSPKIs) != 0 {
		t.Fatalf("PruneExpired resurrected revoked keys on disk: %+v", diskFinal.Data.AllowedSPKIs)
	}
}

func TestTrustRevokeOnReadOnlyDiskLatchesFatalAndRequiresRecover(t *testing.T) {
	f, cfg, st, tm, _, _, fatalCalled := setupTrustFixture(t)
	ctx := context.Background()
	reg, err := device.Compile(cfg.Devices)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := tm.AdmitClient(ctx, f.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("AdmitClient: %v", err)
	}

	// Simulate read-only / failing disk during revocation persist.
	st.syncFile = func(*os.File) error { return errors.New("disk I/O error") }
	var first, second atomic.Bool
	defer tm.trackAction(f.clientLeaf.spki, &first)()
	defer tm.trackAction(f.clientLeaf.spki, &second)()
	first.Store(true)
	res, err := tm.RevokeClient(ctx, "all", func() { second.Store(true) })
	if !errors.Is(err, ErrStoreInvalid) || res.Persisted || res.WritesAlreadyHandedOff != 2 || res.ActionRequired == "" {
		t.Fatalf("expected unpersisted revoke with ErrStoreInvalid: res=%+v err=%v", res, err)
	}
	if !fatalCalled.Load() {
		t.Fatalf("unpersisted revoke must latch terminal failure")
	}
	// Memory admission MUST already be closed even though disk write failed!
	if len(tm.Snapshot().Allowed) != 0 {
		t.Fatalf("memory admission must be closed immediately on revoke even when disk fails")
	}
	st.Close()

	// Offline RecoverStore clears allowlist and locks writes so restart is safe.
	if err := RecoverStore(cfg, reg); err != nil {
		t.Fatalf("RecoverStore: %v", err)
	}
	st2, err := OpenStore(cfg)
	if err != nil {
		t.Fatalf("OpenStore after recover: %v", err)
	}
	defer st2.Close()
	snap2, err := st2.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot after recover: %v", err)
	}
	if len(snap2.Data.AllowedSPKIs) != 0 || len(snap2.Data.ConfirmedThermostats) != 0 {
		t.Fatalf("recover must leave allowlist and confirmed_thermostats empty")
	}
}

func TestMTLSHardeningReencodedSigEKUSANVersionAndNoSessionTickets(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	clk := newFakeClock(now)
	f := newBrokerTestFiles(t, "", nil, now)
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
	defer st.Close()
	snap, err := st.ReconcileConfig(context.Background(), cfg, reg, now)
	if err != nil {
		t.Fatalf("ReconcileConfig: %v", err)
	}
	ha, err := newTestHAClient(t, cfg, reg)
	if err != nil {
		t.Fatalf("newTestHAClient: %v", err)
	}
	b, err := New(cfg, reg, ha, st, snap, Options{Now: clk.Now, OperatorLog: io.Discard, AuditLog: io.Discard, AuditFlushInterval: time.Hour})
	if err != nil {
		t.Fatalf("New Broker: %v", err)
	}
	defer b.Audit().Close(context.Background())

	// Warm up check bucket.
	clk.Advance(2 * time.Minute)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mtlsLn := b.WrapListener(ln)
	srv := b.NewHTTPServer()
	closed := make(chan struct{}, 3)
	observe := srv.ConnState
	srv.ConnState = func(c net.Conn, state http.ConnState) {
		if observe != nil {
			observe(c, state)
		}
		if state == http.StateClosed {
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	go func() { _ = srv.Serve(mtlsLn) }()
	defer func() { _ = srv.Close() }()

	serverPool := x509.NewCertPool()
	serverPool.AddCert(f.serverCA.cert)

	doCheck := func(cert tls.Certificate, maxVer uint16) (int, error) {
		tr := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				RootCAs:            serverPool,
				ServerName:         "broker.local",
				Certificates:       []tls.Certificate{cert},
				MinVersion:         tls.VersionTLS12,
				MaxVersion:         maxVer,
				ClientSessionCache: tls.NewLRUClientSessionCache(4),
			},
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
		resp, err := client.Get("https://" + ln.Addr().String() + "/v1/check")
		if err != nil {
			return 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode, nil
	}

	// 1. Before admission: valid client cert MUST be rejected.
	if status, err := doCheck(f.clientLeaf.tlsCert, tls.VersionTLS13); err == nil {
		t.Fatalf("unadmitted client cert unexpectedly succeeded with status %d", status)
	}

	// 2. Admit clientLeaf -> succeeds with TLS 1.3.
	if err := b.Trust().AdmitClient(context.Background(), f.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("AdmitClient: %v", err)
	}
	if status, err := doCheck(f.clientLeaf.tlsCert, tls.VersionTLS13); err != nil || status != http.StatusOK {
		t.Fatalf("admitted client cert: status=%d err=%v", status, err)
	}

	// 3. TLS 1.2 MUST be rejected.
	if status, err := doCheck(f.clientLeaf.tlsCert, tls.VersionTLS12); err == nil {
		t.Fatalf("TLS 1.2 unexpectedly succeeded with status %d", status)
	}

	// Wait for accounting on all three connections, including the successful control.
	for range 3 {
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			t.Fatal("connection not closed")
		}
	}
	b.audit.bucketMu.Lock()
	counts := maps.Clone(b.audit.buckets)
	b.audit.bucketMu.Unlock()
	if !maps.Equal(counts, map[AuthorizeReason]uint64{ReasonSPKINotAdmit: 1, ReasonTLSError: 1}) {
		t.Errorf("each failed handshake should be counted once: %v", counts)
	}

	// 4. Same SAN, different (unadmitted) SPKI MUST be rejected (Round 1 Finding #2).
	otherKeyCert := f.clientCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns: []string{"adapter.broker.local"}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 41,
	})
	if status, err := doCheck(otherKeyCert.tlsCert, tls.VersionTLS13); err == nil {
		t.Fatalf("unadmitted SPKI with same SAN unexpectedly succeeded (%d)", status)
	}

	// 5. Missing EKU even with admitted SPKI MUST be rejected (Round 1 Finding #8).
	noEKU := f.clientCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns: []string{"adapter.broker.local"}, ekus: nil, reuseKey: f.clientLeaf.key,
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 42,
	})
	if status, err := doCheck(noEKU.tlsCert, tls.VersionTLS13); err == nil {
		t.Fatalf("cert with empty EKU unexpectedly succeeded (%d)", status)
	}

	// 6. Wildcard SAN even with admitted SPKI MUST be rejected.
	wildSAN := f.clientCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns: []string{"*.broker.local"}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, reuseKey: f.clientLeaf.key,
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour), serial: 43,
	})
	if status, err := doCheck(wildSAN.tlsCert, tls.VersionTLS13); err == nil {
		t.Fatalf("wildcard SAN cert unexpectedly succeeded (%d)", status)
	}

	// 7. Revoke clientLeaf -> BOTH original AND signature-re-encoded certificate MUST be rejected (Round 1 Finding #1)!
	reencoded := reencodeECDSACertSignature(t, f.clientLeaf)
	if _, err := b.Trust().RevokeClient(context.Background(), f.clientLeaf.spkiHex, nil); err != nil {
		t.Fatalf("RevokeClient: %v", err)
	}
	if status, err := doCheck(f.clientLeaf.tlsCert, tls.VersionTLS13); err == nil {
		t.Fatalf("revoked original cert unexpectedly succeeded (%d)", status)
	}
	if status, err := doCheck(reencoded, tls.VersionTLS13); err == nil {
		t.Fatalf("revoked cert with re-encoded CA signature unexpectedly succeeded (%d)!", status)
	}

	// 8. VerifyConnection must NOT register a connection in TrustManager.active.
	b.Trust().admissionMu.Lock()
	activeCount := len(b.Trust().active)
	b.Trust().admissionMu.Unlock()
	if activeCount != 0 {
		t.Fatalf("expected 0 active connections after rejected handshakes, got %d", activeCount)
	}

	// Verify keep-alives are disabled on HTTP responses.
	_ = b.Trust().AdmitClient(context.Background(), f.clientLeaf.spkiHex, 0)
	clk.Advance(time.Minute)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      serverPool,
			ServerName:   "broker.local",
			Certificates: []tls.Certificate{f.clientLeaf.tlsCert},
			MinVersion:   tls.VersionTLS13,
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 2 * time.Second}).Get("https://" + ln.Addr().String() + "/v1/check")
	if err != nil {
		t.Fatalf("check request: %v", err)
	}
	_ = resp.Body.Close()
	if !strings.EqualFold(resp.Header.Get("Connection"), "close") && !resp.Close {
		t.Fatalf("expected Connection: close (keep-alives disabled)")
	}
}

func TestTrustConcurrentExtendVsRevokeAndPreAuthConnCap(t *testing.T) {
	f, _, st, tm, clk, _, _ := setupTrustFixture(t)
	ctx := context.Background()
	now := clk.Now()

	leaf2 := f.clientCA.issueCert(t, struct {
		dns       []string
		ips       []net.IP
		ekus      []x509.ExtKeyUsage
		notBefore time.Time
		notAfter  time.Time
		reuseKey  *ecdsa.PrivateKey
		serial    int64
	}{
		dns: []string{"adapter.broker.local"}, ekus: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		notBefore: now.Add(-time.Hour), notAfter: now.Add(96 * time.Hour), serial: 61,
	})

	// Set up active rotation so clientLeaf is expiring and eligible for ExtendRotation.
	if err := tm.AdmitClient(ctx, f.clientLeaf.spkiHex, 0); err != nil {
		t.Fatalf("admit key1: %v", err)
	}
	if err := tm.AdmitClient(ctx, leaf2.spkiHex, 24*time.Hour); err != nil {
		t.Fatalf("admit key2: %v", err)
	}

	// Stall ExtendRotation mid-disk-write and run concurrent RevokeClient on key1:
	// ExtendRotation MUST see Epoch mismatch, restore disk, and return ErrConflict (no key resurrection!).
	stalled := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	st.syncFile = func(file *os.File) error {
		once.Do(func() {
			close(stalled)
			<-release
		})
		return file.Sync()
	}
	extErrCh := make(chan error, 1)
	go func() {
		extErrCh <- tm.ExtendRotation(ctx, f.clientLeaf.spkiHex, 48*time.Hour)
	}()
	<-stalled
	revDone := make(chan error, 1)
	go func() {
		_, err := tm.RevokeClient(ctx, f.clientLeaf.spkiHex, nil)
		revDone <- err
	}()
	// Wait until step 1 removes key1 from memory without waiting on controlMu.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := tm.Snapshot().Allowed[f.clientLeaf.spki]; !ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(release)
	if err := <-extErrCh; !errors.Is(err, ErrConflict) {
		t.Fatalf("concurrent ExtendRotation during RevokeClient: got %v want ErrConflict", err)
	}
	if err := <-revDone; err != nil {
		t.Fatalf("RevokeClient during ExtendRotation: %v", err)
	}
	diskSnap, err := st.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if _, ok := diskSnap.Data.AllowedSPKIs[f.clientLeaf.spkiHex]; ok {
		t.Fatalf("ExtendRotation resurrected revoked key on disk!")
	}

	// Verify limitedListener enforces maxBrokerConns pre-auth cap and rejects excess TCP connections.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = rawLn.Close() }()
	ll := newLimitedListener(rawLn, 2, tm, tm.audit)
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, aerr := ll.Accept()
			if aerr != nil {
				return
			}
			accepted <- c
		}
	}()
	c1, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	defer func() { _ = c1.Close() }()
	s1 := <-accepted
	c2, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	defer func() { _ = c2.Close() }()
	s2 := <-accepted
	// 3rd connection exceeds cap=2 and must be closed immediately by limitedListener.
	c3, err := net.Dial("tcp", rawLn.Addr().String())
	if err == nil {
		_ = c3.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1)
		if _, rerr := c3.Read(buf); rerr == nil {
			t.Fatalf("expected 3rd connection beyond cap to be closed")
		}
		_ = c3.Close()
	}
	_ = s1.Close()
	_ = s2.Close()
}

func TestTrustMutationAfterRevocationCutoff(t *testing.T) {
	for _, mode := range []string{"admit", "extend", "extend-other"} {
		for _, all := range []bool{false, true} {
			f, cfg, st, tm, _, _, _ := setupTrustFixture(t)
			ctx := context.Background()
			a, b := f.clientLeaf.spkiHex, strings.Repeat("12", 32)
			if err := tm.AdmitClient(ctx, a, 0); err != nil {
				t.Fatal(err)
			}
			if mode != "admit" {
				if err := tm.AdmitClient(ctx, b, time.Hour); err != nil {
					t.Fatal(err)
				}
			}
			old := a
			if mode == "extend-other" {
				old = b
			}
			target := old
			if all {
				target = "all"
			}
			var opErr error
			res, err := tm.RevokeClient(ctx, target, func() {
				if mode == "admit" {
					opErr = tm.AdmitClient(ctx, b, 0)
				} else {
					opErr = tm.ExtendRotation(ctx, a, 2*time.Hour)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if !res.Persisted || (opErr == nil) != (mode == "admit" || (mode == "extend-other" && !all)) {
				t.Fatalf("mode=%s all=%v: mutation=%v revoke=%+v", mode, all, opErr, res)
			}
			key, err := parseSPKIHex(old)
			if err != nil {
				t.Fatal(err)
			}
			if _, present := tm.Snapshot().Allowed[key]; present {
				t.Fatal("revoked client present in memory")
			}
			st.Close()
			for i := 1; i <= 2; i++ {
				st2, e := OpenStore(cfg)
				if e != nil {
					t.Fatal(e)
				}
				snap, e := st2.Snapshot()
				if e != nil {
					t.Fatal(e)
				}
				entry, present := snap.Data.AllowedSPKIs[old]
				if present {
					t.Errorf("old key restored on reopen %d (permanent=%v)", i, entry.Expiry == 0)
				}
				st2.Close()
			}
		}
	}
}

func TestRevokeCompletesAfterDisconnect(t *testing.T) {
	f, cfg, st, tm, _, _, fatal := setupTrustFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := tm.AdmitClient(ctx, f.clientLeaf.spkiHex, 0); err != nil {
		t.Fatal(err)
	}
	res, err := tm.RevokeClient(ctx, "all", cancel)
	if err != nil || !res.Persisted || fatal.Load() {
		t.Fatalf("revoke %+v %v", res, err)
	}
	st.Close()
	for range 2 {
		reopened, err := OpenStore(cfg)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := reopened.Snapshot()
		reopened.Close()
		if err != nil || len(snap.Data.AllowedSPKIs) != 0 {
			t.Fatal("revoke lost")
		}
	}
}

func TestTrustEpochConflictRecovery(t *testing.T) {
	for _, op := range []string{"admit", "extend"} {
		for _, failure := range []string{"none", "before-marker", "marker-sync"} {
			t.Run(op+"/"+failure, func(t *testing.T) {
				f, cfg, st, tm, clk, _, fatal := setupTrustFixture(t)
				ctx := t.Context()
				key := f.clientLeaf.spkiHex
				if op == "extend" {
					if err := tm.AdmitClient(ctx, key, 0); err != nil {
						t.Fatal(err)
					}
					if err := tm.AdmitClient(ctx, strings.Repeat("12", 32), time.Hour); err != nil {
						t.Fatal(err)
					}
				}
				before := tm.Snapshot().Allowed
				extra := newTestCA(t, "second-ca", clk.Now())
				pool := x509.NewCertPool()
				pool.AddCert(f.clientCA.cert)
				pool.AddCert(extra.cert)
				tm.ReloadClientCAs(pool, map[storage.Digest]struct{}{f.clientCA.digest: {}, extra.digest: {}})
				staged := false
				st.syncFile = func(file *os.File) error {
					if staged && failure == "marker-sync" {
						return io.ErrShortWrite
					}
					err := file.Sync()
					if file == st.installation.lock && !staged {
						staged = true
						tm.ReloadClientCAs(cfg.ClientRoots, cfg.ClientRootIDs)
						// Prevent even the creation of a temporary marker file. The clean
						// installation pair alone must be sufficient to reject the candidate.
						if failure == "before-marker" {
							return os.Chmod(cfg.InstallationDir, 0500)
						}
					}
					return err
				}
				var err error
				if op == "extend" {
					err = tm.ExtendRotation(ctx, key, 2*time.Hour)
				} else {
					err = tm.AdmitClient(ctx, key, 0)
				}
				if e := os.Chmod(cfg.InstallationDir, 0700); e != nil {
					t.Fatal(e)
				}
				fail := failure != "none"
				want := ErrConflict
				if fail {
					want = ErrStoreInvalid
				}
				if !errors.Is(err, want) || fatal.Load() != fail {
					t.Fatalf("restore got %v fatal=%v", err, fatal.Load())
				}
				if !maps.Equal(tm.Snapshot().Allowed, before) {
					t.Fatal("rejected mutation published")
				}
				st.Close()
				for range 2 {
					reopened, err := OpenStore(cfg)
					if fail && errors.Is(err, ErrStoreInvalid) {
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					snap, err := reopened.Snapshot()
					reopened.Close()
					if fail || err != nil || !maps.Equal(snap.Data.AllowedSPKIs, allowedMapToStore(before)) {
						t.Fatal("invalid recovery")
					}
				}
			})
		}
	}
}

func TestPeerAuthorizationEndsAtEarliestChainExpiry(t *testing.T) {
	f, _, _, tm, clock, _, _ := setupTrustFixture(t)
	if err := tm.AdmitClient(t.Context(), f.clientLeaf.spkiHex, 0); err != nil {
		t.Fatal(err)
	}
	root := *f.clientCA.cert
	root.NotAfter = clock.Now().Add(time.Minute)
	peer, reason := tm.ExtractPeer(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{f.clientLeaf.cert, &root}}})
	if reason != ReasonOK || !peer.NotAfter.Equal(root.NotAfter) {
		t.Fatalf("chain expiry not applied: %v", reason)
	}
	clock.Advance(time.Minute)
	if tm.CheckPeerAuthorized(peer) != ReasonExpired {
		t.Fatal("peer outlived its CA")
	}
}

func TestExtendRotationChecksOriginalExpiryAtPublication(t *testing.T) {
	f, cfg, st, tm, clk, _, _ := setupTrustFixture(t)
	key := f.clientLeaf.spkiHex
	if err := tm.AdmitClient(t.Context(), key, 0); err != nil {
		t.Fatal(err)
	}
	if err := tm.AdmitClient(t.Context(), strings.Repeat("a", 64), time.Second); err != nil {
		t.Fatal(err)
	}
	original := tm.Snapshot().Allowed[f.clientLeaf.spki]
	advance := sync.OnceFunc(func() { clk.Advance(time.Second) })
	st.syncFile = func(file *os.File) error { advance(); return file.Sync() }
	if err := tm.ExtendRotation(t.Context(), key, time.Hour); !errors.Is(err, ErrConflict) {
		t.Fatalf("extension at original expiry: %v", err)
	}
	if tm.Snapshot().Allowed[f.clientLeaf.spki] != original {
		t.Fatal("expired rotation extended in memory")
	}
	st.Close()
	for range 2 {
		reopened, err := OpenStore(cfg)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := reopened.Snapshot()
		reopened.Close()
		if err != nil || snap.Data.AllowedSPKIs[key] != original {
			t.Fatal("expired rotation extended on disk")
		}
	}
}

func TestRegisterPostHandshakeRejectsRevokedPeer(t *testing.T) {
	f, _, _, tm, _, _, _ := setupTrustFixture(t)
	if err := tm.AdmitClient(t.Context(), f.clientLeaf.spkiHex, 0); err != nil {
		t.Fatal(err)
	}
	cs := tls.ConnectionState{
		Version:        tls.VersionTLS13,
		VerifiedChains: [][]*x509.Certificate{{f.clientLeaf.cert, f.clientCA.cert}},
	}
	if _, err := tm.RevokeClient(t.Context(), f.clientLeaf.spkiHex, nil); err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()
	var canceled atomic.Bool
	_, reason := tm.RegisterPostHandshake(c1, cs, func() { canceled.Store(true) })
	if reason == ReasonOK {
		t.Fatalf("RegisterPostHandshake admitted revoked peer")
	}
	if !canceled.Load() {
		t.Fatalf("RegisterPostHandshake did not cancel rejected connection context")
	}
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatalf("RegisterPostHandshake did not sever raw connection")
	}
}

//go:build unix

package broker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const (
	maxBrokerConns = 16
)

// TrustSnapshot is an immutable snapshot of all client admission trust state.
// Readers access it lock-free via atomic.Pointer.Load(); writers replace it
// under admissionMu while modifying only their own field.
type TrustSnapshot struct {
	Epoch       uint64
	Allowed     map[storage.Digest]SPKIEntry
	Roots       *x509.CertPool
	RootDigests map[storage.Digest]struct{}
}

// SPKIDigest returns SHA-256(cert.RawSubjectPublicKeyInfo), invariant under
// X.509 CA signature re-encoding.
func SPKIDigest(cert *x509.Certificate) storage.Digest {
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo)
}

// SPKIPrefix returns the first 12 hex characters of an SPKI digest for audit logs.
func SPKIPrefix(d storage.Digest) string {
	return hex.EncodeToString(d[:6])
}

func parseSPKIHex(s string) (storage.Digest, error) {
	var d storage.Digest
	if err := d.UnmarshalText([]byte(s)); err != nil || d == (storage.Digest{}) {
		return storage.Digest{}, errors.New("invalid SPKI digest")
	}
	return d, nil
}

func allowedMapFromStore(m map[string]SPKIEntry) map[storage.Digest]SPKIEntry {
	out := make(map[storage.Digest]SPKIEntry, len(m))
	for k, v := range m {
		if d, err := parseSPKIHex(k); err == nil {
			out[d] = v
		}
	}
	return out
}

func allowedMapToStore(m map[storage.Digest]SPKIEntry) map[string]SPKIEntry {
	out := make(map[string]SPKIEntry, len(m))
	for k, v := range m {
		out[hex.EncodeToString(k[:])] = v
	}
	return out
}

// AuthorizeReason classifies why a client certificate/connection was rejected.
type AuthorizeReason string

const (
	ReasonOK             AuthorizeReason = ""
	ReasonMissingEKU     AuthorizeReason = "missing_eku"
	ReasonSANMismatch    AuthorizeReason = "san_mismatch"
	ReasonSPKINotAdmit   AuthorizeReason = "spki_not_admitted"
	ReasonExpired        AuthorizeReason = "expired"
	ReasonCAUntrusted    AuthorizeReason = "ca_untrusted"
	ReasonTLSError       AuthorizeReason = "tls_error"
	ReasonInvalidFrame   AuthorizeReason = "invalid_frame"
	ReasonConnLimit      AuthorizeReason = "conn_limit"
	ReasonStreamConflict AuthorizeReason = "stream_conflict"
	ReasonRateLimited    AuthorizeReason = "rate_limited"
)

// PeerIdentity captures the verified client identity bound to one accepted connection.
type PeerIdentity struct {
	SPKI       storage.Digest
	RootDigest storage.Digest
	NotAfter   time.Time
}

type activeConn struct {
	raw    net.Conn
	peer   PeerIdentity
	cancel context.CancelFunc
	timer  *time.Timer
}

// TrustManager coordinates client admission, active connection tracking,
// certificate/CA rollover, expiry pruning, and memory-first revocation.
type TrustManager struct {
	allowedDNS string
	store      *Store
	audit      *AuditLogger
	nowFn      func() time.Time
	onFatal    func(string)

	trust atomic.Pointer[TrustSnapshot]

	// controlMu serializes disk-mutating control operations (admit, extend,
	// prune, and step 4 of revoke). Revoke steps 1-3 NEVER acquire controlMu.
	controlMu sync.Mutex

	// admissionMu protects TrustSnapshot publication and the connection maps.
	// It is NEVER acquired inside homeassistant stream.dispatch.RLock().
	admissionMu sync.Mutex
	handshaking map[net.Conn]struct{}
	active      map[net.Conn]*activeConn
	actions     map[*atomic.Bool]storage.Digest
}

// NewTrustManager builds a TrustManager initialized from verified store state.
func NewTrustManager(c *Config, store *Store, initial map[string]SPKIEntry, audit *AuditLogger, nowFn func() time.Time, onFatal func(string)) *TrustManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	tm := &TrustManager{
		allowedDNS:  strings.ToLower(c.AllowedClientDNS),
		store:       store,
		audit:       audit,
		nowFn:       nowFn,
		onFatal:     onFatal,
		handshaking: make(map[net.Conn]struct{}),
		active:      make(map[net.Conn]*activeConn),
		actions:     make(map[*atomic.Bool]storage.Digest),
	}
	snap := &TrustSnapshot{
		Epoch:       1,
		Allowed:     allowedMapFromStore(initial),
		Roots:       c.ClientRoots,
		RootDigests: maps.Clone(c.ClientRootIDs),
	}
	tm.trust.Store(snap)
	return tm
}

// Snapshot returns the current immutable TrustSnapshot lock-free.
func (tm *TrustManager) Snapshot() *TrustSnapshot {
	return tm.trust.Load()
}

// CheckPeerAuthorized validates peer against the current TrustSnapshot lock-free.
func (tm *TrustManager) CheckPeerAuthorized(peer PeerIdentity) AuthorizeReason {
	now := tm.nowFn()
	if !now.Before(peer.NotAfter) {
		return ReasonExpired
	}
	snap := tm.trust.Load()
	if snap == nil {
		return ReasonSPKINotAdmit
	}
	if _, ok := snap.RootDigests[peer.RootDigest]; !ok {
		return ReasonCAUntrusted
	}
	entry, ok := snap.Allowed[peer.SPKI]
	if !ok {
		return ReasonSPKINotAdmit
	}
	if entry.Expiry > 0 && now.Unix() >= entry.Expiry {
		return ReasonExpired
	}
	return ReasonOK
}

// ExtractPeer verifies explicit EKU, non-wildcard SAN, CA root, NotAfter, and
// SPKI admission on a completed or in-progress TLS ConnectionState.
func (tm *TrustManager) ExtractPeer(cs tls.ConnectionState) (PeerIdentity, AuthorizeReason) {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return PeerIdentity{}, ReasonCAUntrusted
	}
	chain := cs.VerifiedChains[0]
	leaf := chain[0]
	root := chain[len(chain)-1]
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return PeerIdentity{}, ReasonMissingEKU
	}
	sanMatch := false
	for _, dns := range leaf.DNSNames {
		if !strings.Contains(dns, "*") && strings.EqualFold(dns, tm.allowedDNS) {
			sanMatch = true
			break
		}
	}
	if !sanMatch {
		return PeerIdentity{}, ReasonSANMismatch
	}
	peer := PeerIdentity{
		SPKI:       SPKIDigest(leaf),
		RootDigest: sha256.Sum256(root.Raw),
		NotAfter:   leaf.NotAfter,
	}
	for _, cert := range chain[1:] {
		if cert.NotAfter.Before(peer.NotAfter) {
			peer.NotAfter = cert.NotAfter
		}
	}
	if reason := tm.CheckPeerAuthorized(peer); reason != ReasonOK {
		return peer, reason
	}
	return peer, ReasonOK
}

// VerifyConnection is installed on tls.Config.VerifyConnection.
// Because VerifyConnection executes BEFORE TLS 1.3 CertificateVerify proves
// client key possession, it performs early rejection ONLY and never registers
// connections or mutates stream state.
func (tm *TrustManager) VerifyConnection(cs tls.ConnectionState) error {
	_, reason := tm.ExtractPeer(cs)
	if reason != ReasonOK {
		if tm.audit != nil {
			tm.audit.Refusal(reason)
		}
		return errors.New("client certificate rejected")
	}
	return nil
}

// trackHandshaking registers a raw TCP conn right after Accept().
func (tm *TrustManager) trackHandshaking(raw net.Conn) {
	tm.admissionMu.Lock()
	tm.handshaking[raw] = struct{}{}
	tm.admissionMu.Unlock()
}

// untrackConn removes a raw TCP conn on Close() and stops any expiry timer.
func (tm *TrustManager) untrackConn(raw net.Conn) {
	tm.admissionMu.Lock()
	delete(tm.handshaking, raw)
	ac := tm.active[raw]
	delete(tm.active, raw)
	tm.admissionMu.Unlock()
	if ac != nil {
		if ac.timer != nil {
			ac.timer.Stop()
		}
		if ac.cancel != nil {
			ac.cancel()
		}
	}
}

// RegisterPostHandshake promotes a raw TCP conn strictly AFTER TLS 1.3
// HandshakeContext succeeds (proving key possession). It re-verifies the full
// TrustSnapshot under admissionMu and arms a close timer for min(NotAfter, spkiExpiry).
func (tm *TrustManager) RegisterPostHandshake(raw net.Conn, cs tls.ConnectionState, cancel context.CancelFunc) (PeerIdentity, AuthorizeReason) {
	tm.admissionMu.Lock()
	delete(tm.handshaking, raw)
	peer, reason := tm.ExtractPeer(cs)
	if reason != ReasonOK {
		tm.admissionMu.Unlock()
		severRawConn(raw, cancel)
		if tm.audit != nil {
			tm.audit.Refusal(reason)
		}
		return PeerIdentity{}, reason
	}
	snap := tm.trust.Load()
	entry := snap.Allowed[peer.SPKI]
	ac := &activeConn{raw: raw, peer: peer, cancel: cancel}
	ac.timer = tm.armConnTimerLocked(ac, entry.Expiry)
	tm.active[raw] = ac
	tm.admissionMu.Unlock()
	return peer, ReasonOK
}

func (tm *TrustManager) connDeadline(notAfter time.Time, spkiExpiry int64) time.Time {
	d := notAfter
	if spkiExpiry > 0 {
		exp := time.Unix(spkiExpiry, 0)
		if exp.Before(d) {
			d = exp
		}
	}
	return d
}

func (tm *TrustManager) armConnTimerLocked(ac *activeConn, spkiExpiry int64) *time.Timer {
	if ac.timer != nil {
		ac.timer.Stop()
	}
	wait := max(tm.connDeadline(ac.peer.NotAfter, spkiExpiry).Sub(tm.nowFn()), 0)
	return time.AfterFunc(wait, func() {
		tm.admissionMu.Lock()
		cur, ok := tm.active[ac.raw]
		if ok && cur == ac {
			delete(tm.active, ac.raw)
		}
		tm.admissionMu.Unlock()
		severRawConn(ac.raw, ac.cancel)
	})
}

func severRawConn(raw net.Conn, cancel context.CancelFunc) {
	if cancel != nil {
		cancel()
	}
	if raw != nil {
		_ = raw.SetDeadline(time.Unix(1, 0))
		_ = raw.Close()
	}
}

// RevokeResult is the JSON body returned by POST /revoke-client.
type RevokeResult struct {
	Persisted              bool   `json:"persisted"`
	Removed                int    `json:"removed"`
	ConnectionsClosed      int    `json:"connections_closed"`
	WritesAlreadyHandedOff int64  `json:"writes_already_handed_off"`
	AdmittedRemaining      int    `json:"admitted_remaining"`
	ActionRequired         string `json:"action_required,omitempty"`
}

// trackAction registers before authorization. The handoff itself runs under
// stream.dispatch and can only set the atomic flag, never take admissionMu.
func (tm *TrustManager) trackAction(key storage.Digest, handed *atomic.Bool) func() {
	tm.admissionMu.Lock()
	tm.actions[handed] = key
	tm.admissionMu.Unlock()
	return func() { tm.admissionMu.Lock(); delete(tm.actions, handed); tm.admissionMu.Unlock() }
}

// RevokeClient executes ADR-0007 §2 memory-first containment:
//  1. Without controlMu, under admissionMu: remove SPKI(s), Epoch++, publish, collect raw conns.
//  2. With all locks released (and before stream.dispatch): cancel contexts & sever raw TCP conns.
//  3. Without controlMu: call dispatchBarrier() and snapshot writesAlreadyHandedOff.
//  4. Acquire controlMu and persist trust.Load().Allowed via two-phase "revoking" commit.
//     Return ErrNotFound ONLY after step 4 if explicit --spki matched nothing in memory, conns, or disk.
func (tm *TrustManager) RevokeClient(ctx context.Context, target string, dispatchBarrier func()) (RevokeResult, error) {
	var targetDig storage.Digest
	var targetKey string
	isAll := target == "" || target == "all"
	if !isAll {
		var err error
		targetDig, err = parseSPKIHex(target)
		if err != nil {
			return RevokeResult{}, err
		}
		targetKey = hex.EncodeToString(targetDig[:])
	}

	// Step 1: Without controlMu, close admission in memory and collect matching conns.
	type victim struct {
		raw    net.Conn
		cancel context.CancelFunc
	}
	var victims []victim
	removedMem := 0
	admittedRem := 0

	tm.admissionMu.Lock()
	cur := tm.trust.Load()
	nextAllowed := maps.Clone(cur.Allowed)
	if isAll {
		removedMem = len(nextAllowed)
		nextAllowed = map[storage.Digest]SPKIEntry{}
	} else if _, ok := nextAllowed[targetDig]; ok {
		delete(nextAllowed, targetDig)
		removedMem = 1
	}
	nextSnap := &TrustSnapshot{
		Epoch:       cur.Epoch + 1,
		Allowed:     nextAllowed,
		Roots:       cur.Roots,
		RootDigests: cur.RootDigests,
	}
	tm.trust.Store(nextSnap)
	admittedRem = len(nextAllowed)
	var inFlight []*atomic.Bool
	for flag, key := range tm.actions {
		if isAll || key == targetDig {
			inFlight = append(inFlight, flag)
		}
	}

	for raw, ac := range tm.active {
		if isAll || ac.peer.SPKI == targetDig {
			if ac.timer != nil {
				ac.timer.Stop()
			}
			victims = append(victims, victim{raw: raw, cancel: ac.cancel})
			delete(tm.active, raw)
		}
	}
	if isAll {
		for raw := range tm.handshaking {
			victims = append(victims, victim{raw: raw})
			delete(tm.handshaking, raw)
		}
	}
	tm.admissionMu.Unlock()

	// Step 2: With all locks released and without waiting on stream.dispatch, sever raw TCP conns.
	for _, v := range victims {
		severRawConn(v.raw, v.cancel)
	}

	// Step 3: Barrier on stream.dispatch before snapshotting handed-off count.
	if dispatchBarrier != nil {
		dispatchBarrier()
	}
	var handedOff int64
	for _, flag := range inFlight {
		if flag.Load() {
			handedOff++
		}
	}

	// Step 4: Acquire controlMu and persist the authoritative post-revocation Allowed map.
	tm.controlMu.Lock()
	removedDisk := 0
	_, persistErr := tm.store.Update(context.WithoutCancel(ctx), true, func(d *StoreData) error {
		if !isAll {
			if _, ok := d.AllowedSPKIs[targetKey]; ok {
				removedDisk = 1
			}
		} else {
			removedDisk = len(d.AllowedSPKIs)
		}
		authSnap := tm.trust.Load()
		admittedRem = len(authSnap.Allowed)
		d.AllowedSPKIs = allowedMapToStore(authSnap.Allowed)
		return nil
	})
	tm.controlMu.Unlock()

	removed := max(removedMem, removedDisk)
	res := RevokeResult{
		Persisted:              persistErr == nil,
		Removed:                removed,
		ConnectionsClosed:      len(victims),
		WritesAlreadyHandedOff: handedOff,
		AdmittedRemaining:      admittedRem,
	}
	if persistErr != nil {
		res.ActionRequired = "run_recover_and_revoke_ha_token"
		if tm.audit != nil {
			tm.audit.Operator("revoke_client", target, res.Removed, res.ConnectionsClosed, res.WritesAlreadyHandedOff, false)
		}
		if tm.onFatal != nil {
			tm.onFatal("revoke_persist_failed")
		}
		return res, ErrStoreInvalid
	}
	// Only after step 4: return ErrNotFound if explicit SPKI matched nothing anywhere.
	if !isAll && removed == 0 && len(victims) == 0 {
		return res, ErrNotFound
	}
	if tm.audit != nil {
		tm.audit.Operator("revoke_client", target, res.Removed, res.ConnectionsClosed, res.WritesAlreadyHandedOff, true)
	}
	return res, nil
}

// AdmitClient admits spkiHex under controlMu with Epoch verification and disk
// restoration on concurrent revocation (ADR-0007 §2).
func (tm *TrustManager) AdmitClient(ctx context.Context, spkiHex string, rotateTTL time.Duration) error {
	tm.controlMu.Lock()
	defer tm.controlMu.Unlock()

	// Prune expired entries first under controlMu.
	if err := tm.pruneExpiredLocked(ctx); err != nil {
		return err
	}
	return tm.changeTrustLocked(ctx, "admit_client", spkiHex, rotateTTL, applyAdmitMutation)
}

// ExtendRotation extends an active expiring rotation key up to RotationStarted + 72h.
func (tm *TrustManager) ExtendRotation(ctx context.Context, spkiHex string, ttl time.Duration) error {
	tm.controlMu.Lock()
	defer tm.controlMu.Unlock()
	return tm.changeTrustLocked(ctx, "extend_rotation", spkiHex, ttl, applyExtendMutation)
}

// changeTrustLocked stages the change durably before publishing it. A crash or
// failed rollback must never turn an unverified candidate into clean trust.
func (tm *TrustManager) changeTrustLocked(ctx context.Context, op, key string, ttl time.Duration, mutate func(*StoreData, string, time.Duration, time.Time) error) error {
	base := tm.trust.Load()
	staged, err := tm.store.Update(ctx, false, func(d *StoreData) error {
		// Revoke can already have cut off a peer while waiting for controlMu.
		d.AllowedSPKIs = allowedMapToStore(base.Allowed)
		d.PendingTrust = true
		return mutate(d, key, ttl, tm.nowFn())
	})
	if err != nil {
		return err
	}
	nextAllowed := allowedMapFromStore(staged.Data.AllowedSPKIs)
	tm.admissionMu.Lock()
	cur := tm.trust.Load()
	conflict := cur.Epoch != base.Epoch
	// Expiration can pass during staging without a timer or pruning changing
	// the epoch. An extension must still be valid at publication.
	now := tm.nowFn().Unix()
	for dig, previous := range base.Allowed {
		if previous.Expiry > 0 && previous.Expiry <= now && nextAllowed[dig].Expiry > previous.Expiry {
			conflict = true
			break
		}
	}
	if !conflict {
		next := *cur
		next.Allowed = nextAllowed
		tm.trust.Store(&next)
		for _, ac := range tm.active {
			if e, ok := nextAllowed[ac.peer.SPKI]; ok {
				ac.timer = tm.armConnTimerLocked(ac, e.Expiry)
			}
		}
	}
	tm.admissionMu.Unlock()

	_, err = tm.store.Update(context.WithoutCancel(ctx), true, func(d *StoreData) error {
		d.AllowedSPKIs = allowedMapToStore(tm.trust.Load().Allowed)
		d.PendingTrust = false
		return nil
	})
	if tm.audit != nil {
		tm.audit.Operator(op, key, 0, 0, 0, err == nil && !conflict)
	}
	if err != nil {
		if tm.onFatal != nil {
			tm.onFatal("trust_finalize_failed")
		}
		return ErrStoreInvalid
	}
	if conflict {
		return ErrConflict
	}
	return nil
}

// PruneExpired holds controlMu throughout, removes expired entries under
// admissionMu, and persists Allowed as read from trust.Load() at that moment.
func (tm *TrustManager) PruneExpired(ctx context.Context) error {
	tm.controlMu.Lock()
	defer tm.controlMu.Unlock()
	return tm.pruneExpiredLocked(ctx)
}

func (tm *TrustManager) pruneExpiredLocked(ctx context.Context) error {
	now := tm.nowFn()
	nowUnix := now.Unix()
	type victim struct {
		raw    net.Conn
		cancel context.CancelFunc
	}
	var victims []victim
	pruned := false

	tm.admissionMu.Lock()
	cur := tm.trust.Load()
	nextAllowed := maps.Clone(cur.Allowed)
	for dig, entry := range nextAllowed {
		if entry.Expiry > 0 && nowUnix >= entry.Expiry {
			delete(nextAllowed, dig)
			pruned = true
		}
	}
	if pruned {
		nextSnap := &TrustSnapshot{
			Epoch:       cur.Epoch,
			Allowed:     nextAllowed,
			Roots:       cur.Roots,
			RootDigests: cur.RootDigests,
		}
		tm.trust.Store(nextSnap)
	}
	for raw, ac := range tm.active {
		_, stillAdmitted := nextAllowed[ac.peer.SPKI]
		if !stillAdmitted || !now.Before(ac.peer.NotAfter) {
			if ac.timer != nil {
				ac.timer.Stop()
			}
			victims = append(victims, victim{raw: raw, cancel: ac.cancel})
			delete(tm.active, raw)
		}
	}
	tm.admissionMu.Unlock()

	for _, v := range victims {
		severRawConn(v.raw, v.cancel)
	}
	if !pruned {
		return nil
	}
	// Persist Allowed as read from trust.Load() at this moment (never resurrecting a concurrent revoke).
	_, err := tm.store.Update(ctx, false, func(d *StoreData) error {
		d.AllowedSPKIs = allowedMapToStore(tm.trust.Load().Allowed)
		return nil
	})
	return err
}

// ReloadClientCAs updates ONLY Roots and RootDigests on the latest TrustSnapshot,
// increments Epoch if any CA was removed, and severs live connections chained to removed CAs.
func (tm *TrustManager) ReloadClientCAs(pool *x509.CertPool, rootDigests map[storage.Digest]struct{}) int {
	type victim struct {
		raw    net.Conn
		cancel context.CancelFunc
	}
	var victims []victim

	tm.admissionMu.Lock()
	cur := tm.trust.Load()
	removedCA := false
	for oldCA := range cur.RootDigests {
		if _, ok := rootDigests[oldCA]; !ok {
			removedCA = true
			break
		}
	}
	nextEpoch := cur.Epoch
	if removedCA {
		nextEpoch++
	}
	nextSnap := &TrustSnapshot{
		Epoch:       nextEpoch,
		Allowed:     cur.Allowed,
		Roots:       pool,
		RootDigests: maps.Clone(rootDigests),
	}
	tm.trust.Store(nextSnap)
	if removedCA {
		for raw, ac := range tm.active {
			if _, ok := rootDigests[ac.peer.RootDigest]; !ok {
				if ac.timer != nil {
					ac.timer.Stop()
				}
				victims = append(victims, victim{raw: raw, cancel: ac.cancel})
				delete(tm.active, raw)
			}
		}
	}
	tm.admissionMu.Unlock()

	for _, v := range victims {
		severRawConn(v.raw, v.cancel)
	}
	return len(victims)
}

// CloseAllConnections severs all active and handshaking raw TCP connections
// (including hijacked WebSocket streams) during Broker shutdown.
func (tm *TrustManager) CloseAllConnections() {
	type victim struct {
		raw    net.Conn
		cancel context.CancelFunc
	}
	var victims []victim
	tm.admissionMu.Lock()
	for raw, ac := range tm.active {
		if ac.timer != nil {
			ac.timer.Stop()
		}
		victims = append(victims, victim{raw: raw, cancel: ac.cancel})
		delete(tm.active, raw)
	}
	for raw := range tm.handshaking {
		victims = append(victims, victim{raw: raw})
		delete(tm.handshaking, raw)
	}
	tm.admissionMu.Unlock()
	for _, v := range victims {
		severRawConn(v.raw, v.cancel)
	}
}

// limitedListener bounds total pre-authentication TCP connections and tracks
// raw net.Conn handles from Accept() until Close().
type limitedListener struct {
	net.Listener
	slots chan struct{}
	trust *TrustManager
	audit *AuditLogger
}

func newLimitedListener(inner net.Listener, maxConns int, trust *TrustManager, audit *AuditLogger) *limitedListener {
	return &limitedListener{
		Listener: inner,
		slots:    make(chan struct{}, maxConns),
		trust:    trust,
		audit:    audit,
	}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
		default:
			_ = c.Close()
			if l.audit != nil {
				l.audit.Refusal(ReasonConnLimit)
			}
			continue
		}
		if l.trust != nil {
			l.trust.trackHandshaking(c)
		}
		tc := &trackedRawConn{
			Conn: c,
			release: sync.OnceFunc(func() {
				if l.trust != nil {
					l.trust.untrackConn(c)
				}
				<-l.slots
			}),
		}
		return tc, nil
	}
}

type trackedRawConn struct {
	net.Conn
	release        func()
	refusalCounted atomic.Bool
}

func (c *trackedRawConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (c *trackedRawConn) underlying() net.Conn { return c.Conn }

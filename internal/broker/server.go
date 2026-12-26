//go:build unix

package broker

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/climate"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const (
	maxBrokerActions     = 8
	maxBrokerChecks      = 2
	streamWriteTimeout   = 2 * time.Second
	streamPingInterval   = 10 * time.Second
	streamPongTimeout    = 5 * time.Second
	actionStartReadLimit = 500 * time.Millisecond
	actionResultWriteMax = 500 * time.Millisecond
	headerReadLimit      = 2 * time.Second
	reloadPollInterval   = 5 * time.Second
	prunePollInterval    = 30 * time.Second
)

type connInfoKey struct{}

type connMeta struct {
	raw    net.Conn
	cancel context.CancelFunc
}

type peerInfoKey struct{}

// Broker is the private Home Assistant capability broker (alisa-ha-broker).
type Broker struct {
	cfg    *Config
	reg    *device.Registry
	ha     *homeassistant.Client
	store  *Store
	trust  *TrustManager
	limits *LimiterSet
	audit  *AuditLogger
	nowFn  func() time.Time

	installationFP storage.Digest
	mappingFPs     map[string]storage.Digest

	confirmed                       atomic.Pointer[map[string]storage.Digest]
	serverCert                      atomic.Pointer[tls.Certificate]
	tlsReloadFailed, caReloadFailed atomic.Bool
	approvalChanged                 chan struct{}

	haUnitMu     sync.Mutex
	haUnitGen    int64
	haUnit       string
	haFault      string
	latestSnap   atomic.Pointer[SnapshotFrame]
	snapNotify   chan struct{}
	streamActive atomic.Bool

	actionSlots chan struct{}
	checkSlots  chan struct{}
	actionWG    sync.WaitGroup

	fatalCh     chan struct{}
	fatalOnce   sync.Once
	fatalReason atomic.Pointer[string]

	streamPingInterval time.Duration
	streamPongTimeout  time.Duration
	reloadInterval     time.Duration
	pruneInterval      time.Duration
}

// Options allows tests to inject deterministic clocks and separate log sinks.
type Options struct {
	Now                func() time.Time
	OperatorLog        io.Writer
	AuditLog           io.Writer
	AuditFlushInterval time.Duration
	StreamPingInterval time.Duration
	StreamPongTimeout  time.Duration
	ReloadInterval     time.Duration
	PruneInterval      time.Duration
}

// New constructs a Broker from validated config, compiled registry, HA client,
// and an already-opened, reconciled Store.
func New(c *Config, reg *device.Registry, ha *homeassistant.Client, store *Store, snap StoreSnapshot, opts Options) (*Broker, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if err := ha.RestoreApprovals(snap.Data.Approvals); err != nil {
		return nil, err
	}
	audit := NewAuditLogger(opts.OperatorLog, opts.AuditLog, opts.AuditFlushInterval)
	installFP := ComputeInstallationFP(snap.Data.FPKey, snap.Data.HAGeneration, c.HomeAssistant.URL, c.HomeAssistant.InstallationID)
	mappingFPs := make(map[string]storage.Digest, len(reg.Devices()))
	devIDs := make([]string, 0, len(reg.Devices()))
	for _, d := range reg.Devices() {
		id := d.ID()
		devIDs = append(devIDs, id)
		gen := uint64(1)
		if rec, ok := snap.Data.Mappings[id]; ok && rec.Generation > 0 {
			gen = rec.Generation
		}
		mappingFPs[id] = ComputeMappingFP(snap.Data.FPKey, d, gen)
	}
	pingInt := opts.StreamPingInterval
	if pingInt <= 0 {
		pingInt = streamPingInterval
	}
	pongTimeout := opts.StreamPongTimeout
	if pongTimeout <= 0 {
		pongTimeout = streamPongTimeout
	}
	reloadInt := opts.ReloadInterval
	if reloadInt <= 0 {
		reloadInt = reloadPollInterval
	}
	pruneInt := opts.PruneInterval
	if pruneInt <= 0 {
		pruneInt = prunePollInterval
	}
	b := &Broker{
		cfg:                c,
		reg:                reg,
		ha:                 ha,
		store:              store,
		limits:             NewLimiterSet(c.Limits, devIDs, snap.Data.WriteWindows, nowFn),
		audit:              audit,
		nowFn:              nowFn,
		installationFP:     installFP,
		mappingFPs:         mappingFPs,
		snapNotify:         make(chan struct{}, 1),
		approvalChanged:    make(chan struct{}, 1),
		actionSlots:        make(chan struct{}, maxBrokerActions),
		checkSlots:         make(chan struct{}, maxBrokerChecks),
		fatalCh:            make(chan struct{}),
		streamPingInterval: pingInt,
		streamPongTimeout:  pongTimeout,
		reloadInterval:     reloadInt,
		pruneInterval:      pruneInt,
	}
	b.trust = NewTrustManager(c, store, snap.Data.AllowedSPKIs, audit, nowFn, b.triggerFatal)
	confirmed := maps.Clone(snap.Data.ConfirmedThermostats)
	if confirmed == nil {
		confirmed = map[string]storage.Digest{}
	}
	b.confirmed.Store(&confirmed)
	cert := c.TLS.Certificate
	b.serverCert.Store(&cert)
	b.publishSnapshot(homeassistant.Snapshot{}, "", "ha_unavailable")
	return b, nil
}

// InstallationFP returns the Broker's keyed, generation-bound installation fingerprint.
func (b *Broker) InstallationFP() storage.Digest { return b.installationFP }

// MappingFP returns the Broker's keyed, generation-bound mapping fingerprint for deviceID.
func (b *Broker) MappingFP(deviceID string) (storage.Digest, bool) {
	fp, ok := b.mappingFPs[deviceID]
	return fp, ok
}

// Trust exposes the TrustManager for control endpoints and tests.
func (b *Broker) Trust() *TrustManager { return b.trust }

// Audit exposes the AuditLogger for health/metrics and tests.
func (b *Broker) Audit() *AuditLogger { return b.audit }

// Fatal returns a channel closed when Broker latches terminal failure.
func (b *Broker) Fatal() <-chan struct{} { return b.fatalCh }

// FatalReason returns the fixed fault code if terminal failure was latched.
func (b *Broker) FatalReason() string {
	if p := b.fatalReason.Load(); p != nil {
		return *p
	}
	return ""
}

func (b *Broker) triggerFatal(code string) {
	b.fatalOnce.Do(func() {
		b.fatalReason.Store(&code)
		b.audit.TerminalFault(code)
		close(b.fatalCh)
	})
}

func (b *Broker) isConfirmed(deviceID string) bool {
	m := b.confirmed.Load()
	if m == nil {
		return false
	}
	want, ok := b.mappingFPs[deviceID]
	if !ok {
		return false
	}
	got, ok := (*m)[deviceID]
	return ok && got == want
}

func (b *Broker) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return b.serverCert.Load(), nil
		},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			snap := b.trust.Snapshot()
			raw, _ := hello.Conn.(*trackedRawConn)
			return &tls.Config{
				MinVersion:             tls.VersionTLS13,
				NextProtos:             []string{"http/1.1"},
				SessionTicketsDisabled: true,
				ClientAuth:             tls.RequireAndVerifyClientCert,
				ClientCAs:              snap.Roots,
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					return b.serverCert.Load(), nil
				},
				VerifyConnection: func(cs tls.ConnectionState) error {
					err := b.trust.VerifyConnection(cs)
					if err != nil && raw != nil {
						raw.refusalCounted.Store(true)
					}
					return err
				},
			}, nil
		},
		VerifyConnection: b.trust.VerifyConnection,
	}
}

// NewHTTPServer builds the Broker's mTLS HTTP/1.1 + WebSocket server with
// keep-alives disabled and per-connection panic isolation.
func (b *Broker) NewHTTPServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/stream", b.handleStream)
	mux.HandleFunc("GET /v1/check", b.handleCheck)
	mux.HandleFunc("GET /v1/actions", b.handleAction)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta, _ := r.Context().Value(connInfoKey{}).(connMeta)
		defer func() {
			if recover() != nil {
				b.audit.ConnPanic("http_handler")
				severRawConn(meta.raw, meta.cancel)
			}
		}()
		if r.TLS == nil || meta.raw == nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		peer, reason := b.trust.RegisterPostHandshake(meta.raw, *r.TLS, meta.cancel)
		if reason != ReasonOK {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), peerInfoKey{}, peer)
		mux.ServeHTTP(w, r.WithContext(ctx))
	})

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	srv := &http.Server{
		Protocols:         protocols,
		Handler:           handler,
		TLSConfig:         b.tlsConfig(),
		ReadHeaderTimeout: headerReadLimit,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
		// Go can reject a handshake before VerifyConnection runs. Count
		// only unclassified failures and never copy transport diagnostics.
		ConnState: func(c net.Conn, state http.ConnState) {
			tc, ok := c.(*tls.Conn)
			if state != http.StateClosed || !ok || tc.ConnectionState().HandshakeComplete {
				return
			}
			if raw, ok := tc.NetConn().(*trackedRawConn); !ok || !raw.refusalCounted.Load() {
				b.audit.Refusal(ReasonTLSError)
			}
		},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			raw := c
			if tc, ok := c.(*tls.Conn); ok {
				raw = tc.NetConn()
			}
			if trc, ok := raw.(*trackedRawConn); ok {
				raw = trc.underlying()
			}
			cctx, cancel := context.WithCancel(ctx)
			return context.WithValue(cctx, connInfoKey{}, connMeta{raw: raw, cancel: cancel})
		},
	}
	srv.SetKeepAlivesEnabled(false)
	return srv
}

// WrapListener wraps a TCP listener with pre-auth limitedListener and TLS 1.3.
func (b *Broker) WrapListener(ln net.Listener) net.Listener {
	limited := newLimitedListener(ln, maxBrokerConns, b.trust, b.audit)
	return tls.NewListener(limited, b.tlsConfig())
}

type unitResult struct {
	gen   int64
	unit  string
	fault string
}

// RunMonitor owns the HA WebSocket subscription, /api/config Celsius unit
// check, narrowed approval persistence, and conflated snapshot publication.
// Per ADR-0007 §5.4.3, any panic in this process-wide goroutine latches
// terminal failure.
func (b *Broker) RunMonitor(parent context.Context) error {
	defer func() {
		if recover() != nil {
			b.triggerFatal("ha_monitor_panic")
		}
	}()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var workers sync.WaitGroup
	updates := make(chan homeassistant.StreamUpdate, 1)
	results := make(chan unitResult, 1)

	workers.Go(func() {
		defer func() {
			if recover() != nil {
				b.triggerFatal("ha_stream_panic")
				cancel()
			}
		}()
		err := b.ha.RunStream(ctx, func(u homeassistant.StreamUpdate) {
			select {
			case updates <- u:
			case <-ctx.Done():
			}
		})
		if !errors.Is(err, homeassistant.ErrUnauthorized) && ctx.Err() == nil {
			cancel()
		}
	})
	defer func() { cancel(); workers.Wait() }()

	needUnit := b.reg.NeedsTemperatureUnit()
	var snap homeassistant.Snapshot
	var curUnit unitResult
	var stopUnit context.CancelFunc
	for {
		select {
		case <-ctx.Done():
			if stopUnit != nil {
				stopUnit()
			}
			workers.Wait()
			return ctx.Err()
		case <-b.fatalCh:
			if stopUnit != nil {
				stopUnit()
			}
			cancel()
			workers.Wait()
			return errors.New("broker terminal failure")
		case <-b.approvalChanged:
			// Publish narrowed action limits even when HA sends no state event.
		case u := <-updates:
			snap = u.Snapshot
			gen := snap.Generation()
			if gen != curUnit.gen {
				if stopUnit != nil {
					stopUnit()
					stopUnit = nil
				}
				curUnit = unitResult{gen: gen}
				if gen != 0 && needUnit {
					curUnit.fault = "unit_pending"
					uCtx, uCancel := context.WithCancel(ctx)
					stopUnit = uCancel
					workers.Go(func() {
						defer func() {
							if recover() != nil {
								b.triggerFatal("unit_check_panic")
								cancel()
							}
						}()
						b.verifyUnitLoop(uCtx, gen, results)
					})
				}
			}
			if u.Fault != nil {
				curUnit.fault = haFaultCode(u.Fault)
			}
		case verified := <-results:
			if verified.gen != snap.Generation() {
				continue
			}
			curUnit = verified
		}
		if err := b.persistApprovals(ctx); err != nil {
			b.triggerFatal("broker_store_failed")
			return err
		}
		b.publishSnapshot(snap, curUnit.unit, curUnit.fault)
	}
}

func (b *Broker) verifyUnitLoop(ctx context.Context, gen int64, out chan<- unitResult) {
	for delay := time.Second; ctx.Err() == nil; delay = min(delay*2, 10*time.Second) {
		unit, err := b.ha.VerifySubscriptionUnit(ctx, gen)
		fault := haFaultCode(err)
		if err == nil && unit != device.Temperature.Unit().HA {
			fault = "incompatible_unit"
		}
		select {
		case out <- unitResult{gen: gen, unit: unit, fault: fault}:
		case <-ctx.Done():
			return
		}
		if err == nil || errors.Is(err, homeassistant.ErrUnauthorized) || errors.Is(err, homeassistant.ErrForbidden) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// RunMaintenance runs periodic server TLS / Client CA reload and expired SPKI
// pruning. Any panic latches terminal failure (ADR-0007 §5.4.3).
func (b *Broker) RunMaintenance(ctx context.Context) {
	defer func() {
		if recover() != nil {
			b.triggerFatal("maintenance_panic")
		}
	}()
	reloadTick := time.NewTicker(b.reloadInterval)
	defer reloadTick.Stop()
	pruneTick := time.NewTicker(b.pruneInterval)
	defer pruneTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-b.fatalCh:
			return
		case <-reloadTick.C:
			b.reloadTLS()
		case <-pruneTick.C:
			if err := b.trust.PruneExpired(ctx); err != nil && errors.Is(err, ErrStoreInvalid) {
				b.triggerFatal("prune_store_failed")
				return
			}
		}
	}
}

func (b *Broker) reloadTLS() {
	cert, certErr := b.cfg.TLS.LoadCertificate()
	if certErr == nil {
		b.serverCert.Store(&cert)
	}
	pool, digests, caErr := loadCABundle("client_ca_file", b.cfg.ClientCAFile, b.nowFn())
	if caErr == nil {
		b.trust.ReloadClientCAs(pool, digests)
	}
	if failed := certErr != nil; b.tlsReloadFailed.Swap(failed) != failed {
		b.audit.opLog.Warn("server_tls_reload", "failed", failed)
	}
	if failed := caErr != nil; b.caReloadFailed.Swap(failed) != failed {
		b.audit.opLog.Warn("client_ca_reload", "failed", failed)
	}
}

// Compare the previous approvals under the store writer lock with the
// committed snapshot. Stream, action and operator updates may race. Only
// the transaction that actually persists a narrower range emits the event.
func (b *Broker) updateApprovals(ctx context.Context, change func(*StoreData) error) error {
	var previous map[string]thermostat.Approval
	snap, err := b.store.Update(ctx, false, func(d *StoreData) error {
		previous = maps.Clone(d.Approvals)
		return change(d)
	})
	if err != nil {
		return err
	}
	for id, next := range snap.Data.Approvals {
		old, ok := previous[id]
		if !ok || old.Range == next.Range {
			continue
		}
		// Numeric policy changes reset the approval. Equivalent decimal
		// spellings keep the previous grid and its monotonicity guarantee.
		if prior, err := old.Validate(next.Limits); err == nil && prior != (thermostat.Approval{}) && prior.Range != next.Range {
			b.audit.auditLog.Info("thermostat_limits", "event", "approval_narrowed", "device", id, "revision", snap.Revision)
		}
	}
	return nil
}

func (b *Broker) persistApprovals(ctx context.Context) error {
	return b.updateApprovals(ctx, func(d *StoreData) error {
		next := make(map[string]thermostat.Approval)
		for _, d := range b.reg.Devices() {
			if a, ok := b.ha.ThermostatApproval(d.ID()); ok {
				next[d.ID()] = a
			}
		}
		if maps.Equal(d.Approvals, next) {
			return ErrUnchanged
		}
		d.Approvals = next
		return nil
	})
}

func (b *Broker) publishSnapshot(snap homeassistant.Snapshot, unit, fault string) {
	b.haUnitMu.Lock()
	b.haUnitGen = snap.Generation()
	b.haUnit = unit
	b.haFault = fault
	b.haUnitMu.Unlock()

	var live *climate.Snapshot
	if fault != "unit_pending" {
		live = snap.Climate(unit)
	}
	devices := make([]SnapshotDevice, 0, len(b.reg.Devices()))
	for _, d := range b.reg.Devices() {
		sd := SnapshotDevice{
			ID:        d.ID(),
			Type:      d.Type(),
			MappingFP: b.mappingFPs[d.ID()],
		}
		switch d.Type() {
		case device.Thermostat:
			entity, limits, _ := d.Thermostat()
			tv := &ThermostatView{}
			if appr, hasAppr := b.ha.ThermostatApproval(d.ID()); hasAppr {
				tv.Approval = ToWireApproval(appr)
			}
			if live == nil {
				tv.ErrorCode = "DEVICE_UNREACHABLE"
				sd.Fault = "unavailable"
			} else if e, present := live.Entities[entity]; !present {
				tv.ErrorCode = "DEVICE_UNREACHABLE"
				sd.Fault = "missing_entity"
			} else {
				tv.State = e.State
				view := thermostat.Snapshot{Current: true, Unit: live.TemperatureUnit, State: e.State, Attributes: e.Attributes}
				if _, evalErr := thermostat.Evaluate(limits, b.currentApproval(d.ID()), view); evalErr != nil {
					sd.Fault = haFaultCode(evalErr)
				}
				target, qerr := thermostat.Query(view)
				if qerr != nil {
					tv.ErrorCode = thermostatQueryError(qerr)
					if sd.Fault == "" {
						sd.Fault = haFaultCode(qerr)
					}
				} else {
					sd.Online = true
					t := target
					tv.Target = &t
				}
			}
			sd.Thermostat = tv
		case device.ClimateSensor:
			st, _ := climate.Map(d, live)
			if st.Online() {
				sd.Online = true
				sd.Properties = ToWireProperties(st.Measurements)
			} else {
				sd.Fault = "unavailable"
			}
		}
		devices = append(devices, sd)
	}
	frame := &SnapshotFrame{
		ProtocolVersion: ProtocolVersion,
		Type:            "snapshot",
		InstallationFP:  b.installationFP,
		Generation:      snap.Generation(),
		Ready:           snap.Generation() != 0 && fault == "",
		Fault:           fault,
		Devices:         devices,
	}
	b.latestSnap.Store(frame)
	select {
	case b.snapNotify <- struct{}{}:
	default:
	}
}

func (b *Broker) currentApproval(deviceID string) thermostat.Approval {
	a, _ := b.ha.ThermostatApproval(deviceID)
	return a
}

func thermostatQueryError(err error) string {
	switch {
	case errors.Is(err, thermostat.ErrOff):
		return "DEVICE_OFF"
	case errors.Is(err, thermostat.ErrUnavailable), errors.Is(err, thermostat.ErrUnconfirmed), errors.Is(err, thermostat.ErrMode):
		return "DEVICE_UNREACHABLE"
	default:
		return "INTERNAL_ERROR"
	}
}

func haFaultCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, homeassistant.ErrUnauthorized):
		return "ha_unauthorized"
	case errors.Is(err, homeassistant.ErrForbidden):
		return "ha_forbidden"
	case errors.Is(err, homeassistant.ErrTLS):
		return "ha_tls"
	case errors.Is(err, homeassistant.ErrSubscription):
		return "ha_subscription"
	case errors.Is(err, homeassistant.ErrHeartbeat):
		return "ha_heartbeat"
	case errors.Is(err, homeassistant.ErrRedirect):
		return "ha_redirect"
	case errors.Is(err, homeassistant.ErrResponse), errors.Is(err, homeassistant.ErrTooLarge):
		return "ha_invalid_response"
	case errors.Is(err, homeassistant.ErrMessageTimeout), errors.Is(err, context.DeadlineExceeded):
		return "ha_timeout"
	case errors.Is(err, climate.ErrNoEntity):
		return "missing_entity"
	case errors.Is(err, climate.ErrNoValue):
		return "missing_value"
	case errors.Is(err, climate.ErrUnavailable), errors.Is(err, thermostat.ErrUnavailable):
		return "unavailable"
	case errors.Is(err, climate.ErrUnit):
		return "incompatible_unit"
	case errors.Is(err, climate.ErrDeviceClass):
		return "incompatible_class"
	case errors.Is(err, climate.ErrOutOfRange):
		return "out_of_range"
	case errors.Is(err, climate.ErrNotNumeric), errors.Is(err, thermostat.ErrUnconfirmed):
		return "invalid_value"
	case errors.Is(err, thermostat.ErrMode):
		return "unsupported_mode"
	case errors.Is(err, thermostat.ErrMetadata), errors.Is(err, thermostat.ErrApproval):
		return "incompatible_metadata"
	default:
		return "ha_unavailable"
	}
}

func (b *Broker) handleCheck(w http.ResponseWriter, r *http.Request) {
	peer, _ := r.Context().Value(peerInfoKey{}).(PeerIdentity)
	if reason := b.trust.CheckPeerAuthorized(peer); reason != ReasonOK {
		b.audit.Refusal(reason)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	select {
	case b.checkSlots <- struct{}{}:
		defer func() { <-b.checkSlots }()
	default:
		b.audit.Refusal(ReasonRateLimited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if !b.limits.AllowCheck() {
		b.audit.Refusal(ReasonRateLimited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	snap := b.latestSnap.Load()
	if snap == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, err := jsonv2.Marshal(snap)
	if err != nil || len(body) > MaxSnapshotBytes {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = w.Write(body) //nolint:gosec // Sanitized Broker snapshot JSON with nosniff.
}

func (b *Broker) handleStream(w http.ResponseWriter, r *http.Request) {
	peer, _ := r.Context().Value(peerInfoKey{}).(PeerIdentity)
	if reason := b.trust.CheckPeerAuthorized(peer); reason != ReasonOK {
		b.audit.Refusal(reason)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !b.limits.AllowStreamOpen() {
		b.audit.Refusal(ReasonRateLimited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if !b.streamActive.CompareAndSwap(false, true) {
		b.audit.Refusal(ReasonStreamConflict)
		w.WriteHeader(http.StatusConflict)
		return
	}
	defer b.streamActive.Store(false)

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(1024)

	b.audit.StreamEvent("open", peer.SPKI)
	defer b.audit.StreamEvent("close", peer.SPKI)

	connCtx, cancelConn := context.WithCancel(r.Context())
	defer cancelConn()

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		defer func() {
			if recover() != nil {
				b.audit.ConnPanic("stream_reader")
				cancelConn()
			}
		}()
		for {
			_, _, rerr := conn.Read(connCtx)
			_ = rerr
			cancelConn()
			return
		}
	}()

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		defer func() {
			if recover() != nil {
				b.audit.ConnPanic("stream_writer")
				cancelConn()
			}
		}()
		writeSnapshot := func(frame *SnapshotFrame) bool {
			if frame == nil {
				return true
			}
			if reason := b.trust.CheckPeerAuthorized(peer); reason != ReasonOK {
				b.audit.Refusal(reason)
				cancelConn()
				return false
			}
			raw, merr := jsonv2.Marshal(frame)
			if merr != nil || len(raw) > MaxSnapshotBytes {
				cancelConn()
				return false
			}
			wctx, wcancel := context.WithTimeout(connCtx, streamWriteTimeout)
			werr := conn.Write(wctx, websocket.MessageText, raw)
			wcancel()
			if werr != nil {
				cancelConn()
				return false
			}
			return true
		}

		lastSent := b.latestSnap.Load()
		if !writeSnapshot(lastSent) {
			return
		}
		pingTick := time.NewTicker(b.streamPingInterval)
		defer pingTick.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-b.fatalCh:
				cancelConn()
				return
			case <-b.snapNotify:
				cur := b.latestSnap.Load()
				if cur == lastSent {
					continue
				}
				lastSent = cur
				if !writeSnapshot(cur) {
					return
				}
			case <-pingTick.C:
				if reason := b.trust.CheckPeerAuthorized(peer); reason != ReasonOK {
					b.audit.Refusal(reason)
					cancelConn()
					return
				}
				pctx, pcancel := context.WithTimeout(connCtx, b.streamPongTimeout)
				perr := conn.Ping(pctx)
				pcancel()
				if perr != nil {
					cancelConn()
					return
				}
			}
		}
	}()

	select {
	case <-connCtx.Done():
	case <-b.fatalCh:
		cancelConn()
	}
	_ = conn.CloseNow()
	<-writeDone
	<-readDone
}

func randomActionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (b *Broker) handleAction(w http.ResponseWriter, r *http.Request) {
	peer, _ := r.Context().Value(peerInfoKey{}).(PeerIdentity)
	if reason := b.trust.CheckPeerAuthorized(peer); reason != ReasonOK {
		b.audit.Refusal(reason)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	select {
	case b.actionSlots <- struct{}{}:
		defer func() { <-b.actionSlots }()
	default:
		b.audit.Refusal(ReasonRateLimited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	b.actionWG.Add(1)
	defer b.actionWG.Done()
	if !b.limits.AllowActionStart() {
		b.audit.Refusal(ReasonRateLimited)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(MaxActionFrameBytes)

	connCtx, cancelConn := context.WithCancel(r.Context())
	defer cancelConn()

	startCtx, cancelStart := context.WithTimeout(connCtx, actionStartReadLimit)
	msgType, rawStart, err := conn.Read(startCtx)
	cancelStart()
	if err != nil {
		return
	}
	if msgType != websocket.MessageText {
		b.audit.Refusal(ReasonInvalidFrame)
		return
	}
	start, err := DecodeActionStart(rawStart)
	if err != nil {
		b.audit.Refusal(ReasonInvalidFrame)
		return
	}
	actionID := randomActionID()

	writeResult := func(frame ActionResultFrame) {
		frame.Type = "action_result"
		frame.ActionID = actionID
		frame.InstallationFP = b.installationFP
		if fp, ok := b.mappingFPs[start.DeviceID]; ok {
			frame.MappingFP = fp
		}
		raw, merr := jsonv2.Marshal(frame)
		if merr != nil {
			return
		}
		wctx, wcancel := context.WithTimeout(connCtx, actionResultWriteMax)
		_ = conn.Write(wctx, websocket.MessageText, raw)
		wcancel()
	}

	if start.InstallationFP != b.installationFP {
		b.audit.ActionEvent("rejected", actionID, "<unknown>", peer.SPKI, false, OutcomeNotSent, "DEVICE_UNREACHABLE", ErrKindInstallationChanged)
		writeResult(ActionResultFrame{Outcome: OutcomeNotSent, Code: "DEVICE_UNREACHABLE", ErrKind: ErrKindInstallationChanged})
		return
	}
	d, err := b.reg.Lookup(start.DeviceID)
	if err != nil {
		b.audit.ActionEvent("rejected", actionID, "<unknown>", peer.SPKI, false, OutcomeNotSent, "DEVICE_NOT_FOUND", "")
		writeResult(ActionResultFrame{Outcome: OutcomeNotSent, Code: "DEVICE_NOT_FOUND"})
		return
	}
	if _, _, isThermo := d.Thermostat(); !isThermo {
		b.audit.ActionEvent("rejected", actionID, start.DeviceID, peer.SPKI, false, OutcomeNotSent, "INVALID_ACTION", "")
		writeResult(ActionResultFrame{Outcome: OutcomeNotSent, Code: "INVALID_ACTION"})
		return
	}
	wantMapFP := b.mappingFPs[start.DeviceID]
	if start.MappingFP != wantMapFP {
		b.audit.ActionEvent("rejected", actionID, start.DeviceID, peer.SPKI, false, OutcomeNotSent, "DEVICE_UNREACHABLE", ErrKindStaleMapping)
		writeResult(ActionResultFrame{
			Outcome:  OutcomeNotSent,
			Code:     "DEVICE_UNREACHABLE",
			ErrKind:  ErrKindStaleMapping,
			Approval: ToWireApproval(b.currentApproval(start.DeviceID)),
		})
		return
	}
	if _, err := d.Resolve(start.Capability, start.Instance); err != nil {
		writeResult(ActionResultFrame{Outcome: OutcomeNotSent, Code: "INVALID_ACTION", Approval: ToWireApproval(b.currentApproval(start.DeviceID))})
		return
	}
	var relRaw json.RawMessage
	if start.Relative != nil {
		if *start.Relative {
			relRaw = json.RawMessage("true")
		} else {
			relRaw = json.RawMessage("false")
		}
	}
	req := thermostat.Request{
		Capability: start.Capability,
		Instance:   start.Instance,
		Value:      json.RawMessage(start.Value),
		Relative:   relRaw,
	}
	if err := thermostat.ValidateRequest(req); err != nil {
		writeResult(ActionResultFrame{Outcome: OutcomeNotSent, Code: thermostat.Code(err), Approval: ToWireApproval(b.currentApproval(start.DeviceID))})
		return
	}

	b.audit.ActionEvent("action_start", actionID, start.DeviceID, peer.SPKI, false, "", "", "")

	budget := time.Duration(min(start.BudgetMS, MaxActionBudgetMS)) * time.Millisecond
	gwCtx, cancelGW := context.WithTimeout(context.WithoutCancel(connCtx), budget)
	defer cancelGW()

	replyCh := make(chan PermitReply, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer func() {
			if recover() != nil {
				b.audit.ConnPanic("action_reader")
				cancelGW()
				cancelConn()
			}
		}()
		for {
			mtype, data, rerr := conn.Read(connCtx)
			if rerr != nil {
				cancelGW()
				return
			}
			if mtype != websocket.MessageText {
				b.audit.Refusal(ReasonInvalidFrame)
				cancelGW()
				cancelConn()
				return
			}
			frame, perr := DecodeClientActionFrame(data)
			if perr != nil {
				b.audit.Refusal(ReasonInvalidFrame)
				cancelGW()
				cancelConn()
				return
			}
			if frame.Cancel {
				cancelGW()
				continue
			}
			if frame.Reply != nil {
				select {
				case replyCh <- *frame.Reply:
				case <-connCtx.Done():
					return
				}
			}
		}
	}()

	permitTTL := time.Duration(b.cfg.Limits.PermitTTLMS) * time.Millisecond
	var (
		seq             uint32
		stateMu         sync.Mutex
		errKind         string
		stageSentAt     = make(map[homeassistant.DispatchStage]time.Time)
		stageTTL        = make(map[homeassistant.DispatchStage]time.Duration)
		gReservation    *DialReservation
		reserved, spent int64
	)
	setErrKind := func(k string) {
		stateMu.Lock()
		if errKind == "" {
			errKind = k
		}
		stateMu.Unlock()
	}
	getErrKind := func() string {
		stateMu.Lock()
		defer stateMu.Unlock()
		return errKind
	}

	defer func() {
		stateMu.Lock()
		resv := gReservation
		gReservation = nil
		stateMu.Unlock()
		resv.Release()
	}()

	authorize := func(stageCtx context.Context, stage homeassistant.DispatchStage, check func() error) error {
		if reason := b.trust.CheckPeerAuthorized(peer); reason != ReasonOK {
			b.audit.Refusal(reason)
			setErrKind(ErrKindDenied)
			return oauth.ErrDenied
		}
		if err := stageCtx.Err(); err != nil {
			return err
		}
		switch stage {
		case homeassistant.StageG0Dial:
			if !b.limits.ConsumeDial(start.DeviceID) {
				b.audit.Refusal(ReasonRateLimited)
				setErrKind(ErrKindRateLimited)
				return thermostat.ErrUnavailable
			}
		case homeassistant.StagePostDial:
			if !b.isConfirmed(start.DeviceID) {
				setErrKind(ErrKindWritesLocked)
				return thermostat.ErrUnavailable
			}
			resv, ok := b.limits.ConsumePostDialAndReserveG(start.DeviceID)
			if !ok {
				b.audit.Refusal(ReasonRateLimited)
				setErrKind(ErrKindRateLimited)
				return thermostat.ErrUnavailable
			}
			stateMu.Lock()
			gReservation = resv
			stateMu.Unlock()
		case homeassistant.StageGDial:
			stateMu.Lock()
			resv := gReservation
			stateMu.Unlock()
			resv.Use()
		case homeassistant.StagePostWrite:
			stamp, err := b.reserveDailyWrite(stageCtx, start.DeviceID)
			if err != nil {
				if errors.Is(err, thermostat.ErrUnavailable) {
					b.audit.Refusal(ReasonRateLimited)
					setErrKind(ErrKindRateLimited)
				} else if errors.Is(err, ErrStoreInvalid) {
					setErrKind(ErrKindBrokerStorageInvalid)
				}
				return err
			}
			stateMu.Lock()
			reserved = stamp
			stateMu.Unlock()
		case homeassistant.StageQueued, homeassistant.StageG0Write, homeassistant.StageNoOp, homeassistant.StageGWrite:
		}

		ttl := permitTTL
		if dl, ok := stageCtx.Deadline(); ok {
			if rem := time.Until(dl); rem < ttl {
				ttl = rem
			}
		}
		ms := int64(ttl / time.Millisecond)
		if ms <= 0 || ms > int64(MaxPermitTTL/time.Millisecond) {
			return context.DeadlineExceeded
		}
		ttlMS := uint32(ms)
		seq++
		curSeq := seq
		reqFrame := PermitRequest{
			Type:     "permit_request",
			ActionID: actionID,
			Seq:      curSeq,
			Stage:    stage,
			TTLMS:    ttlMS,
		}
		rawReq, merr := jsonv2.Marshal(reqFrame)
		if merr != nil {
			return oauth.ErrDenied
		}
		t0 := b.nowFn()
		wctx, wcancel := context.WithTimeout(connCtx, ttl)
		werr := conn.Write(wctx, websocket.MessageText, rawReq)
		wcancel()
		if werr != nil {
			return werr
		}

		timer := time.NewTimer(ttl)
		defer timer.Stop()
		var reply PermitReply
		select {
		case reply = <-replyCh:
		case <-stageCtx.Done():
			return stageCtx.Err()
		case <-b.fatalCh:
			setErrKind(ErrKindBrokerStorageInvalid)
			return thermostat.ErrUnavailable
		case <-timer.C:
			setErrKind(ErrKindDenied)
			return oauth.ErrDenied
		}
		if reply.Seq != curSeq {
			cancelConn()
			setErrKind(ErrKindDenied)
			return oauth.ErrDenied
		}
		if !reply.Allow {
			if reply.Reason == PermitReasonAdapterStorageInvalid {
				setErrKind(ErrKindAdapterStorageInvalid)
				return storage.ErrInvalid
			}
			setErrKind(ErrKindDenied)
			return oauth.ErrDenied
		}
		stateMu.Lock()
		stageSentAt[stage] = t0
		stageTTL[stage] = ttl
		stateMu.Unlock()
		return check()
	}

	var handed atomic.Bool

	hooks := homeassistant.ActionHooks{
		AuthorizeStage: authorize,
		PreWrite: func(stage homeassistant.DispatchStage) error {
			if reason := b.trust.CheckPeerAuthorized(peer); reason != ReasonOK {
				b.audit.Refusal(reason)
				setErrKind(ErrKindDenied)
				return oauth.ErrDenied
			}
			if stage == homeassistant.StagePostWrite {
				if !b.isConfirmed(start.DeviceID) {
					setErrKind(ErrKindWritesLocked)
					return thermostat.ErrUnavailable
				}
				if b.mappingFPs[start.DeviceID] != wantMapFP {
					setErrKind(ErrKindStaleMapping)
					return thermostat.ErrUnavailable
				}
			}
			stateMu.Lock()
			t0 := stageSentAt[stage]
			ttl := stageTTL[stage]
			stateMu.Unlock()
			if elapsed := b.nowFn().Sub(t0); t0.IsZero() || ttl <= 0 || elapsed < 0 || elapsed >= ttl {
				setErrKind(ErrKindDenied)
				return oauth.ErrDenied
			}
			if stage == homeassistant.StagePostWrite {
				win, ok := b.limits.ConsumeWrite(start.DeviceID)
				if !ok {
					b.audit.Refusal(ReasonRateLimited)
					setErrKind(ErrKindRateLimited)
					return thermostat.ErrUnavailable
				}
				stateMu.Lock()
				spent = win[len(win)-1]
				stateMu.Unlock()
			}
			return nil
		},
		OnHandoff: func() {
			handed.Store(true)
			// ActionEvent only enqueues in memory under the dispatch lock.
			b.audit.ActionEvent("handed_off", actionID, start.DeviceID, peer.SPKI, true, "", "", "")
		},
	}

	res := func() homeassistant.ActionResult {
		defer b.trust.trackAction(peer.SPKI, &handed)()
		return b.ha.ExecuteThermostatActionWithHooks(gwCtx, nil, hooks, start.DeviceID, req)
	}()

	saveCtx, stopSave := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
	stateMu.Lock()
	reservation, actual := reserved, spent
	stateMu.Unlock()
	storeErr := b.persistActionState(saveCtx, start.DeviceID, reservation, actual)
	stopSave()

	kind := getErrKind()
	outcome := outcomeToWire(res.Outcome)
	code := res.Code
	switch {
	case kind == ErrKindRateLimited && !res.HandedOff:
		code = "DEVICE_BUSY"
	case (kind == ErrKindWritesLocked || kind == ErrKindStaleMapping) && !res.HandedOff:
		code = "DEVICE_UNREACHABLE"
	case kind == ErrKindBrokerStorageInvalid:
		outcome = OutcomeUncertain
		code = "DEVICE_UNREACHABLE"
	case outcome != OutcomeDone && code == "":
		code = "DEVICE_UNREACHABLE"
	}
	if storeErr != nil {
		kind = ErrKindBrokerStorageInvalid
		outcome = OutcomeUncertain
		code = "DEVICE_UNREACHABLE"
	}

	b.audit.ActionEvent("action_result", actionID, start.DeviceID, peer.SPKI, res.HandedOff, outcome, code, kind)
	writeResult(ActionResultFrame{
		HandedOff: res.HandedOff,
		Outcome:   outcome,
		Code:      code,
		ErrKind:   kind,
		Target:    res.Target,
		Approval:  ToWireApproval(res.Approval),
	})
	cancelConn()
	_ = conn.Close(websocket.StatusNormalClosure, "")
	<-readerDone
	if storeErr != nil {
		b.triggerFatal("broker_store_failed")
	}
}

// reserveDailyWrite makes the debit restart-safe before asking for the
// post_write permit. A crash leaves a conservative charge covering the
// entire action budget. No disk I/O occurs under stream.dispatch.
func (b *Broker) reserveDailyWrite(ctx context.Context, id string) (int64, error) {
	var stamp int64
	_, err := b.store.Update(ctx, false, func(d *StoreData) error {
		now := b.nowFn()
		cutoff := now.Add(-24 * time.Hour).Unix()
		window := slices.DeleteFunc(d.WriteWindows[id], func(ts int64) bool { return ts < cutoff })
		if len(window) >= b.cfg.Limits.DailyWrites {
			return thermostat.ErrUnavailable
		}
		if d.WriteWindows == nil {
			d.WriteWindows = map[string][]int64{}
		}
		stamp = now.Add(MaxActionBudgetMS*time.Millisecond + time.Second).Unix()
		d.WriteWindows[id] = append(window, stamp)
		return nil
	})
	return stamp, err
}

func (b *Broker) persistActionState(ctx context.Context, deviceID string, reserved, spent int64) error {
	narrowed := false
	err := b.updateApprovals(ctx, func(d *StoreData) error {
		changed := false
		// Another action or stream update may have narrowed limits after execLock.
		if appr, ok := b.ha.ThermostatApproval(deviceID); ok && d.Approvals[deviceID] != appr {
			if d.Approvals == nil {
				d.Approvals = map[string]thermostat.Approval{}
			}
			d.Approvals[deviceID] = appr
			narrowed = true
			changed = true
		}
		if reserved != 0 {
			window := d.WriteWindows[deviceID]
			i := slices.Index(window, reserved)
			if i < 0 {
				return ErrStoreInvalid
			}
			if spent == 0 {
				window = slices.Delete(window, i, i+1)
			} else {
				window[i] = spent
			}
			d.WriteWindows[deviceID] = window
			changed = true
		}
		if !changed {
			return ErrUnchanged
		}
		return nil
	})
	if err == nil && narrowed {
		select {
		case b.approvalChanged <- struct{}{}:
		default:
		}
	}
	return err
}

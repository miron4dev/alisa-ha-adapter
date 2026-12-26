//go:build unix

package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
	"github.com/miron4dev/alisa-ha-adapter/internal/homeassistant"
	"github.com/miron4dev/alisa-ha-adapter/internal/oauth"
	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const (
	defaultClientDrainWait  = 150 * time.Millisecond
	defaultClientPingPeriod = 10 * time.Second
	defaultClientPongWait   = 5 * time.Second
	defaultClientDialWait   = 3 * time.Second
	defaultCancelAckWait    = 200 * time.Millisecond
)

var (
	// ErrBrokerUnauthorized indicates Broker rejected Adapter's mTLS client identity.
	ErrBrokerUnauthorized = errors.New("broker rejected adapter client certificate")
	// ErrBrokerUnavailable indicates Broker could not be reached or returned an error.
	ErrBrokerUnavailable = errors.New("broker unavailable")
)

// ClientOptions allows tests to inject deterministic clocks and timing bounds.
type ClientOptions struct {
	Now          func() time.Time
	DrainWait    time.Duration
	PingInterval time.Duration
	PongTimeout  time.Duration
}

// StreamEvent is delivered to Adapter's broker monitor on every snapshot,
// heartbeat, or connection loss.
type StreamEvent struct {
	Connected bool
	Confirmed bool
	Frame     *SnapshotFrame
	Fault     string
}

// Client is the Adapter-side mTLS client to alisa-ha-broker (ADR-0007 §2, §5).
type Client struct {
	cfg          config.Broker
	origin       string
	wsOrigin     string
	serverHost   string
	nowFn        func() time.Time
	drainWait    time.Duration
	pingInterval time.Duration
	pongTimeout  time.Duration

	cert  atomic.Pointer[tls.Certificate]
	roots atomic.Pointer[x509.CertPool]

	mu         sync.RWMutex
	connected  bool
	confirmed  bool
	credential string
	latest     *SnapshotFrame
	approvals  map[string]thermostat.Approval

	tracker *permitTracker
}

// NewClient builds a validated TLS 1.3 mTLS Broker client.
func NewClient(cfg config.Broker, opts ClientOptions) (*Client, error) {
	origin, err := cfg.Origin()
	if err != nil {
		return nil, err
	}
	if cfg.Roots == nil {
		return nil, errors.New("broker.ca_file roots are required")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("broker.url: invalid origin")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	drainWait := opts.DrainWait
	if drainWait <= 0 {
		drainWait = defaultClientDrainWait
	}
	pingInt := opts.PingInterval
	if pingInt <= 0 {
		pingInt = defaultClientPingPeriod
	}
	pongTimeout := opts.PongTimeout
	if pongTimeout <= 0 {
		pongTimeout = defaultClientPongWait
	}
	c := &Client{
		cfg:          cfg,
		origin:       origin,
		wsOrigin:     "wss://" + u.Host,
		serverHost:   u.Hostname(),
		nowFn:        nowFn,
		drainWait:    drainWait,
		pingInterval: pingInt,
		pongTimeout:  pongTimeout,
		credential:   "unknown",
		approvals:    make(map[string]thermostat.Approval),
		tracker:      newPermitTracker(nowFn, drainWait),
	}
	cert := cfg.Certificate
	c.cert.Store(&cert)
	c.roots.Store(cfg.Roots)
	return c, nil
}

// String redacts the client in diagnostics.
func (*Client) String() string { return "[redacted]" }

// GoString redacts the client in Go syntax.
func (*Client) GoString() string { return "[redacted]" }

// LogValue redacts the client in structured logs.
func (*Client) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// Origin returns the normalized https:// origin of the configured Broker.
func (c *Client) Origin() string { return c.origin }

// ReloadTLS refreshes the Adapter's client certificate and Broker CA bundle
// from disk, keeping the last valid values on any error.
func (c *Client) ReloadTLS() error {
	var firstErr error
	if c.cfg.ClientCertFile != "" && c.cfg.ClientKeyFile != "" {
		if pair, err := c.cfg.LoadClientCertificate(); err == nil {
			firstErr = c.cfg.PublishClientCertificate(&c.cert, &pair)
		} else {
			firstErr = err
		}
	}
	if c.cfg.CAFile != "" {
		if pool, _, err := loadCABundle("broker.ca_file", c.cfg.CAFile, c.nowFn()); err == nil {
			c.roots.Store(pool)
		} else if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (c *Client) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ClientSessionCache: nil, // No session resumption (ADR-0007 §2).
		RootCAs:            c.roots.Load(),
		ServerName:         c.serverHost,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return c.cert.Load(), nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
				return errors.New("broker server certificate unverified")
			}
			leaf := cs.VerifiedChains[0][0]
			if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
				return errors.New("broker server certificate missing serverAuth EKU")
			}
			if !c.nowFn().Before(leaf.NotAfter) {
				return errors.New("broker server certificate expired")
			}
			return nil
		},
	}
}

func (c *Client) httpClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives:      true,
		TLSClientConfig:        c.tlsConfig(),
		TLSHandshakeTimeout:    defaultClientDialWait,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 8 << 10,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Check performs an offline, non-keep-alive mTLS GET /v1/check against Broker
// (used by `alisa-ha-adapter check`). Zero HA writes are ever performed.
func (c *Client) Check(ctx context.Context) (SnapshotFrame, error) {
	hc := c.httpClient(5 * time.Second)
	if tr, ok := hc.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+"/v1/check", http.NoBody)
	if err != nil {
		return SnapshotFrame{}, ErrBrokerUnavailable
	}
	resp, err := hc.Do(req)
	if err != nil {
		return SnapshotFrame{}, ErrBrokerUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return SnapshotFrame{}, ErrBrokerUnauthorized
	default:
		return SnapshotFrame{}, ErrBrokerUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSnapshotBytes+1))
	if err != nil || len(body) > MaxSnapshotBytes {
		return SnapshotFrame{}, ErrProtocol
	}
	return DecodeSnapshotFrame(body)
}

// StreamStatus reports the current Broker connection and credential state.
func (c *Client) StreamStatus() (connected bool, credential string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connected, c.credential
}

// LiveSnapshot returns the latest confirmed Broker SnapshotFrame (nil if unconfirmed).
func (c *Client) LiveSnapshot() (*SnapshotFrame, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.confirmed || c.latest == nil {
		return nil, false
	}
	return c.latest, true
}

// RestoreApprovals seeds cached thermostat approvals loaded from Adapter storage.
func (c *Client) RestoreApprovals(approvals map[string]thermostat.Approval) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.approvals = maps.Clone(approvals)
	if c.approvals == nil {
		c.approvals = make(map[string]thermostat.Approval)
	}
}

// ClearApprovals clears cached approvals (used on confirmed B28 installation_fp change).
func (c *Client) ClearApprovals() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.approvals = make(map[string]thermostat.Approval)
}

// ThermostatApproval returns the latest validated approval for deviceID.
func (c *Client) ThermostatApproval(deviceID string) (thermostat.Approval, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	a, ok := c.approvals[deviceID]
	return a, ok && a != (thermostat.Approval{})
}

// ReplaceApprovals installs one complete frame after installation reconciliation.
func (c *Client) ReplaceApprovals(frame *SnapshotFrame) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.approvals = make(map[string]thermostat.Approval)
	for _, d := range frame.Devices {
		if d.Thermostat != nil && d.Thermostat.Approval != nil {
			if appr, err := FromWireApproval(d.Thermostat.Approval); err == nil && appr != (thermostat.Approval{}) {
				c.approvals[d.ID] = appr
			}
		}
	}
}

// RunStream maintains the single persistent mTLS /v1/stream subscription to Broker
// with exponential backoff, strict frame validation, and heartbeat activity
// tracking for orphaned-permit retention.
func (c *Client) RunStream(ctx context.Context, onEvent func(StreamEvent)) error {
	backoff := 200 * time.Millisecond
	for ctx.Err() == nil {
		fault := c.runStreamOnce(ctx, onEvent, &backoff)
		c.clearLive(fault == "broker_unauthorized")
		if onEvent != nil {
			onEvent(StreamEvent{Connected: false, Confirmed: false, Fault: fault})
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff = min(backoff*2, 5*time.Second)
	}
	return ctx.Err()
}

func (c *Client) clearLive(unauthorized bool) {
	c.mu.Lock()
	c.connected = false
	c.confirmed = false
	c.latest = nil
	if unauthorized {
		c.credential = "rejected"
	}
	c.mu.Unlock()
}

func (c *Client) runStreamOnce(ctx context.Context, onEvent func(StreamEvent), backoff *time.Duration) string {
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSClientConfig:     c.tlsConfig(),
		TLSHandshakeTimeout: defaultClientDialWait,
	}
	defer tr.CloseIdleConnections()
	dialCtx, cancelDial := context.WithTimeout(ctx, defaultClientDialWait)
	conn, resp, err := websocket.Dial(dialCtx, c.wsOrigin+"/v1/stream", &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	})
	cancelDial()
	status := 0
	if resp != nil {
		status = resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	if err != nil {
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return "broker_unauthorized"
		}
		if status == http.StatusConflict {
			return "broker_stream_conflict"
		}
		if status == http.StatusTooManyRequests {
			return "broker_rate_limited"
		}
		return "broker_unavailable"
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(MaxSnapshotBytes)

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	// Heartbeat loop ensures OnBrokerFrame advances even when HA readings are quiet.
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		ticker := time.NewTicker(c.pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-streamCtx.Done():
				return
			case <-ticker.C:
				pctx, pcancel := context.WithTimeout(streamCtx, c.pongTimeout)
				perr := conn.Ping(pctx)
				pcancel()
				if perr != nil {
					cancelStream()
					return
				}
				c.tracker.OnBrokerFrame(c.nowFn())
			}
		}
	}()
	defer func() {
		cancelStream()
		<-pingDone
	}()

	for {
		mtype, data, rerr := conn.Read(streamCtx)
		if rerr != nil || mtype != websocket.MessageText {
			return "broker_disconnected"
		}
		frame, perr := DecodeSnapshotFrame(data)
		if perr != nil {
			return "broker_invalid_frame"
		}
		*backoff = 200 * time.Millisecond
		c.tracker.OnBrokerFrame(c.nowFn())

		cp := frame
		c.mu.Lock()
		c.connected = true
		c.confirmed = true
		c.credential = "accepted"
		c.latest = &cp
		c.mu.Unlock()
		if onEvent != nil {
			onEvent(StreamEvent{
				Connected: true,
				Confirmed: true,
				Frame:     &cp,
				Fault:     cp.Fault,
			})
		}
	}
}

// CancelActions immediately dispatches {"type":"cancel"} to all matching
// in-flight /v1/actions sockets without blocking under OAuth/store locks.
func (c *Client) CancelActions(generation, access storage.Digest) {
	c.tracker.Cancel(generation, access)
}

// DrainActions cancels matching active /v1/actions sockets and waits up to
// DrainWait (150ms) for Broker's explicit action_result{handed_off} acks.
func (c *Client) DrainActions(ctx context.Context, generation, access storage.Digest) oauth.DrainReport {
	return c.tracker.Drain(ctx, generation, access)
}

// OnBrokerFrameForTest advances orphaned/retained permit clearance timers in tests.
func (c *Client) OnBrokerFrameForTest(now time.Time) {
	c.tracker.OnBrokerFrame(now)
}

func isHATouchingStage(s homeassistant.DispatchStage) bool {
	switch s {
	case homeassistant.StageG0Dial, homeassistant.StageG0Write,
		homeassistant.StagePostDial, homeassistant.StagePostWrite,
		homeassistant.StageGDial, homeassistant.StageGWrite:
		return true
	case homeassistant.StageQueued, homeassistant.StageNoOp:
		return false
	default:
		return false
	}
}

func wireToOutcome(s string) homeassistant.ActionOutcome {
	switch s {
	case OutcomeDone:
		return homeassistant.OutcomeDone
	case OutcomeNotSent:
		return homeassistant.OutcomeNotSent
	case OutcomeRejected:
		return homeassistant.OutcomeRejected
	default:
		return homeassistant.OutcomeUncertain
	}
}

// ExecuteThermostatAction runs one interactive /v1/actions WebSocket handoff
// with Broker, registering HA-touching permits strictly inside authorize's
// oauth.Service.Dispatch callback and preserving early action_id on drops.
func (c *Client) ExecuteThermostatAction(
	ctx context.Context,
	id oauth.Identity,
	authorize homeassistant.Authorize,
	deviceID string,
	installationFP, mappingFP storage.Digest,
	req thermostat.Request,
) homeassistant.ActionResult {
	matches := func() bool {
		snap, confirmed := c.LiveSnapshot()
		return confirmed && snap.InstallationFP == installationFP && mappingFP != (storage.Digest{}) && slices.ContainsFunc(snap.Devices, func(d SnapshotDevice) bool { return d.ID == deviceID && d.MappingFP == mappingFP })
	}
	if !matches() {
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE"}
	}
	budget := time.Duration(MaxActionBudgetMS) * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < budget {
			budget = rem
		}
	}
	budgetMS := int(budget / time.Millisecond)
	if budgetMS < 1 {
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE", Err: context.DeadlineExceeded}
	}
	if budgetMS > MaxActionBudgetMS {
		budgetMS = MaxActionBudgetMS
	}

	var relPtr *bool
	switch string(req.Relative) {
	case "true":
		t := true
		relPtr = &t
	case "false":
		f := false
		relPtr = &f
	}
	startFrame := ActionStart{
		ProtocolVersion: ProtocolVersion,
		Type:            "action_start",
		DeviceID:        deviceID,
		InstallationFP:  installationFP,
		MappingFP:       mappingFP,
		Capability:      req.Capability,
		Instance:        req.Instance,
		Value:           json.Number(strings.TrimSpace(string(req.Value))),
		Relative:        relPtr,
		BudgetMS:        budgetMS,
	}
	startRaw, err := jsonv2.Marshal(startFrame)
	if err != nil {
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "INVALID_VALUE"}
	}

	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSClientConfig:     c.tlsConfig(),
		TLSHandshakeTimeout: min(budget, defaultClientDialWait),
	}
	defer tr.CloseIdleConnections()
	dialCtx, cancelDial := context.WithTimeout(ctx, budget)
	conn, resp, err := websocket.Dial(dialCtx, c.wsOrigin+"/v1/actions", &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	})
	cancelDial()
	status := 0
	if resp != nil {
		status = resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	if err != nil {
		if status == http.StatusTooManyRequests {
			return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_BUSY"}
		}
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE"}
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(MaxActionFrameBytes)

	var writeMu sync.Mutex
	writeText := func(wctx context.Context, raw []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.Write(wctx, websocket.MessageText, raw)
	}

	if err := writeText(ctx, startRaw); err != nil {
		return homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE"}
	}

	budgetEnd := c.nowFn().Add(time.Duration(budgetMS) * time.Millisecond)
	baseCtx := context.WithoutCancel(ctx)
	var cancelOnce sync.Once
	sendCancel := func() {
		cancelOnce.Do(func() {
			wctx, wcancel := context.WithTimeout(baseCtx, defaultCancelAckWait)
			_ = writeText(wctx, []byte(`{"type":"cancel"}`))
			wcancel()
		})
	}
	act := c.tracker.register(id.Generation, id.AccessDigest(), budgetEnd, sendCancel)
	resolved := false
	defer func() {
		if !resolved {
			c.tracker.orphan(act, c.nowFn())
		}
	}()

	// Propagate caller ctx cancellation as an explicit wire cancel frame while
	// keeping the read side open briefly for Broker's action_result ack.
	stopWatch := context.AfterFunc(ctx, sendCancel)
	defer stopWatch()

	readCtx, cancelRead := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(budgetMS)*time.Millisecond+500*time.Millisecond)
	defer cancelRead()

	var (
		lastSeq         uint32
		localStorageErr bool
		localDenied     bool
	)

	unresolved := func() homeassistant.ActionResult {
		act.mu.Lock()
		defer act.mu.Unlock()
		res := homeassistant.ActionResult{Outcome: homeassistant.OutcomeNotSent, Code: "DEVICE_UNREACHABLE"}
		if act.hasHAPermit {
			res.Outcome = homeassistant.OutcomeUncertain
			res.HandedOff = act.postWriteGranted
		}
		if localStorageErr {
			res.Err = storage.ErrInvalid
		} else if localDenied && !act.hasHAPermit {
			res.Err = oauth.ErrDenied
		}
		return res
	}
	for {
		mtype, data, rerr := conn.Read(readCtx)
		if rerr != nil || mtype != websocket.MessageText {
			return unresolved()
		}
		sf, perr := DecodeServerActionFrame(data)
		if perr != nil {
			sendCancel()
			return unresolved()
		}
		if sf.Result != nil {
			r := sf.Result
			if !act.bindActionID(r.ActionID) || (lastSeq != 0 && (r.InstallationFP != installationFP || r.MappingFP != mappingFP)) {
				sendCancel()
				return unresolved()
			}
			resolved = true
			c.tracker.resolve(act, r.ActionID, r.HandedOff, c.nowFn())
			var appr thermostat.Approval
			if r.Approval != nil {
				if parsed, aerr := FromWireApproval(r.Approval); aerr == nil && parsed != (thermostat.Approval{}) {
					// Only reconciled stream frames may change cached approvals.
					appr = parsed
				}
			}
			res := homeassistant.ActionResult{
				Outcome:   wireToOutcome(r.Outcome),
				HandedOff: r.HandedOff,
				Code:      r.Code,
				Target:    r.Target,
				Approval:  appr,
			}
			switch {
			case r.ErrKind == ErrKindAdapterStorageInvalid || localStorageErr:
				res.Err = storage.ErrInvalid
			case r.ErrKind == ErrKindBrokerStorageInvalid:
				// Degrade Broker availability without bricking Adapter's healthy store.
				res.Outcome = homeassistant.OutcomeUncertain
				res.Code = "DEVICE_UNREACHABLE"
			case r.ErrKind == ErrKindDenied || (localDenied && !r.HandedOff && res.Outcome == homeassistant.OutcomeNotSent):
				res.Err = oauth.ErrDenied
			}
			if res.Outcome != homeassistant.OutcomeDone && res.Code == "" && res.Err == nil {
				res.Code = "DEVICE_UNREACHABLE"
			}
			return res
		}

		// The decoder enforces the TTL ceiling. Pin the ID from the first permit.
		p := sf.Permit
		if p.Seq <= lastSeq || !act.bindActionID(p.ActionID) {
			sendCancel()
			return unresolved()
		}
		lastSeq = p.Seq

		permit := func() error {
			if !matches() {
				return thermostat.ErrUnavailable
			}
			if isHATouchingStage(p.Stage) {
				c.tracker.recordPermit(act, p.ActionID, p.Stage == homeassistant.StagePostWrite, time.Duration(p.TTLMS)*time.Millisecond)
			}
			return nil
		}
		var authErr error
		if authorize != nil {
			authErr = authorize(ctx, permit)
		} else {
			authErr = permit()
		}

		rep := PermitReply{Type: "permit_reply", Seq: p.Seq}
		switch {
		case authErr == nil:
			rep.Allow = true
		case errors.Is(authErr, storage.ErrInvalid):
			localStorageErr = true
			rep.Allow = false
			rep.Reason = PermitReasonAdapterStorageInvalid
		default:
			if errors.Is(authErr, oauth.ErrDenied) {
				localDenied = true
			}
			rep.Allow = false
			rep.Reason = PermitReasonDenied
		}
		rawRep, merr := jsonv2.Marshal(rep)
		if merr != nil {
			sendCancel()
			return unresolved()
		}
		wctx, wcancel := context.WithTimeout(readCtx, time.Duration(p.TTLMS)*time.Millisecond)
		werr := writeText(wctx, rawRep)
		wcancel()
		if werr != nil {
			sendCancel()
		}
	}
}

// --- Permit, orphan, and /revoke counter tracker (ADR-0007 §5.3) ---

type activeAction struct {
	generation    storage.Digest
	access        storage.Digest
	budgetExpires time.Time
	sendCancel    func()
	done          chan struct{}
	doneOnce      sync.Once

	mu               sync.Mutex
	actionID         string
	hasHAPermit      bool
	postWriteGranted bool
	permitTTL        time.Duration
}

func (a *activeAction) bindActionID(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.actionID == "" {
		a.actionID = id
	}
	return a.actionID == id
}

func (a *activeAction) finish() {
	a.doneOnce.Do(func() { close(a.done) })
}

func (a *activeAction) matches(gen, access storage.Digest) bool {
	if gen != (storage.Digest{}) && a.generation != gen {
		return false
	}
	if access != (storage.Digest{}) && a.access != access {
		return false
	}
	return true
}

type retainedPermit struct {
	generation    storage.Digest
	access        storage.Digest
	actionID      string
	handedOff     bool // true => handed_off_in_flight; false => uncertain_in_flight
	budgetExpires time.Time
	permitTTL     time.Duration
	clearAt       time.Time // set to now+permitTTL on first Broker frame AFTER budgetExpires
}

func (r *retainedPermit) matches(gen, access storage.Digest) bool {
	if gen != (storage.Digest{}) && r.generation != gen {
		return false
	}
	if access != (storage.Digest{}) && r.access != access {
		return false
	}
	return true
}

type permitTracker struct {
	nowFn     func() time.Time
	drainWait time.Duration

	mu       sync.Mutex
	active   map[*activeAction]struct{}
	retained []*retainedPermit
}

func newPermitTracker(nowFn func() time.Time, drainWait time.Duration) *permitTracker {
	return &permitTracker{
		nowFn:     nowFn,
		drainWait: drainWait,
		active:    make(map[*activeAction]struct{}),
	}
}

func (t *permitTracker) register(gen, access storage.Digest, budgetExpires time.Time, sendCancel func()) *activeAction {
	a := &activeAction{
		generation:    gen,
		access:        access,
		budgetExpires: budgetExpires,
		sendCancel:    sendCancel,
		done:          make(chan struct{}),
		permitTTL:     DefaultPermitTTL,
	}
	t.mu.Lock()
	t.active[a] = struct{}{}
	t.mu.Unlock()
	return a
}

func (t *permitTracker) recordPermit(a *activeAction, actionID string, isPostWrite bool, ttl time.Duration) {
	a.mu.Lock()
	if a.actionID == "" {
		a.actionID = actionID
	}
	a.hasHAPermit = true
	if isPostWrite {
		a.postWriteGranted = true
	}
	if ttl > a.permitTTL {
		a.permitTTL = ttl
	}
	a.mu.Unlock()
}

func (t *permitTracker) resolve(a *activeAction, actionID string, handedOff bool, now time.Time) {
	a.mu.Lock()
	if actionID == "" {
		actionID = a.actionID
	}
	ttl := a.permitTTL
	a.mu.Unlock()

	t.mu.Lock()
	delete(t.active, a)
	// Clear any matching earlier orphaned entry for this action_id.
	t.retained = slices.DeleteFunc(t.retained, func(r *retainedPermit) bool {
		return actionID != "" && r.actionID == actionID && !r.handedOff
	})
	if handedOff {
		t.retained = append(t.retained, &retainedPermit{
			generation:    a.generation,
			access:        a.access,
			actionID:      actionID,
			handedOff:     true,
			budgetExpires: a.budgetExpires,
			permitTTL:     ttl,
		})
	}
	t.pruneLocked(now)
	t.mu.Unlock()
	a.finish()
}

func (t *permitTracker) orphan(a *activeAction, now time.Time) {
	a.mu.Lock()
	hasHA := a.hasHAPermit
	actionID := a.actionID
	ttl := a.permitTTL
	a.mu.Unlock()

	t.mu.Lock()
	delete(t.active, a)
	if hasHA {
		t.retained = append(t.retained, &retainedPermit{
			generation:    a.generation,
			access:        a.access,
			actionID:      actionID,
			handedOff:     false,
			budgetExpires: a.budgetExpires,
			permitTTL:     ttl,
		})
	}
	t.pruneLocked(now)
	t.mu.Unlock()
	a.finish()
}

// OnBrokerFrame implements ADR-0007 §5.3 item 4: an orphaned permit or /revoke
// count is cleared permitTTL after the first Broker frame (snapshot or heartbeat)
// received once the action budget has expired.
func (t *permitTracker) OnBrokerFrame(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range t.retained {
		if r.clearAt.IsZero() && !now.Before(r.budgetExpires) {
			r.clearAt = now.Add(r.permitTTL)
		}
	}
	t.pruneLocked(now)
}

func (t *permitTracker) pruneLocked(now time.Time) {
	t.retained = slices.DeleteFunc(t.retained, func(r *retainedPermit) bool {
		return !r.clearAt.IsZero() && !now.Before(r.clearAt)
	})
}

func (t *permitTracker) Cancel(gen, access storage.Digest) {
	t.mu.Lock()
	var fns []func()
	for a := range t.active {
		if a.matches(gen, access) && a.sendCancel != nil {
			fns = append(fns, a.sendCancel)
		}
	}
	t.mu.Unlock()
	for _, fn := range fns {
		go fn()
	}
}

func (t *permitTracker) Drain(ctx context.Context, gen, access storage.Digest) oauth.DrainReport {
	t.mu.Lock()
	var waiters []*activeAction
	for a := range t.active {
		if !a.matches(gen, access) {
			continue
		}
		if a.sendCancel != nil {
			go a.sendCancel()
		}
		a.mu.Lock()
		hasHA := a.hasHAPermit
		a.mu.Unlock()
		if hasHA {
			waiters = append(waiters, a)
		}
	}
	t.mu.Unlock()

	if len(waiters) > 0 {
		waitCtx, cancel := context.WithTimeout(ctx, t.drainWait)
		for _, a := range waiters {
			select {
			case <-a.done:
			case <-waitCtx.Done():
			}
		}
		cancel()
	}

	now := t.nowFn()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)

	var rep oauth.DrainReport
	seenID := make(map[string]bool)
	addID := func(id string) {
		if id != "" && !seenID[id] {
			seenID[id] = true
			rep.ActionIDs = append(rep.ActionIDs, id)
		}
	}
	// Count any retained handed-off or uncertain permits matching scope.
	for _, r := range t.retained {
		if !r.matches(gen, access) {
			continue
		}
		if r.handedOff {
			rep.HandedOff++
		} else {
			rep.Uncertain++
		}
		addID(r.actionID)
	}
	// Count any still-active HA-permitted actions that did not finish within DrainWait.
	for a := range t.active {
		if !a.matches(gen, access) {
			continue
		}
		a.mu.Lock()
		hasHA := a.hasHAPermit
		aid := a.actionID
		a.mu.Unlock()
		if hasHA {
			rep.Uncertain++
			addID(aid)
		}
	}
	return rep
}

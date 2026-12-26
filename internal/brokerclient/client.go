//go:build unix

// Package brokerclient implements the DMZ Adapter's mTLS 1.3 client to
// alisa-ha-broker (ADR-0007 §2, §5). Keeping this client separate from
// internal/broker ensures the DMZ Adapter binary never compiles or links the
// Broker server, TrustManager, or Broker storage engine.
package brokerclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/miron4dev/alisa-ha-adapter/internal/brokerproto"
	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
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
	Frame     *brokerproto.SnapshotFrame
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
	latest     *brokerproto.SnapshotFrame
	approvals  map[string]thermostat.Approval

	tracker *permitTracker
}

// New builds a validated TLS 1.3 mTLS Broker client.
func New(cfg config.Broker, opts ClientOptions) (*Client, error) {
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
		if pool, err := c.cfg.LoadRoots(c.nowFn()); err == nil {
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
func (c *Client) Check(ctx context.Context) (brokerproto.SnapshotFrame, error) {
	hc := c.httpClient(5 * time.Second)
	if tr, ok := hc.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+"/v1/check", http.NoBody)
	if err != nil {
		return brokerproto.SnapshotFrame{}, ErrBrokerUnavailable
	}
	resp, err := hc.Do(req)
	if err != nil {
		return brokerproto.SnapshotFrame{}, ErrBrokerUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return brokerproto.SnapshotFrame{}, ErrBrokerUnauthorized
	default:
		return brokerproto.SnapshotFrame{}, ErrBrokerUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, brokerproto.MaxSnapshotBytes+1))
	if err != nil || len(body) > brokerproto.MaxSnapshotBytes {
		return brokerproto.SnapshotFrame{}, brokerproto.ErrProtocol
	}
	return brokerproto.DecodeSnapshotFrame(body)
}

// StreamStatus reports the current Broker connection and credential state.
func (c *Client) StreamStatus() (connected bool, credential string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connected, c.credential
}

// LiveSnapshot returns the latest confirmed Broker SnapshotFrame (nil if unconfirmed).
func (c *Client) LiveSnapshot() (*brokerproto.SnapshotFrame, bool) {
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
func (c *Client) ReplaceApprovals(frame *brokerproto.SnapshotFrame) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.approvals = make(map[string]thermostat.Approval)
	for _, d := range frame.Devices {
		if d.Thermostat != nil && d.Thermostat.Approval != nil {
			if appr, err := brokerproto.FromWireApproval(d.Thermostat.Approval); err == nil && appr != (thermostat.Approval{}) {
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
	conn.SetReadLimit(brokerproto.MaxSnapshotBytes)

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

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
		frame, perr := brokerproto.DecodeSnapshotFrame(data)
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

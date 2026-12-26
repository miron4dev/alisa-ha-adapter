package homeassistant

import (
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/device"
	"github.com/miron4dev/alisa-ha-adapter/internal/device/thermostat"
)

const (
	maxResponse = 1 << 20
	maxDuration = 1500 * time.Millisecond
)

// Never wrap transport or decoder errors. They may include private URLs,
// redirect locations, headers or response data.
var (
	ErrConfig       = errors.New("invalid HA client configuration")
	ErrDenied       = errors.New("operation outside HA bindings")
	ErrUnauthorized = errors.New("HA authentication failed")
	ErrForbidden    = errors.New("HA permission denied")
	ErrMissing      = errors.New("HA entity missing")
	ErrRedirect     = errors.New("HA redirect refused")
	ErrStatus       = errors.New("unexpected HA status")
	ErrTLS          = errors.New("HA certificate verification failed")
	ErrTransport    = errors.New("HA communication failed")
	ErrTooLarge     = errors.New("HA response too large")
	ErrResponse     = errors.New("invalid HA response")
)

// WithBudget starts the shared deadline for a batch, including any readback.
// Callers pass the same context to every operation in that batch.
func WithBudget(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, maxDuration)
}

type credentialState struct {
	done chan struct{}
	once sync.Once
}

// Client is bound to one configuration revision and safe for concurrent use.
type Client struct {
	origin          string
	token           config.Secret
	http            *http.Client // Fresh TLS connection per REST call (no idle leak or silent GET retry).
	registry        *device.Registry
	stream          *stream
	actionSlots     chan struct{}
	actionTransport func(*actionGuard, *http.Request) http.RoundTripper

	// Both transports share one immutable credential. Closing done marks a
	// permanent authentication failure and interrupts an active subscription.
	rejected *credentialState
}

// String redacts client internals including the HA token.
func (Client) String() string { return "[redacted]" }

// GoString redacts client internals including the HA token.
func (Client) GoString() string { return "[redacted]" }

// LogValue redacts client internals for structured logging.
func (Client) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func (c *Client) isRejected() bool {
	select {
	case <-c.rejected.done:
		return true
	default:
		return false
	}
}

func (c *Client) reject() {
	c.rejected.once.Do(func() { close(c.rejected.done) })
}

// New uses only the HA credentials and trust roots loaded by config.Load.
func New(ha config.HomeAssistant, registry *device.Registry) (*Client, error) {
	origin, err := ha.Origin()
	if err != nil || ha.Token == "" || strings.ContainsFunc(string(ha.Token), unicode.IsControl) ||
		(ha.CAFile != "" && ha.Roots == nil) || registry == nil {
		return nil, ErrConfig
	}
	ids := registry.Subscription()
	if len(ids) == 0 {
		return nil, ErrConfig
	}
	for _, id := range ids {
		if !config.ValidEntityID(id) {
			return nil, ErrConfig
		}
	}
	roots := ha.Roots
	if roots != nil {
		roots = roots.Clone()
	}
	// A dial can finish after its initiating request is canceled.
	// Bound that work independently of the caller's shorter deadline.
	// Keep-alives stay disabled on REST calls so net/http neither logs
	// unsolicited trailing bytes to stdlog nor silently retries confirming GETs
	// on TCP reset (which would violate the 1-GET confirmation budget).
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: maxDuration}).DialContext,
		TLSHandshakeTimeout:    maxDuration,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true,
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	thermostats := make(map[string]*thermostatState)
	for _, d := range registry.Devices() {
		if entity, limits, ok := d.Thermostat(); ok {
			thermostats[entity] = newThermostatState(limits)
		}
	}
	return &Client{
		actionSlots: make(chan struct{}, 8),
		origin:      origin, token: ha.Token, http: client, registry: registry,
		actionTransport: func(g *actionGuard, r *http.Request) http.RoundTripper { return g.transport(transport, r) },
		stream:          &stream{thermostats: thermostats}, rejected: &credentialState{done: make(chan struct{})},
	}, nil
}

func statusError(method string, code int) error {
	switch {
	case code == http.StatusOK:
		return nil
	case code == http.StatusUnauthorized:
		return ErrUnauthorized
	case code == http.StatusForbidden:
		return ErrForbidden
	case code == http.StatusNotFound && method == http.MethodGet:
		return ErrMissing
	case code >= 300 && code < 400:
		return ErrRedirect
	default:
		return ErrStatus
	}
}

// requestJSON uses the caller's bounded context. Once a complete response
// has arrived, decode it even if cancellation races with EOF or decoding.
// The caller decides whether that evidence can authorize success.
func (c *Client) requestJSON(ctx context.Context, method, path string, body io.Reader, dst any, guard *actionGuard) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.isRejected() {
		return ErrUnauthorized
	}
	if method == http.MethodPost && guard == nil {
		return ErrDenied
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+path, body)
	if err != nil {
		return ErrConfig
	}
	req.Header.Set("Authorization", "Bearer "+string(c.token))
	client := c.http
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		// A service body must never be rewindable, even on a stale connection.
		req.GetBody = nil
	}
	if guard != nil {
		client = &http.Client{
			Transport:     c.actionTransport(guard, req),
			CheckRedirect: c.http.CheckRedirect,
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		if guard != nil {
			if refusal := guard.refusal.Load(); refusal != nil {
				err = *refusal
			}
			if failure := authorizationFailure(err); failure != nil {
				return failure
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrDenied) {
			return ErrDenied
		}
		if errors.Is(err, ErrUnauthorized) {
			return ErrUnauthorized
		}
		if errors.Is(err, thermostat.ErrUnavailable) {
			return thermostat.ErrUnavailable
		}
		if errors.Is(err, thermostat.ErrUnconfirmed) {
			return thermostat.ErrUnconfirmed
		}
		if errors.Is(err, thermostat.ErrMetadata) {
			return thermostat.ErrMetadata
		}
		if errors.Is(err, thermostat.ErrApproval) {
			return thermostat.ErrApproval
		}
		if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
			return ErrTLS
		}
		return ErrTransport
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized {
		c.reject()
	}
	if method == http.MethodPost {
		// Only explicit auth, permission or endpoint refusals prove HA
		// rejected the call before applying it. Redirects and 5xx are uncertain.
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			guard.rejected = true
		}
	}
	if err := statusError(method, resp.StatusCode); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		return ErrTransport
	case len(data) > maxResponse:
		return ErrTooLarge
	}
	if err := json.Unmarshal(data, dst); err != nil {
		// A canceled response can end in EOF with only a JSON prefix.
		// Always decode first so complete evidence can still narrow limits.
		if errors.Is(err, io.ErrUnexpectedEOF) && ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrResponse
	}
	return nil
}

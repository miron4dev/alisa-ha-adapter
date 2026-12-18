// Package homeassistant provides scoped access to the configured HA origin.
package homeassistant

import (
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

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

// Client is bound to one configuration revision and safe for concurrent use.
type Client struct {
	origin   string
	token    config.Secret
	http     *http.Client
	registry *device.Registry
	stream   *stream

	// Both transports share one immutable credential. Cancellation is a
	// permanent rejection and interrupts an active subscription or retry.
	credential context.Context
	reject     context.CancelFunc
}

func (Client) String() string   { return "[redacted]" }
func (Client) GoString() string { return "[redacted]" }

// New uses only the HA credentials and trust roots loaded by config.Load.
func New(ha config.HomeAssistant, registry *device.Registry) (*Client, error) {
	origin, err := ha.Origin()
	if err != nil || ha.Token == "" || (ha.CAFile != "" && ha.Roots == nil) || registry == nil {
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
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: maxDuration}).DialContext,
		TLSHandshakeTimeout:    maxDuration,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		MaxResponseHeaderBytes: 32 << 10,
		// On idle connections net/http logs unsolicited bytes verbatim
		// through the standard logger, bypassing our error redaction.
		DisableKeepAlives: true,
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
	credential, reject := context.WithCancel(context.Background())
	return &Client{
		origin: origin, token: ha.Token, http: client, registry: registry,
		stream: &stream{thermostats: thermostats}, credential: credential, reject: reject,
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

func (c *Client) request(ctx context.Context, method, path string, body io.Reader, dst any, guard *writeGuard) error {
	ctx, cancel := WithBudget(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.credential.Err() != nil {
		return ErrUnauthorized
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+path, body)
	if err != nil {
		return ErrConfig
	}
	req.Header.Set("Authorization", "Bearer "+string(c.token))
	client := *c.http
	if method == http.MethodPost {
		base, ok := client.Transport.(*http.Transport)
		if !ok || guard == nil {
			return ErrDenied
		}
		if !c.Current(guard.basis, guard.entity) {
			return thermostat.ErrUnavailable
		}
		client.Transport = guard.transport(base, req)
		req.Header.Set("Content-Type", "application/json")
		// A service body must never be rewindable, even on a stale connection.
		req.GetBody = nil
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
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
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		c.reject()
	}
	if guard != nil {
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
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		return ErrTransport
	case len(data) > maxResponse:
		return ErrTooLarge
	case json.Unmarshal(data, dst) != nil:
		return ErrResponse
	}
	return ctx.Err()
}

package homeassistant

import (
	"context"
	"crypto/tls"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

const messageTimeout = 3 * time.Second

var (
	ErrSubscription   = errors.New("HA subscription refused")
	ErrMessageTimeout = errors.New("HA message completion timed out")
)

// A dropped transport is never a successful WebSocket message boundary.
// With coder/websocket a bare EOF while waiting for a continuation can
// otherwise terminate Read successfully, even after a valid JSON prefix.
type upgradedBody struct{ io.ReadWriteCloser }

func (b upgradedBody) Read(p []byte) (int, error) {
	n, err := b.ReadWriteCloser.Read(p)
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

type upgradeTransport struct{ http.RoundTripper }

func (t upgradeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(req)
	if err == nil && resp.StatusCode == http.StatusSwitchingProtocols {
		if rw, ok := resp.Body.(io.ReadWriteCloser); ok {
			resp.Body = upgradedBody{rw}
		}
	}
	return resp, err
}

func (c *Client) dial(ctx context.Context) (*websocket.Conn, error) {
	client := *c.http
	client.Transport = upgradeTransport{client.Transport}
	conn, resp, err := websocket.Dial(ctx, c.origin+"/api/websocket", &websocket.DialOptions{HTTPClient: &client}) //nolint:bodyclose // Closed below on non-101 failure; owned by conn on success.
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		// Dial may spend the remaining setup budget reading the error
		// body after HA has already rejected the credential.
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return nil, ErrUnauthorized
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			if fault := statusError(http.MethodGet, resp.StatusCode); fault != nil {
				return nil, fault
			}
			return nil, ErrStatus
		}
		if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
			return nil, ErrTLS
		}
		return nil, ErrTransport
	}
	conn.SetReadLimit(maxResponse)
	return conn, nil
}

type message struct {
	Type    string          `json:"type"`
	ID      int64           `json:"id"`
	Success *bool           `json:"success"`
	Event   json.RawMessage `json:"event"`
}

func receive(ctx context.Context, conn *websocket.Conn) (message, error) {
	var msg message
	// Reader waits for the first data frame. Idle connections may keep
	// answering heartbeats indefinitely. Once a message starts, pongs and
	// continuation frames must never extend its completion deadline.
	readCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	kind, reader, err := conn.Reader(readCtx)
	var data []byte
	if err == nil {
		timer := time.AfterFunc(messageTimeout, func() { cancel(ErrMessageTimeout) })
		data, err = io.ReadAll(reader)
		if !timer.Stop() {
			// Closing the timed-out reader can also fail an in-flight ping.
			// Preserve whichever cancellation reached the reader first.
			cancel(ErrMessageTimeout)
			return msg, context.Cause(readCtx)
		}
	}
	switch {
	case ctx.Err() != nil:
		return msg, context.Cause(ctx)
	case errors.Is(err, websocket.ErrMessageTooBig):
		return msg, ErrTooLarge
	case err != nil:
		return msg, ErrTransport
	case kind != websocket.MessageText || jsonv2.Unmarshal(data, &msg) != nil:
		return msg, ErrResponse
	case msg.Type == "auth_invalid":
		return msg, ErrUnauthorized
	}
	return msg, nil
}

func (c *Client) subscribe(ctx context.Context, conn *websocket.Conn, id int64) (json.RawMessage, error) {
	ids := c.registry.Subscription()
	if id <= 0 || len(ids) == 0 {
		return nil, ErrConfig
	}
	for _, expected := range []string{"auth_required", "auth_ok"} {
		msg, err := receive(ctx, conn)
		if err != nil {
			return nil, err
		}
		if msg.Type != expected {
			return nil, ErrResponse
		}
		if expected == "auth_required" {
			if c.isRejected() {
				return nil, ErrUnauthorized
			}
			auth := map[string]string{"type": "auth", "access_token": string(c.token)}
			if wsjson.Write(ctx, conn, auth) != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return nil, ErrTransport
			}
		}
	}
	c.stream.authenticated.Store(true)
	sub := map[string]any{"id": id, "type": "subscribe_entities", "entity_ids": ids}
	if wsjson.Write(ctx, conn, sub) != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrTransport
	}
	// Gate publication on both messages, even if the event arrives first.
	var event json.RawMessage
	acknowledged := false
	for !acknowledged || event == nil {
		msg, err := receive(ctx, conn)
		if err != nil {
			return nil, err
		}
		if msg.ID != id {
			return nil, ErrResponse
		}
		switch {
		case msg.Type == "result" && !acknowledged && msg.Success != nil:
			if !*msg.Success {
				return nil, ErrSubscription
			}
			acknowledged = true
		case msg.Type == "event" && event == nil && msg.Event != nil:
			event = msg.Event
		default:
			return nil, ErrResponse
		}
	}
	return event, nil
}

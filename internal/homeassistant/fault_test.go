package homeassistant

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
)

func checkBoth(t *testing.T, c *Client, read, write error) {
	t.Helper()
	if _, err := c.Read(t.Context(), heater); !errors.Is(err, read) {
		t.Errorf("read: %v, want %v", err, read)
	}
	p, basis := planned(t, c)
	if _, err := c.setTemperature(t.Context(), "heater", p, basis, allowWrite, nil); !errors.Is(err, write) {
		t.Errorf("write: %v, want %v", err, write)
	}
}

func checkUpgradeFailure(t *testing.T, c *Client, want error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := c.dial(ctx)
	if conn != nil {
		conn.CloseNow()
		t.Fatal("unexpected upgrade")
	}
	if !errors.Is(err, want) {
		t.Fatalf("upgrade: %v, want %v", err, want)
	}
}

func TestFaults(t *testing.T) {
	for _, tc := range []struct {
		code        int
		read, write error
	}{
		{401, ErrUnauthorized, ErrUnauthorized},
		{403, ErrForbidden, ErrForbidden},
		{404, ErrMissing, ErrStatus},
		{500, ErrStatus, ErrStatus},
		{503, ErrStatus, ErrStatus},
		{204, ErrStatus, ErrStatus},
		{304, ErrRedirect, ErrRedirect},
		{200, ErrResponse, ErrResponse},
		{0, ErrTransport, ErrTransport},
	} {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				io.Copy(io.Discard, r.Body)
				if tc.code == 0 {
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(tc.code)
				io.WriteString(w, "private-upstream-marker")
			})
			checkBoth(t, c, tc.read, tc.write)
			want := int32(2)
			if tc.code == http.StatusUnauthorized {
				want = 1
			} // GET permanently rejected this credential.
			if calls.Load() != want {
				t.Errorf("got %d requests, want %d", calls.Load(), want)
			}
		})
	}
}

func TestRedirects(t *testing.T) {
	var destinations atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { destinations.Add(1) }))
	defer other.Close()
	for _, code := range []int{301, 302, 303, 307, 308} {
		for name, location := range map[string]string{
			"same":      "/private-marker",
			"other":     other.URL + "/private-marker",
			"subdomain": "https://sub.example.com/private-marker",
		} {
			t.Run(fmt.Sprintf("%d/%s", code, name), func(t *testing.T) {
				var calls atomic.Int32
				c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/private-marker" {
						destinations.Add(1)
						return
					}
					calls.Add(1)
					w.Header().Set("Location", location)
					w.WriteHeader(code)
				})
				// The httptest CA covers example.com and *.example.com.
				// Route both names to the same loopback listener without DNS.
				addr := strings.TrimPrefix(c.origin, "https://")
				c.origin = "https://example.com:443"
				dial := func(ctx context.Context, network, target string) (net.Conn, error) {
					if target == "example.com:443" || target == "sub.example.com:443" {
						target = addr
					}
					return new(net.Dialer).DialContext(ctx, network, target)
				}
				c.http.Transport.(*http.Transport).DialContext = dial
				checkBoth(t, c, ErrRedirect, ErrRedirect)
				checkUpgradeFailure(t, c, ErrRedirect)
				if calls.Load() != 3 || destinations.Load() != 0 {
					t.Errorf("%d initial requests and %d redirected", calls.Load(), destinations.Load())
				}
			})
		}
	}
}

func TestCanceledBeforeDispatch(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("canceled call reached HA") })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Read(ctx, sensor); !errors.Is(err, context.Canceled) {
		t.Errorf("read: %v", err)
	}
	p, basis := planned(t, c)
	if _, err := c.setTemperature(ctx, "heater", p, basis, allowWrite, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("write: %v", err)
	}
}

func TestBudget(t *testing.T) {
	start := time.Now()
	ctx, cancel := WithBudget(t.Context())
	defer cancel()
	if end, ok := ctx.Deadline(); !ok || end.Before(start.Add(1500*time.Millisecond)) || end.After(time.Now().Add(1500*time.Millisecond)) {
		t.Fatal("expected 1.5 second HA budget")
	}
}

func TestScopedTrust(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, `{"entity_id":"sensor.room","state":"20","attributes":{}}`)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	newClient := func(url string, pool *x509.CertPool) *Client {
		t.Helper()
		c, err := New(config.HomeAssistant{URL: url, Token: token, Roots: pool}, bindings(t))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	trusted := newClient(server.URL, roots)
	if _, err := trusted.Read(t.Context(), sensor); err != nil {
		t.Fatal(err)
	}
	untrusted := newClient(server.URL, nil)
	checkBoth(t, untrusted, ErrTLS, ErrTLS)
	checkUpgradeFailure(t, untrusted, ErrTLS)
	mismatch := newClient("https://mismatch.invalid", roots)
	mismatch.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
	}
	checkBoth(t, mismatch, ErrTLS, ErrTLS)
	checkUpgradeFailure(t, mismatch, ErrTLS)
	// Ordinary HTTPS clients must still reject this server.
	client := http.Client{Transport: &http.Transport{}, Timeout: time.Second}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		t.Error("private HA trust escaped")
	}
	if calls.Load() != 1 {
		t.Errorf("%d requests reached HA", calls.Load())
	}
}

func TestInFlightCancellation(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		t.Run(fmt.Sprintf("deadline=%t", timeout), func(t *testing.T) {
			arrived := make(chan struct{}, 1)
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) != 1 {
					t.Error("service retried")
					return
				}
				io.Copy(io.Discard, r.Body)
				io.WriteString(w, "[")
				w.(http.Flusher).Flush()
				arrived <- struct{}{}
				select {
				case <-r.Context().Done():
				case <-time.After(3 * time.Second):
					t.Error("connection stayed open")
				}
			})
			plan, basis := planned(t, c)
			parent, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			ctx, stop := WithBudget(parent)
			defer stop()
			want := context.DeadlineExceeded
			if !timeout {
				want = context.Canceled
				go func() {
					select {
					case <-arrived:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			start := time.Now()
			_, err := c.setTemperature(ctx, "heater", plan, basis, allowWrite, nil)
			if !errors.Is(err, want) || time.Since(start) > time.Second {
				t.Fatalf("write: %v after %v", err, time.Since(start))
			}
			if _, err := c.Read(ctx, heater); !errors.Is(err, want) || calls.Load() != 1 {
				t.Fatalf("readback: %v, %d calls", err, calls.Load())
			}
		})
	}
}

func TestTruncatedServiceResponse(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			io.WriteString(w, `{"entity_id":"climate.heater","state":"heat","attributes":{}}`)
			return
		}
		calls.Add(1)
		// Even a complete JSON value is inconclusive if the connection
		// closed before the advertised response length.
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, "[]")
	})
	if _, err := c.Read(t.Context(), heater); err != nil {
		t.Fatal(err)
	}
	p, basis := planned(t, c)
	if _, err := c.setTemperature(t.Context(), "heater", p, basis, allowWrite, nil); !errors.Is(err, ErrTransport) || calls.Load() != 1 {
		t.Fatalf("write: %v, %d calls", err, calls.Load())
	}
}

func TestUnsolicitedResponseBytesStayOutOfLogs(t *testing.T) {
	// net/http uses the standard logger for idle connection diagnostics.
	// Keep this test serial and restore the writer before inspecting it.
	const marker = "synthetic-private-upstream-marker"
	var logs strings.Builder
	previous := log.Writer()
	log.SetOutput(&logs)
	defer func() {
		log.SetOutput(previous)
		if strings.Contains(logs.String(), marker) {
			t.Error("standard logger exposed bytes after the HA response")
		}
	}()

	closed := make(chan struct{})
	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		defer close(closed)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Error(err)
			return
		}
		const body = `{"entity_id":"sensor.room","state":"20","attributes":{}}`
		if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s%s", len(body), body, marker); err != nil {
			t.Error(err)
			return
		}
		// Wait for the transport to finish processing the extra bytes.
		// The response body can reach the caller before the read loop exits.
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("expected client to close the connection, got %v", err)
		}
	})
	if _, err := c.Read(t.Context(), sensor); err != nil {
		t.Fatal(err)
	}
	<-closed
}

package yandex

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
	"github.com/miron4dev/alisa-ha-adapter/internal/peeraddr"
)

func install(t *testing.T, files config.TLS, serial int64, expiry time.Time) *x509.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     expiry,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		path, kind string
		data       []byte
	}{{files.CertFile, "CERTIFICATE", der}, {files.KeyFile, "PRIVATE KEY", pk}} {
		if err := os.WriteFile(item.path, pem.EncodeToMemory(&pem.Block{Type: item.kind, Bytes: item.data}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

type fixture struct {
	server *Server
	addr   string
	client *tls.Config
	files  config.TLS
}

func startServer(t *testing.T, next http.Handler, logs io.Writer) fixture {
	t.Helper()
	dir := t.TempDir()
	files := config.TLS{CertFile: filepath.Join(dir, "private-marker.crt"), KeyFile: filepath.Join(dir, "private-marker.key")}
	roots := x509.NewCertPool()
	roots.AddCert(install(t, files, 1, time.Now().Add(time.Hour)))
	var err error
	files.Certificate, err = files.LoadCertificate()
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(&config.Config{Listen: ":8443", TLS: files}, next, slog.New(slog.NewJSONHandler(logs, nil)))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Shutdown(ctx); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	return fixture{s, listener.Addr().String(), &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, files}
}

func TestTLSRotation(t *testing.T) {
	var logs bytes.Buffer
	f := startServer(t, rejectHandler(t), &logs)
	s := f.server.http
	if s.Addr != ":8443" || s.ReadHeaderTimeout != 2*time.Second ||
		s.ReadTimeout != 3*time.Second || s.WriteTimeout != 3*time.Second || s.IdleTimeout != 15*time.Second ||
		s.MaxHeaderBytes != 16384 || s.MaxHeaderValueCount != 64 {
		t.Error("wrong public limits")
	}
	old := f.client.Clone()
	old.MinVersion = tls.VersionTLS11
	old.MaxVersion = tls.VersionTLS11
	if c, err := tls.Dial("tcp", f.addr, old); err == nil {
		c.Close()
		t.Error("accepted TLS 1.1")
	}
	check := func(serial int64) {
		t.Helper()
		cfg := f.client.Clone()
		cfg.MaxVersion = tls.VersionTLS12
		c, err := tls.Dial("tcp", f.addr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if c.ConnectionState().PeerCertificates[0].SerialNumber.Int64() != serial {
			t.Error("wrong certificate")
		}
	}
	check(1)
	second := install(t, f.files, 2, time.Now().Add(time.Hour))
	f.client.RootCAs.AddCert(second)
	if err := f.server.ReloadCertificate(); err != nil {
		t.Fatal(err)
	}
	check(2)
	other := f.files
	other.KeyFile = filepath.Join(t.TempDir(), "other.key")
	install(t, other, 3, time.Now().Add(time.Hour))
	if err := f.server.ReloadCertificate(); err == nil {
		t.Error("accepted mismatched key")
	}
	check(2)
	install(t, f.files, 4, time.Now().Add(-time.Hour))
	if err := f.server.ReloadCertificate(); err == nil {
		t.Error("accepted expired leaf")
	}
	check(2)
	if expiry, failed := f.server.CertificateStatus(); !failed || !expiry.Equal(second.NotAfter) {
		t.Error("failed reload lost active certificate status")
	}
	next := install(t, f.files, 5, time.Now().Add(3*time.Hour))
	if err := f.server.ReloadCertificate(); err != nil {
		t.Fatal(err)
	}
	if expiry, failed := f.server.CertificateStatus(); failed || !expiry.Equal(next.NotAfter) {
		t.Error("replacement did not clear reload fault")
	}
	reloadedCount := strings.Count(logs.String(), `"msg":"tls_reloaded"`)
	if reloadedCount != 2 {
		t.Errorf("expected 2 tls_reloaded entries, got %d: %s", reloadedCount, logs.String())
	}
	// Reloading the identical certificate without a prior fault must not spam logs.
	if err := f.server.ReloadCertificate(); err != nil {
		t.Fatal(err)
	}
	if strings.Count(logs.String(), `"msg":"tls_reloaded"`) != reloadedCount {
		t.Errorf("unchanged reload logged duplicate tls_reloaded: %s", logs.String())
	}
	if strings.Count(logs.String(), "tls_reload_failed") != 2 || strings.Contains(logs.String(), "private-marker") {
		t.Error("missing or unsafe reload fault")
	}
	// Nil logger and nil leaf certificate must never panic.
	bare := NewServer(&config.Config{Listen: ":8443"}, rejectHandler(t), nil)
	if exp, failed := bare.CertificateStatus(); !exp.IsZero() || failed {
		t.Errorf("bare server status = (%v, %v), want zero/false", exp, failed)
	}
}

func TestPublicProtocolNegotiation(t *testing.T) {
	f := startServer(t, rejectHandler(t), io.Discard)
	for _, offer := range [][]string{{"h2"}, {"h2", "http/1.1"}} {
		cfg := f.client.Clone()
		cfg.NextProtos = offer
		c, err := tls.Dial("tcp", f.addr, cfg)
		if err != nil {
			// A client offering only h2 may receive a TLS protocol alert.
			if len(offer) == 1 {
				continue
			}
			t.Fatal(err)
		}
		defer c.Close()
		got := c.ConnectionState().NegotiatedProtocol
		if got == "h2" || len(offer) == 2 && got != "http/1.1" {
			t.Errorf("offered %v, negotiated %q", offer, got)
		}
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if got == "http/1.1" {
			if _, err := io.WriteString(c, "HEAD /v1.0 HTTP/1.1\r\nHost: localhost\r\n"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("client offering %v outlived header timeout", offer)
		}
	}
}

func TestHTTP2Streams(t *testing.T) {
	// Exercise stream admission independently of public protocol negotiation.
	entered := make(chan string, 9)
	release := make(chan struct{})
	h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- r.RemoteAddr
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(204)
	}), slog.New(slog.DiscardHandler))
	server := httptest.NewUnstartedServer(h)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	client.Transport.(*http.Transport).MaxConnsPerHost = 1
	send := func() int {
		r, err := http.NewRequestWithContext(t.Context(), "GET", server.URL+discovery, nil)
		if err != nil {
			t.Error(err)
			return 0
		}
		r.Header.Set("X-Request-Id", "sample")
		resp, err := client.Do(r)
		if err != nil {
			t.Error(err)
			return 0
		}
		defer resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Error("expected HTTP/2")
		}
		return resp.StatusCode
	}
	done := make(chan int, 8)
	var remote string
	for range 8 {
		go func() { done <- send() }()
		select {
		case addr := <-entered:
			if remote != "" && remote != addr {
				t.Error("requests did not share one connection")
			}
			remote = addr
		case code := <-done:
			t.Fatalf("unexpected status %d", code)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for stream")
		}
	}
	if code := send(); code != 429 {
		t.Errorf("ninth stream: got %d", code)
	}
	close(release)
	for range 8 {
		if code := <-done; code != 204 {
			t.Errorf("got %d", code)
		}
	}
	if send() != 204 {
		t.Error("stream capacity not restored")
	}
}

func TestStalledClients(t *testing.T) {
	f := startServer(t, rejectHandler(t), io.Discard)
	for _, tc := range []struct{ name, partial string }{
		{"handshake", ""},
		{"header", "HEAD /v1.0 HTTP/1.1\r\nHost: localhost\r\n"},
		{"body", "POST " + query + " HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: test\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n{"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var c net.Conn
			var err error
			if tc.partial == "" {
				c, err = net.Dial("tcp", f.addr)
			} else {
				c, err = tls.Dial("tcp", f.addr, f.client)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if tc.partial != "" {
				if _, err := io.WriteString(c, tc.partial); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Now()
			_, err = io.Copy(io.Discard, c)
			if tc.name == "body" && time.Since(start) >= 3*time.Second {
				t.Error("body outlived device budget")
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error("server did not stop stalled connection")
			}
		})
	}
}

func TestGlobalConnections(t *testing.T) {
	s := NewServer(&config.Config{}, rejectHandler(t), slog.New(slog.DiscardHandler))
	for i := range 64 {
		ip := peeraddr.Bucket(netip.AddrFrom4([4]byte{192, 0, 2, byte(i / 8)}))
		if s.connections.acquire(ip) != 0 {
			t.Fatalf("connection %d rejected", i+1)
		}
	}
	other := peeraddr.Bucket(netip.MustParseAddr("192.0.2.9"))
	if s.connections.acquire(other) == 0 {
		t.Error("allowed 65th connection")
	}
	s.connections.release(peeraddr.Bucket(netip.MustParseAddr("192.0.2.1")))
	if s.connections.acquire(other) != 0 {
		t.Error("capacity not released")
	}
}

func TestConnectionPressure(t *testing.T) {
	f := startServer(t, rejectHandler(t), io.Discard)
	var conns []net.Conn
	for range 8 {
		c, err := net.Dial("tcp", f.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	if c, err := tls.Dial("tcp", f.addr, f.client); err == nil {
		c.Close()
		t.Fatal("accepted ninth handshake")
	}
	for _, c := range conns {
		c.Close()
	}
	tr := &http.Transport{TLSClientConfig: f.client}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := client.Head("https://" + f.addr + "/v1.0/")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != 200 || resp.Header.Get("Location") != "" {
				t.Error("bad probe response")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStalledResponse(t *testing.T) {
	started := make(chan struct{})
	result := make(chan error, 1)
	f := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		buf := make([]byte, 64<<10)
		for range 1024 {
			if _, err := w.Write(buf); err != nil {
				result <- err
				return
			}
		}
		result <- nil
	}), io.Discard)
	c, err := tls.Dial("tcp", f.addr, f.client)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.NetConn().(*net.TCPConn).SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(c, "GET /oauth/authorize HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not start")
	}
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("expected a write timeout, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("stalled write did not terminate")
	}
}

func TestClientCancellation(t *testing.T) {
	entered := make(chan struct{})
	stopped := make(chan error, 1)
	f := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
		stopped <- r.Context().Err()
	}), io.Discard)
	c, err := tls.Dial("tcp", f.addr, f.client)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "GET "+discovery+" HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: sample\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not start")
	}
	c.Close()
	select {
	case err := <-stopped:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("want client cancellation, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler still running")
	}
}

func TestDuplicateHeadersOverTLS(t *testing.T) {
	f := startServer(t, rejectHandler(t), io.Discard)
	tr := &http.Transport{TLSClientConfig: f.client, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	for _, name := range []string{"X-Request-Id", "Authorization"} {
		r, err := http.NewRequestWithContext(t.Context(), "GET", "https://"+f.addr+discovery, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-Request-Id", "synthetic")
		r.Header.Set("Authorization", "Bearer sample")
		r.Header.Add(name, r.Header.Get(name))
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Errorf("%s: got %d", name, resp.StatusCode)
		}
	}
}

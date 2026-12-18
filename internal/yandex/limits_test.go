package yandex

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/peeraddr"
)

func TestRequestPressure(t *testing.T) {
	entered := make(chan struct{}, 33)
	resume := make(chan struct{})
	done := make(chan int, 32)
	h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-resume
		w.WriteHeader(204)
	}), slog.New(slog.DiscardHandler))
	send := func(ip int, method, path string) int {
		r := request(method, path, "")
		r.RemoteAddr = fmt.Sprintf("192.0.2.%d:8000", ip)
		r.Header.Set("X-Forwarded-For", "192.0.2.99")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := range 32 {
		go func() { done <- send(i/8+1, "GET", discovery) }()
		select {
		case <-entered:
		case code := <-done:
			t.Fatalf("request %d failed with %d", i, code)
		case <-time.After(5 * time.Second):
			t.Fatal("admission stalled")
		}
		if i == 7 && (send(1, "HEAD", "/v1.0") != 429 || send(2, "HEAD", "/v1.0") != 200) {
			t.Error("wrong peer limit")
		}
	}
	if send(5, "HEAD", "/v1.0") != 503 {
		t.Error("wrong global limit")
	}
	close(resume)
	for range 32 {
		if <-done != 204 {
			t.Error("admitted request failed")
		}
	}
	if send(1, "HEAD", "/v1.0") != 200 {
		t.Error("capacity not released")
	}
}

func TestLinkRateLimits(t *testing.T) {
	var l linkLimits
	start := time.Now()
	for _, path := range []string{"/oauth/authorize", "/oauth/token"} {
		for i := range 3 {
			peer := peeraddr.Bucket(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
			for range 20 {
				if !l.allow(peer, path, start) {
					t.Fatal("rejected within budget")
				}
			}
			if l.allow(peer, path, start.Add(time.Second)) {
				t.Fatal("peer exceeded budget")
			}
		}
		other := peeraddr.Bucket(netip.MustParseAddr("192.0.2.66"))
		if l.allow(other, path, start.Add(59*time.Second)) || !l.allow(other, path, start.Add(time.Minute)) {
			t.Fatal("global minute limit")
		}
	}
}

func TestIPv6SubnetBucketing(t *testing.T) {
	var l linkLimits
	start := time.Now()
	for i := range 20 {
		addr := fmt.Sprintf("[2001:db8:abcd:0001::%x]:443", i+1)
		peer, err := peeraddr.Key(addr)
		if err != nil {
			t.Fatal(err)
		}
		if !l.allow(peer, "/oauth/token", start) {
			t.Fatalf("attempt %d inside /64 rejected", i)
		}
	}
	sameSubnet, err := peeraddr.Key("[2001:db8:abcd:0001:ffff:ffff:ffff:ffff]:443")
	if err != nil {
		t.Fatal(err)
	}
	if l.allow(sameSubnet, "/oauth/token", start.Add(time.Second)) {
		t.Fatal("21st request from same IPv6 /64 bypassed per-peer limit")
	}
	otherSubnet, err := peeraddr.Key("[2001:db8:abcd:0002::1]:443")
	if err != nil {
		t.Fatal(err)
	}
	if !l.allow(otherSubnet, "/oauth/token", start.Add(time.Second)) {
		t.Fatal("distinct IPv6 /64 unexpectedly blocked")
	}
}

func TestOAuthRateLimit(t *testing.T) {
	h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), slog.New(slog.DiscardHandler))
	for i := range 21 {
		r := request("GET", "/oauth/authorize", "")
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d", i))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if i < 20 && w.Code != 204 || i == 20 && w.Code != 429 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("attempt %d: %d %v", i, w.Code, w.Header())
		}
	}
}

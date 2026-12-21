package yandex

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const actionBody = `{"payload":{"devices":[` + target + `]}}`

func TestActionDeadlineRetainsAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			<-release
			w.Header().Set("X-Late", "late")
			_, _ = w.Write([]byte("late"))
		}), slog.New(slog.DiscardHandler))
		var replies []*httptest.ResponseRecorder
		for range 8 {
			w := httptest.NewRecorder()
			replies = append(replies, w)
			start := time.Now()
			h.ServeHTTP(w, request("POST", action, actionBody))
			if w.Code != 503 || time.Since(start) != 2*time.Second {
				t.Fatal("wrong timeout", w.Code)
			}
		}
		probe := func() int {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request("HEAD", "/v1.0", ""))
			return w.Code
		}
		if probe() != 429 {
			t.Error("early peer release")
		}
		s := Server{http: &http.Server{}, handler: h}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if s.Shutdown(ctx) == nil {
			t.Error("shutdown skipped action workers")
		}
		close(release)
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if probe() != 200 {
			t.Error("admission leak")
		}
		for _, w := range replies {
			if w.Header().Get("X-Late") != "" || w.Body.Len() != 0 {
				t.Error("late response escaped")
			}
		}
	})
}

// The client may send its next request as soon as the reply arrives. A worker
// still in cleanup must not count against a peer that stays within its limit.
func TestActionReplyReleasesAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
			<-time.After(100 * time.Millisecond)
		}), slog.New(slog.DiscardHandler))
		for i := range 9 {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request("POST", action, actionBody))
			if w.Code != 200 || w.Body.String() != "ok" {
				t.Fatalf("request %d returned %d %q", i, w.Code, w.Body)
			}
		}
	})
}

// Cleanup that never finishes cannot discard an authorized reply, delay it
// past the deadline or free the slot early.
func TestActionReplySurvivesStuckCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
			<-release
		}), slog.New(slog.DiscardHandler))
		w := httptest.NewRecorder()
		start := time.Now()
		h.ServeHTTP(w, request("POST", action, actionBody))
		if w.Code != 200 || w.Body.String() != "ok" || time.Since(start) != 2*time.Second {
			t.Errorf("got %d %q after %v", w.Code, w.Body, time.Since(start))
		}
		if h.requests.active != 1 {
			t.Error("stuck worker lost its slot")
		}
		close(release)
		h.actions.Wait()
		if h.requests.active != 0 {
			t.Error("admission leak")
		}
	})
}

func TestActionPanicSanitized(t *testing.T) {
	var buf bytes.Buffer
	h := newHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("private-value") }), slog.New(slog.NewJSONHandler(&buf, nil)))
	w := httptest.NewRecorder()
	req := request("POST", action, actionBody)
	req.Header.Set("X-Request-Id", "secret-req-id")
	h.ServeHTTP(w, req)
	h.actions.Wait()
	logs := buf.String()
	var panicLine string
	for line := range strings.SplitSeq(logs, "\n") {
		if strings.Contains(line, `"msg":"public_panic"`) {
			panicLine = line
		}
	}
	if w.Code != 500 || w.Body.Len() != 0 || strings.Contains(logs, "private-value") || strings.Contains(logs, "secret-req-id") || !strings.Contains(panicLine, `"request_id":"hmac-sha256:`) {
		t.Fatalf("unsafe panic response: status=%d logs=%s", w.Code, logs)
	}
}

type failingCloseListener struct {
	net.Listener
	closeErr error
	closed   chan struct{}
}

func (l *failingCloseListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}

func (l *failingCloseListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return l.closeErr
}

func TestActionShutdownWaitsAfterListenerCloseError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		started := make(chan struct{})
		h := newHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(started)
			<-release
			w.WriteHeader(http.StatusOK)
		}), slog.New(slog.DiscardHandler))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request("POST", action, actionBody))
		<-started
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 timeout, got %d", w.Code)
		}
		lnErr := errors.New("listener close fault")
		ln := &failingCloseListener{closeErr: lnErr, closed: make(chan struct{})}
		s := Server{http: &http.Server{Handler: h}, handler: h}
		serveDone := make(chan error, 1)
		go func() { serveDone <- s.http.Serve(ln) }()
		synctest.Wait()

		shutdownDone := make(chan error, 1)
		go func() { shutdownDone <- s.Shutdown(t.Context()) }()
		synctest.Wait()
		select {
		case err := <-shutdownDone:
			t.Fatalf("shutdown returned before action worker exited: %v", err)
		default:
		}
		close(release)
		if err := <-shutdownDone; !errors.Is(err, lnErr) {
			t.Fatalf("expected listener close error %v, got %v", lnErr, err)
		}
		<-serveDone
	})
}

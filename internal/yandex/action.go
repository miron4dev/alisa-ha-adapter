package yandex

import (
	"bytes"
	"maps"
	"net/http"
)

// Actions produce exactly one error status or a single encoded JSON body.
// Publish it at the authorized Write, before any deferred OAuth cleanup.
// The worker never touches the network writer, even after a timeout.
type actionWriter struct {
	header     http.Header
	ready      chan struct{}
	status     int
	sentHeader http.Header
	body       []byte
}

func (w *actionWriter) Header() http.Header { return w.header }

func (w *actionWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.sentHeader = w.header.Clone()
	close(w.ready)
}

func (w *actionWriter) Write(data []byte) (int, error) {
	if w.status != 0 {
		return 0, http.ErrHandlerTimeout
	}
	w.body = bytes.Clone(data)
	w.WriteHeader(http.StatusOK)
	return len(data), nil
}

// validBody has already replaced the upload with an in-memory reader.
// Storage and grant mutexes can outlast the public deadline. Keep tracking
// the worker through shutdown so it can finish saving narrower limits.
func (h *handler) serveAction(out *response, r *http.Request, id string, release func()) {
	w := &actionWriter{header: make(http.Header), ready: make(chan struct{})}
	req := r.Clone(r.Context())
	exited := make(chan struct{})
	h.actions.Go(func() {
		defer close(exited)
		defer release()
		defer func() {
			if recover() != nil {
				h.log.Error("public_panic", "route", actionPath, "request_id", id)
				w.WriteHeader(http.StatusInternalServerError)
			}
		}()
		h.next.ServeHTTP(w, req)
		w.WriteHeader(http.StatusOK)
	})
	select {
	case <-r.Context().Done():
		out.WriteHeader(http.StatusServiceUnavailable)
	case <-w.ready:
		if r.Context().Err() != nil {
			out.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		maps.Copy(out.Header(), w.sentHeader)
		out.WriteHeader(w.status)
		if len(w.body) > 0 {
			_, _ = out.Write(w.body) //nolint:gosec // The action handler emits JSON with nosniff.
		}
		// net/http sends this small reply when the handler returns. Let the
		// worker free its slot first, or a client at the peer limit gets 429
		// for its next request. Stuck cleanup keeps the slot at the deadline.
		select {
		case <-exited:
		case <-r.Context().Done():
		}
	}
}

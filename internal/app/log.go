package app

import (
	"bytes"
	"context"
	"io"
	"sync"
	"time"
)

// logQueue keeps a blocked stdout off every request, HA and shutdown path.
// A single writer preserves record order and drops new records when full or
// after flush begins without panicking.
type logQueue struct {
	mu     sync.RWMutex
	closed bool
	ch     chan []byte
}

func newLogQueue(capacity int) *logQueue {
	return &logQueue{ch: make(chan []byte, capacity)}
}

func (q *logQueue) Write(p []byte) (int, error) {
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.closed {
		return len(p), nil
	}
	select {
	case q.ch <- bytes.Clone(p):
	default:
	}
	return len(p), nil
}

func (q *logQueue) run(ctx context.Context, out io.Writer, done chan<- struct{}) {
	defer close(done)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case record, ok := <-q.ch:
			if !ok {
				return
			}
			_, _ = out.Write(record)
		}
	}
}

// flush closes admission and gives queued logs a bounded window to drain.
func (q *logQueue) flush(ctx context.Context, done <-chan struct{}) {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.ch)
	}
	q.mu.Unlock()
	budget := 100 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline) / 10
		if remaining < 0 {
			remaining = 0
		}
		budget = min(budget, remaining)
	}
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(budget):
	}
}

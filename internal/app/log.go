package app

import (
	"bytes"
	"context"
	"io"
	"time"
)

// Keep a blocked stdout off every request, HA and shutdown path. A single
// writer preserves record order. Drop new records when the queue is full.
type logQueue chan []byte

func (q logQueue) Write(p []byte) (int, error) {
	select {
	case q <- bytes.Clone(p):
	default:
	}
	return len(p), nil
}

func (q logQueue) run(ctx context.Context, out io.Writer, done chan<- struct{}) {
	defer close(done)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case record, ok := <-q:
			if !ok {
				return
			}
			_, _ = out.Write(record)
		}
	}
}

// Only close the queue after all producers have drained. A writer already
// inside Write may remain blocked until the process exits.
func (q logQueue) flush(ctx context.Context, done <-chan struct{}) {
	close(q)
	deadline, _ := ctx.Deadline()
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(min(100*time.Millisecond, time.Until(deadline)/10)):
	}
}

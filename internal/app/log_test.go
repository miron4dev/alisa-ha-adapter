package app

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestLogQueueCapacity(t *testing.T) {
	q := newLogQueue(1)
	done := make(chan struct{})
	go func() {
		record := []byte("first")
		_, _ = q.Write(record)
		copy(record, "reuse")
		_, _ = q.Write([]byte("dropped"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("full log queue blocked the producer")
	}
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	flushed := make(chan struct{})
	go q.run(ctx, &out, flushed)
	q.flush(ctx, flushed)
	// Late writes and repeated flushes after close must never panic.
	if _, err := q.Write([]byte("late")); err != nil {
		t.Fatalf("late write failed: %v", err)
	}
	q.flush(context.Background(), flushed)
	select {
	case <-flushed:
		if out.String() != "first" {
			t.Fatalf("queued %q", out.String())
		}
	case <-ctx.Done():
		t.Fatal("writer did not finish")
	}
}

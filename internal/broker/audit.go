//go:build unix

package broker

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/storage"
)

const (
	operatorQueueCapacity = 64
	auditQueueCapacity    = 256
	defaultFlushInterval  = 5 * time.Second
)

type nonBlockingWriter struct {
	mu            sync.RWMutex
	closed        bool
	ch            chan []byte
	dropped       atomic.Uint64
	writeFailures atomic.Uint64
}

func newNonBlockingWriter(size int) *nonBlockingWriter {
	return &nonBlockingWriter{ch: make(chan []byte, size)}
}

func (w *nonBlockingWriter) Write(p []byte) (int, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		w.dropped.Add(1)
		return len(p), nil
	}
	select {
	case w.ch <- bytes.Clone(p):
	default:
		w.dropped.Add(1)
	}
	return len(p), nil
}

// deliver runs only in the sink goroutine. Never retry a partial JSON line
// or report a writer error through the same sink.
func (w *nonBlockingWriter) deliver(out io.Writer, msg []byte) {
	if n, err := out.Write(msg); err != nil || n != len(msg) {
		w.writeFailures.Add(1)
		w.dropped.Add(1)
	}
}

func (w *nonBlockingWriter) run(stop <-chan struct{}, out io.Writer, done chan<- struct{}) {
	defer close(done)
	for {
		select {
		case msg, ok := <-w.ch:
			if !ok {
				return
			}
			w.deliver(out, msg)
		case <-stop:
			w.mu.Lock()
			w.closed = true
			close(w.ch)
			w.mu.Unlock()
			for msg := range w.ch {
				w.deliver(out, msg)
			}
			return
		}
	}
}

// AuditLogger implements ADR-0007 §6 three-tier non-blocking audit logging:
//   - Tier 1: dedicated operator control & terminal fault sink (capacity 64, separate file/writer).
//   - Tier 2: admitted stream open/close & HA action audit sink (capacity 256).
//   - Tier 3: fixed-bucket in-memory refusal & rate-limit aggregator flushed every 5s.
//
// Neither client traffic nor a stalled log writer can block actions or /revoke-client.
type AuditLogger struct {
	opQueue    *nonBlockingWriter
	auditQueue *nonBlockingWriter
	opLog      *slog.Logger
	auditLog   *slog.Logger

	flushInterval time.Duration
	bucketMu      sync.Mutex
	buckets       map[AuthorizeReason]uint64

	stopCh chan struct{}
	opDone chan struct{}
	auDone chan struct{}
	agDone chan struct{}
	once   sync.Once
}

// NewAuditLogger starts the three-tier non-blocking audit logger.
// opOut receives operator control & terminal fault records (separate host file);
// auditOut receives admitted stream/action records and aggregated refusal summaries.
func NewAuditLogger(opOut, auditOut io.Writer, flushInterval time.Duration) *AuditLogger {
	if opOut == nil {
		opOut = io.Discard
	}
	if auditOut == nil {
		auditOut = io.Discard
	}
	if flushInterval <= 0 {
		flushInterval = defaultFlushInterval
	}
	stopCh := make(chan struct{})
	a := &AuditLogger{
		opQueue:       newNonBlockingWriter(operatorQueueCapacity),
		auditQueue:    newNonBlockingWriter(auditQueueCapacity),
		flushInterval: flushInterval,
		buckets:       make(map[AuthorizeReason]uint64),
		stopCh:        stopCh,
		opDone:        make(chan struct{}),
		auDone:        make(chan struct{}),
		agDone:        make(chan struct{}),
	}
	a.opLog = slog.New(slog.NewJSONHandler(a.opQueue, nil))
	a.auditLog = slog.New(slog.NewJSONHandler(a.auditQueue, nil))
	go a.opQueue.run(stopCh, opOut, a.opDone)
	// Drain the audit queue only after the final refusal summaries are queued.
	go a.auditQueue.run(a.agDone, auditOut, a.auDone)
	go a.aggregateLoop(stopCh)
	return a
}

func (a *AuditLogger) aggregateLoop(stop <-chan struct{}) {
	defer close(a.agDone)
	ticker := time.NewTicker(a.flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			a.FlushRefusals()
			return
		case <-ticker.C:
			a.FlushRefusals()
		}
	}
}

// FlushRefusals emits one summary line per non-zero refusal/rate-limit bucket.
func (a *AuditLogger) FlushRefusals() {
	a.bucketMu.Lock()
	if len(a.buckets) == 0 {
		a.bucketMu.Unlock()
		return
	}
	snap := a.buckets
	a.buckets = make(map[AuthorizeReason]uint64)
	a.bucketMu.Unlock()

	dropped := a.DroppedLogEntries()
	for reason, count := range snap {
		suppressed := uint64(0)
		if count > 1 {
			suppressed = count - 1
		}
		a.auditLog.Warn("ingress_refusal_summary",
			"reason", string(reason),
			"count", count,
			"suppressed_count", suppressed,
			"dropped_log_entries", dropped,
		)
	}
}

// Close flushes pending summaries and shuts down writers within ctx.
func (a *AuditLogger) Close(ctx context.Context) {
	a.once.Do(func() {
		close(a.stopCh)
		for _, ch := range []chan struct{}{a.agDone, a.opDone, a.auDone} {
			select {
			case <-ch:
			case <-ctx.Done():
				return
			}
		}
	})
}

// DroppedAuditEntries returns dropped records on the admitted action/stream tier.
func (a *AuditLogger) DroppedAuditEntries() uint64 { return a.auditQueue.dropped.Load() }

// DroppedLogEntries returns total dropped records across both non-blocking sinks.
func (a *AuditLogger) DroppedLogEntries() uint64 {
	return a.opQueue.dropped.Load() + a.auditQueue.dropped.Load()
}

// Refusal increments an aggregated refusal or rate-limit bucket (never flooding logs).
func (a *AuditLogger) Refusal(reason AuthorizeReason) {
	if reason == ReasonOK {
		return
	}
	a.bucketMu.Lock()
	a.buckets[reason]++
	a.bucketMu.Unlock()
}

// Operator records an operator control action in the dedicated Tier 1 sink.
func (a *AuditLogger) Operator(op, target string, removed, closedConns int, handedOff int64, persisted bool) {
	prefix := target
	if len(prefix) > 12 && prefix != "all" {
		prefix = prefix[:12]
	}
	a.opLog.Info("operator_control",
		"op", op,
		"target", prefix,
		"removed", removed,
		"connections_closed", closedConns,
		"writes_already_handed_off", handedOff,
		"persisted", persisted,
	)
}

// TerminalFault records a process-wide fatal fault in the dedicated Tier 1 sink.
func (a *AuditLogger) TerminalFault(code string) {
	a.opLog.Error("terminal_fault", "fault", code)
}

// StreamEvent records an admitted /v1/stream open or close with SPKI prefix.
func (a *AuditLogger) StreamEvent(event string, spki storage.Digest) {
	a.auditLog.Info("client_stream", "event", event, "spki", SPKIPrefix(spki))
}

// ActionEvent records an admitted action lifecycle event with random action_id and SPKI prefix.
func (a *AuditLogger) ActionEvent(event, actionID, deviceID string, spki storage.Digest, handedOff bool, outcome, code, errKind string) {
	a.auditLog.Info("thermostat_action",
		"event", event,
		"action_id", actionID,
		"device", deviceID,
		"spki", SPKIPrefix(spki),
		"handed_off", handedOff,
		"outcome", outcome,
		"code", code,
		"err_kind", errKind,
	)
}

// ConnPanic records a recovered per-connection or per-action panic (Tier 2).
func (a *AuditLogger) ConnPanic(scope string) {
	a.auditLog.Error("connection_panic_recovered", "scope", scope)
}

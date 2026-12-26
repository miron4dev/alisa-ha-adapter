//go:build unix

package broker

import (
	"slices"
	"sync"
	"time"
)

// coldBucket is a restart-safe token bucket that starts empty (0 burst tokens)
// and refills continuously using a monotonic-friendly clock.
type coldBucket struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	tokens  float64
	updated time.Time
	nowFn   func() time.Time
}

func newColdBucket(perMin, burst int, nowFn func() time.Time) *coldBucket {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &coldBucket{
		rate:    float64(perMin) / 60.0,
		burst:   float64(burst),
		tokens:  0, // Cold start: 0 burst tokens on process start.
		updated: nowFn(),
		nowFn:   nowFn,
	}
}

func (b *coldBucket) refillLocked(now time.Time) {
	if now.After(b.updated) {
		elapsed := now.Sub(b.updated).Seconds()
		b.tokens = min(b.burst, b.tokens+elapsed*b.rate)
		b.updated = now
	}
}

func (b *coldBucket) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refillLocked(b.nowFn())
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (b *coldBucket) Peek() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refillLocked(b.nowFn())
	return b.tokens >= 1.0
}

func (b *coldBucket) Refund() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refillLocked(b.nowFn())
	b.tokens = min(b.burst, b.tokens+1.0)
}

// SeedLastWrite ensures that a recently persisted write keeps the cold-start
// bucket below 1 token until at least one write interval has elapsed.
func (b *coldBucket) SeedLastWrite(lastUnix int64) {
	if lastUnix <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.nowFn()
	if last := time.Unix(lastUnix, 0); last.After(now.Add(-time.Duration(float64(time.Second) / b.rate))) {
		b.tokens = 0
		b.updated = now
		if last.After(now) {
			b.updated = last
		}
	}
}

// LimiterSet enforces all Broker ingress, dial, read, write, and daily caps.
type LimiterSet struct {
	cfg   RateLimitConfig
	nowFn func() time.Time

	actionStart *coldBucket
	streamOpens *coldBucket
	checkCalls  *coldBucket
	globalDial  *coldBucket

	mu          sync.Mutex
	deviceDial  map[string]*coldBucket
	deviceWrite map[string]*coldBucket
	dailyWrites map[string][]int64
}

// NewLimiterSet initializes all cold-start limiters seeded with persisted 24h
// write windows from Broker storage.
func NewLimiterSet(cfg RateLimitConfig, deviceIDs []string, persistedWindows map[string][]int64, nowFn func() time.Time) *LimiterSet {
	if nowFn == nil {
		nowFn = time.Now
	}
	ls := &LimiterSet{
		cfg:         cfg,
		nowFn:       nowFn,
		actionStart: newColdBucket(cfg.ActionStartPerMin, cfg.ActionStartBurst, nowFn),
		streamOpens: newColdBucket(cfg.StreamOpensPerMin, cfg.StreamOpensBurst, nowFn),
		checkCalls:  newColdBucket(cfg.CheckPerMin, cfg.CheckBurst, nowFn),
		globalDial:  newColdBucket(cfg.GlobalDialPerMin, cfg.GlobalDialBurst, nowFn),
		deviceDial:  make(map[string]*coldBucket, len(deviceIDs)),
		deviceWrite: make(map[string]*coldBucket, len(deviceIDs)),
		dailyWrites: make(map[string][]int64, len(deviceIDs)),
	}
	cutoff := nowFn().Add(-24 * time.Hour).Unix()
	for _, id := range deviceIDs {
		ls.deviceDial[id] = newColdBucket(cfg.DialPerMin, cfg.DialBurst, nowFn)
		wb := newColdBucket(cfg.WritePerMin, cfg.WriteBurst, nowFn)
		var kept []int64
		var newest int64
		for _, ts := range persistedWindows[id] {
			if ts >= cutoff {
				kept = append(kept, ts)
				if ts > newest {
					newest = ts
				}
			}
		}
		if newest > 0 {
			wb.SeedLastWrite(newest)
		}
		ls.deviceWrite[id] = wb
		ls.dailyWrites[id] = kept
	}
	return ls
}

// AllowActionStart gates incoming /v1/actions action_start frames.
func (ls *LimiterSet) AllowActionStart() bool { return ls.actionStart.Allow() }

// AllowStreamOpen gates incoming /v1/stream upgrades.
func (ls *LimiterSet) AllowStreamOpen() bool { return ls.streamOpens.Allow() }

// AllowCheck gates incoming /v1/check requests.
func (ls *LimiterSet) AllowCheck() bool { return ls.checkCalls.Allow() }

// ConsumeDial atomically spends 1 non-refundable HA dial token (per-thermostat
// and global) before dialing HA for G0 or standalone read.
func (ls *LimiterSet) ConsumeDial(deviceID string) bool {
	ls.mu.Lock()
	db := ls.deviceDial[deviceID]
	ls.mu.Unlock()
	if db == nil {
		return false
	}
	if !ls.globalDial.Allow() {
		return false
	}
	if !db.Allow() {
		ls.globalDial.Refund()
		return false
	}
	return true
}

// DialReservation holds a reserved confirming-GET dial slot acquired before post_dial.
type DialReservation struct {
	once   sync.Once
	refund func()
}

// Use marks the reserved confirming-GET slot as consumed (no refund).
func (r *DialReservation) Use() {
	if r == nil {
		return
	}
	r.once.Do(func() {})
}

// Release refunds the confirming-GET slot if confirming G was not needed.
func (r *DialReservation) Release() {
	if r == nil {
		return
	}
	r.once.Do(func() {
		if r.refund != nil {
			r.refund()
		}
	})
}

// ConsumePostDialAndReserveG atomically:
//  1. checks that short-term and daily write budgets are available (without spending),
//  2. spends 1 NON-REFUNDABLE HA dial token for POST, and
//  3. reserves 1 confirming-GET dial slot (refundable only if G is unused).
func (ls *LimiterSet) ConsumePostDialAndReserveG(deviceID string) (*DialReservation, bool) {
	if !ls.CanWrite(deviceID) {
		return nil, false
	}
	// 1. Non-refundable POST dial token.
	if !ls.ConsumeDial(deviceID) {
		return nil, false
	}
	// 2. Confirming-GET reservation.
	if !ls.ConsumeDial(deviceID) {
		// POST dial token was already spent? No — we have not dialed HA yet,
		// so if G reservation fails we refund the unused POST dial before returning busy.
		ls.refundDial(deviceID)
		return nil, false
	}
	return &DialReservation{refund: func() { ls.refundDial(deviceID) }}, true
}

func (ls *LimiterSet) refundDial(deviceID string) {
	ls.mu.Lock()
	db := ls.deviceDial[deviceID]
	ls.mu.Unlock()
	if db != nil {
		db.Refund()
	}
	ls.globalDial.Refund()
}

// CanWrite peeks at both short-term and 24-hour daily write limits without spending.
func (ls *LimiterSet) CanWrite(deviceID string) bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	wb := ls.deviceWrite[deviceID]
	if wb == nil || !wb.Peek() {
		return false
	}
	cutoff := ls.nowFn().Add(-24 * time.Hour).Unix()
	ls.dailyWrites[deviceID] = slices.DeleteFunc(ls.dailyWrites[deviceID], func(v int64) bool { return v < cutoff })
	return len(ls.dailyWrites[deviceID]) < ls.cfg.DailyWrites
}

// ConsumeWrite atomically spends 1 short-term write token and records 1 daily
// write timestamp inside PreWrite immediately before POST handoff.
func (ls *LimiterSet) ConsumeWrite(deviceID string) ([]int64, bool) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	wb := ls.deviceWrite[deviceID]
	if wb == nil {
		return nil, false
	}
	now := ls.nowFn()
	cutoff := now.Add(-24 * time.Hour).Unix()
	ls.dailyWrites[deviceID] = slices.DeleteFunc(ls.dailyWrites[deviceID], func(v int64) bool { return v < cutoff })
	if len(ls.dailyWrites[deviceID]) >= ls.cfg.DailyWrites {
		return nil, false
	}
	if !wb.Allow() {
		return nil, false
	}
	ls.dailyWrites[deviceID] = append(ls.dailyWrites[deviceID], now.Unix())
	return slices.Clone(ls.dailyWrites[deviceID]), true
}

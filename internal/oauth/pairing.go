// Package oauth manages browser authorization and durable household credentials.
package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"regexp"
	"sync"
	"time"
)

const (
	redirectURI     = "https://social.yandex.net/broker/redirect"
	windowLifetime  = 10 * time.Minute
	codeLifetime    = time.Minute
	maxTransactions = 8
	maxPerPeer      = 2
	maxFailures     = 5
)

type transaction struct {
	peer         netip.Prefix
	cookie, csrf [32]byte
	state        string
	hasState     bool
	challenge    string
}

type window struct {
	pin          string
	failures     int
	generation   [32]byte
	transactions []transaction
}

// Authorization is the one-use handoff to the authenticated token exchange.
// No browser credential or plaintext code crosses this boundary.
type Authorization struct {
	Digest, Binding, Generation [32]byte
}

func (Authorization) String() string { return "[redacted]" }

// GoString hides authorization digests in diagnostics.
func (Authorization) GoString() string { return "[redacted]" }

// LogValue hides authorization digests in structured logs.
func (Authorization) LogValue() slog.Value { return slog.StringValue("[redacted]") }

type pendingCode struct {
	authorization Authorization
	challenge     string
}

// Pairing serializes replacement, browser approval and code consumption.
// A window and an unredeemed code are mutually exclusive.
type Pairing struct {
	clientID string
	binding  [32]byte
	now      func() time.Time
	confirm  func() ([32]byte, bool)

	mu      sync.Mutex
	stopped bool
	window  *window
	pending *pendingCode
	expires time.Time
	timer   *time.Timer
}

// NewPairing starts closed for the installation and configured client.
func NewPairing(clientID string, binding [32]byte) *Pairing {
	return &Pairing{clientID: clientID, binding: binding, now: time.Now}
}

// SetConfirmCheck installs an optional Broker installation confirmation check.
// When set, pairing cannot open or issue codes unless Broker has confirmed the
// current installation fingerprint.
func (p *Pairing) SetConfirmCheck(fn func() ([32]byte, bool)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.confirm = fn
}

// SetBinding updates the installation binding under lock, discarding any open
// window or pending code bound to a previous installation.
func (p *Pairing) SetBinding(binding [32]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.binding != binding {
		p.binding = binding
		p.clearLocked()
	}
}

// Binding returns the current installation binding.
func (p *Pairing) Binding() [32]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.binding
}

// CloseWindow discards any active pairing window or pending code without
// permanently stopping future pairing attempts.
func (p *Pairing) CloseWindow() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clearLocked()
}

func (*Pairing) String() string { return "[redacted]" }

// GoString keeps browser state out of Go-syntax diagnostics.
func (*Pairing) GoString() string { return "[redacted]" }

// LogValue redacts the complete flow in structured logs.
func (*Pairing) LogValue() slog.Value { return slog.StringValue("[redacted]") }

func opaque() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (p *Pairing) clearLocked() {
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.window = nil
	p.pending = nil
}

// Check the deadline under the lock even if the cleanup timer is delayed.
func (p *Pairing) expireLocked() {
	if !p.now().Before(p.expires) {
		p.clearLocked()
	}
}

func (p *Pairing) armLocked(lifetime time.Duration) {
	p.expires = p.now().Add(lifetime)
	p.timer = time.AfterFunc(lifetime, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.expireLocked()
	})
}

// Open replaces any previous attempt. Only the private control socket may
// return this value. An empty result means admission has stopped.
func (p *Pairing) Open() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return ""
	}
	if p.confirm != nil {
		b, ok := p.confirm()
		if !ok {
			p.clearLocked()
			return ""
		}
		p.binding = b
	}
	pin, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return ""
	}
	p.clearLocked()
	p.window = &window{pin: fmt.Sprintf("%08d", pin)}
	_, _ = rand.Read(p.window.generation[:])
	p.armLocked(windowLifetime)
	return p.window.pin
}

// Stop closes admission and discards all browser and exchange state.
func (p *Pairing) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	p.clearLocked()
}

func (p *Pairing) begin(tx transaction, previous [32]byte) (remaining time.Duration, full bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expireLocked()
	if p.confirm != nil {
		if b, ok := p.confirm(); !ok || b != p.binding {
			p.clearLocked()
			return 0, false
		}
	}
	if p.window == nil {
		return 0, false
	}
	// A browser may rotate its own credentials even at capacity. Charge
	// the replacement to its current peer and never evict a different form.
	slots := p.window.transactions
	replace, count := -1, 0
	for i, current := range slots {
		if subtle.ConstantTimeCompare(current.cookie[:], previous[:]) == 1 {
			replace = i
		} else if current.peer == tx.peer {
			count++
		}
	}
	if count >= maxPerPeer || (replace < 0 && len(slots) >= maxTransactions) {
		return 0, true
	}
	if replace >= 0 {
		slots[replace] = tx
	} else {
		p.window.transactions = append(p.window.transactions, tx)
	}
	return p.expires.Sub(p.now()), false
}

func (p *Pairing) approve(cookie, csrf, pin string) (code string, tx transaction, retry bool) {
	cookieHash := sha256.Sum256([]byte(cookie))
	csrfHash := sha256.Sum256([]byte(csrf))
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expireLocked()
	if p.confirm != nil {
		if b, ok := p.confirm(); !ok || b != p.binding {
			p.clearLocked()
			return "", transaction{}, false
		}
	}
	w := p.window
	if w == nil {
		return "", transaction{}, false
	}
	for _, candidate := range w.transactions {
		if subtle.ConstantTimeCompare(cookieHash[:], candidate.cookie[:])&subtle.ConstantTimeCompare(csrfHash[:], candidate.csrf[:]) == 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(pin), []byte(w.pin)) != 1 {
			w.failures++
			if w.failures >= maxFailures {
				p.clearLocked()
				return "", transaction{}, false
			}
			return "", transaction{}, true
		}
		code = opaque()
		p.clearLocked()
		p.pending = &pendingCode{
			authorization: Authorization{Digest: sha256.Sum256([]byte(code)), Binding: p.binding, Generation: w.generation},
			challenge:     candidate.challenge,
		}
		p.armLocked(codeLifetime)
		return code, candidate, false
	}
	return "", transaction{}, false
}

var verifierSyntax = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func matchesPKCE(challenge string, verifier *string) bool {
	if verifier == nil {
		return challenge == ""
	}
	if challenge == "" || !verifierSyntax.MatchString(*verifier) {
		return false
	}
	hash := sha256.Sum256([]byte(*verifier))
	return subtle.ConstantTimeCompare([]byte(challenge), []byte(base64.RawURLEncoding.EncodeToString(hash[:]))) == 1
}

// Consume verifies a code digest and its original bindings exactly once.
// The caller authenticates the client first. Only an absent verifier is nil.
func (p *Pairing) Consume(digest [32]byte, clientID, redirect string, verifier *string) (Authorization, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expireLocked()
	c := p.pending
	if c == nil || clientID != p.clientID || redirect != redirectURI ||
		subtle.ConstantTimeCompare(digest[:], c.authorization.Digest[:]) != 1 || !matchesPKCE(c.challenge, verifier) {
		return Authorization{}, false
	}
	p.clearLocked()
	return c.authorization, true
}

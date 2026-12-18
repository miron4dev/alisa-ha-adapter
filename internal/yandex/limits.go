package yandex

import (
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// A separate budget is used at Accept (including handshakes) and ServeHTTP
// (including concurrent streams sharing one connection).
type budget struct {
	mu            sync.Mutex
	limit, active int
	peers         map[netip.Prefix]int
}

func newBudget(limit int) *budget {
	return &budget{limit: limit, peers: make(map[netip.Prefix]int)}
}

func (b *budget) acquire(peer netip.Prefix) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.peers[peer] >= 8 {
		return http.StatusTooManyRequests
	}
	if b.active >= b.limit {
		return http.StatusServiceUnavailable
	}
	b.peers[peer]++
	b.active++
	return 0
}

func (b *budget) release(peer netip.Prefix) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.active--
	b.peers[peer]--
	if b.peers[peer] == 0 {
		delete(b.peers, peer)
	}
}

// peerKey normalizes a remote address into a rate-limit bucket: /32 for IPv4
// and /64 for IPv6 so one IPv6 host cannot evade per-peer caps by rotating
// interface identifiers.
func peerKey(remote string) (netip.Prefix, error) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.Prefix{}, err
	}
	return peerBucket(ap.Addr()), nil
}

func peerBucket(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	p, _ := addr.Prefix(bits)
	return p.Masked()
}

type visit struct {
	peer netip.Prefix
	at   time.Time
}

// Store only accepted visits. Two rolling windows of 60 entries each
// bound memory independently of the number of distinct peers.
type linkLimits struct {
	mu               sync.Mutex
	authorize, token []visit
}

func (l *linkLimits) allow(peer netip.Prefix, path string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	window := &l.authorize
	if path == "/oauth/token" {
		window = &l.token
	}
	*window = slices.DeleteFunc(*window, func(v visit) bool { return now.Sub(v.at) >= time.Minute })
	if len(*window) >= 60 {
		return false
	}
	count := 0
	for _, v := range *window {
		if v.peer == peer {
			count++
		}
	}
	if count >= 20 {
		return false
	}
	*window = append(*window, visit{peer, now})
	return true
}

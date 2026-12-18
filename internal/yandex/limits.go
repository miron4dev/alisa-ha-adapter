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

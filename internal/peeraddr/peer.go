// Package peeraddr groups public connections, requests and browser transactions
// by the actual remote address, independent of forwarded headers and port.
package peeraddr

import "net/netip"

// Key normalizes a remote address into a rate-limit bucket: /32 for IPv4
// and /64 for IPv6 so one IPv6 host cannot evade per-peer caps by rotating
// interface identifiers.
func Key(remote string) (netip.Prefix, error) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.Prefix{}, err
	}
	return Bucket(ap.Addr()), nil
}

// Bucket maps IPv4-mapped addresses to their native IPv4 bucket.
func Bucket(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(addr, bits).Masked()
}

package config

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

func origin(raw string) (string, error) {
	return originField("home_assistant.url", raw)
}

func originField(field, raw string) (string, error) {
	invalid := errors.New(field + ": expected a bare HTTPS origin with an unambiguous host and optional port")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || strings.ContainsAny(raw, "?#%") || (u.Path != "" && u.Path != "/") {
		return "", invalid
	}
	host, ok := canonicalHost(u.Hostname())
	if !ok {
		return "", invalid
	}
	port := u.Port()
	authority := u.Hostname()
	if strings.Contains(authority, ":") {
		authority = "[" + authority + "]"
	}
	if port != "" {
		if !validPort(port) {
			return "", invalid
		}
		authority += ":" + port
	} else {
		port = "443"
	}
	if u.Host != authority {
		return "", invalid
	}
	return "https://" + net.JoinHostPort(host, port), nil
}

func validListen(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !validPort(port) {
		return false
	}
	_, valid := canonicalHost(host)
	return (host == "" || valid) && net.JoinHostPort(host, port) == addr
}

func validPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0 && s[0] != '0'
}

var (
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	numericLabel = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)
)

func canonicalHost(host string) (string, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), ip.Zone() == "" && !ip.Is4In6()
	}
	if len(host) > 253 || strings.ContainsFunc(host, func(r rune) bool { return r > 127 }) {
		return "", false
	}
	host = strings.ToLower(host)
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return "", false
		}
	}
	// Reject legacy shortened, octal and hexadecimal IPv4 spellings.
	return host, !numericLabel.MatchString(labels[len(labels)-1])
}

// Origin validates and normalizes the bare HTTPS origin before use by a transport.
func (h HomeAssistant) Origin() (string, error) {
	return originField("home_assistant.url", h.URL)
}

// Origin validates and normalizes the private HA Broker HTTPS origin.
func (b Broker) Origin() (string, error) {
	return originField("broker.url", b.URL)
}

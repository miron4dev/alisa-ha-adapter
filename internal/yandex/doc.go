// Package yandex owns the public HTTPS/1.1 listener exposed to Yandex Smart
// Home and the linking browser. It enforces strict route/method allowlists,
// header and 64 KiB JSON v2 body budgets, IPv4 /32 and IPv6 /64 concurrency
// and OAuth rate limits, sanitized panic recovery, HMAC-fingerprinted request
// IDs, and periodic non-disruptive TLS certificate rotation.
package yandex

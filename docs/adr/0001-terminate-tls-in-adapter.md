# 1. Terminate TLS in the adapter

**Status** — Accepted, 15 December 2026 · **Context** — [MIR-26](https://linear.app/miron4dev/issue/MIR-26), [PR #6](https://github.com/miron4dev/alisa-ha-adapter/pull/6)

## Context

Yandex and the linking browser reach the adapter over public HTTPS. The [runtime contract](../specification.md#runtime-contract) requires HTTPS inside the container on 8443, certificate reload without downtime and retention of the last valid pair. The specification did not record why TLS belongs in the adapter rather than a reverse proxy such as Caddy, Traefik or nginx in front of a plain HTTP service.

A proxy would let the application ignore certificates, TLS versions and handshake behaviour. The trade-off was reviewed after PR #6 implemented the transport.

## Decision

The adapter terminates TLS itself with the Go standard library. V1 ships no reverse proxy and does not trust forwarded client addresses.

## Reasons

- **Per-peer limits need the real peer address.** The [resource limits](../specification.md#resource-limits) cap connections and active requests per peer IP. Behind a proxy every connection arrives from the proxy, so the adapter would have to trust `X-Forwarded-For` from a known hop or delegate the limits to proxy configuration outside the Go tests.
- **A proxy adds little for certificates.** Certificate issuance is an operator prerequisite, and the runtime contract forbids DNS provider credentials. Automatic ACME would need either those credentials or a public port 80 for HTTP-01. Without ACME the proxy reads the same certificate files the adapter reads now.
- **The TLS-specific code is small.** About 30 lines of `internal/yandex/server.go` load, reload and select the certificate. Connection limits, timeouts and stalled-client handling are needed with or without a proxy.
- **One production container.** A second service would need its own pinned image, hardening, updates and black-box scenarios. The [acceptance suite](../acceptance.md) runs the production image as deployed, so B24 and B32 would have to cover the proxy too.
- **Credentials stay encrypted up to the process.** Bearer tokens and OAuth client secrets never cross a plaintext hop, even inside the VM.

## Consequences

- The adapter owns certificate reload, expiry reporting and TLS behaviour, and its tests cover rotation, stalled clients and protocol negotiation.
- The public listener serves HTTP/1.1 only until the header timeout also covers HTTP/2 prefaces and header reads.
- The operator renews certificates externally and writes the full chain and key to the read-only TLS mount. The adapter picks up valid replacements within a minute.

## Revisit when

- The operator already runs a TLS-terminating proxy on 443 for other services, making the adapter's TLS a second termination.
- Automatic ACME issuance becomes a goal and its credential or port requirements are accepted.

Either case calls for an optional trusted-proxy mode as a separate change: plain HTTP on a private interface, forwarded peer addresses accepted from one configured hop only, and the per-peer limits applied to that address.

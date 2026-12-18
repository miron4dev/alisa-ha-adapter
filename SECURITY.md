# Security Policy

## Security Model Overview

`alisa-ha-adapter` is designed for a single household deploying a hardened Docker container on an isolated Proxmox VM between Yandex Smart Home and a private Home Assistant instance. Its core security controls are:

- **Strict credential and transport isolation:** The HA bearer token is sent only to the configured HA origin (using an optional scoped `home_assistant.ca_file`); Yandex Dialogs callback tokens are sent only to `dialogs.yandex.net` using unmodified public system trust; OAuth tokens authenticate public requests only. HTTP redirects (`3xx`) are unconditionally refused on all outbound calls.
- **Closed allowlist:** Only entities, attributes, and operations explicitly compiled from operator YAML configuration are accessible. Caller-supplied `custom_data` never alters routing, targets, or bounds.
- **Monotonic thermostat limits:** Household-approved min/max/step limits are persisted and narrowed automatically on stricter HA metadata, never widened without an explicit operator config change.
- **Private file and storage hardening:** Secret files and TLS private keys require restrictive permissions (`0600` or `0640`, rejecting group-writable or world-accessible modes) and raw byte buffers are cleared after parsing. Paired storage directories require owner-only `0700` access, exclusive `flock`, and fail closed on interrupted revocations (`"revoking"`), torn commits, leftover staging files, or state-only backup rollbacks.
- **Redacted observability:** Structured logs (`log/slog`), errors, panic recovery, and private `/healthz` responses never include tokens, passwords, private keys, cookies, raw query strings, or unredacted upstream error bodies. Request IDs are HMAC-SHA-256 fingerprinted with a per-process ephemeral key.
- **Container hardening:** Non-root user (`10001:10001`), `cap_drop: [ALL]`, `no-new-privileges`, read-only root filesystem, read-only config/secret/TLS mounts, and a private `0700` Unix socket for operator controls.

## Reporting a Vulnerability

If you discover a security vulnerability in `alisa-ha-adapter`:

1. **Do not open a public GitHub issue** with exploit details or household data.
2. Report it privately via [GitHub Security Advisories](https://github.com/miron4dev/alisa-ha-adapter/security/advisories/new) for this repository.
3. Include a clear description of the issue, affected component/version, reproduction steps using synthetic data, and potential impact.

## Secret Exposure & Incident Response

If a live household credential (HA token, Yandex Dialogs notify token, OAuth client secret, or TLS private key) is accidentally exposed or committed:

1. Immediately revoke and rotate the credential at its issuer (Home Assistant, Yandex Dialogs, or your CA).
2. If adapter OAuth tokens or storage integrity may be compromised, follow the revocation and offline recovery procedures in [docs/runbook.md](docs/runbook.md).
3. Never rely solely on deleting a file from Git history—treat any pushed secret as permanently compromised.

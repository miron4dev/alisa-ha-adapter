## Summary

<!-- Briefly describe what changed and why. -->

## Verification

- [ ] `make check` passed (includes blocking `golangci-lint`, `-race`, and per-package coverage gates)
- [ ] `make fuzz FUZZTIME=5s` passed
- [ ] Container/integration tests passed (if runtime, storage, TLS, or packaging changed):
  - `make container-check`
  - `make integration SCENARIOS=...`
  - `make integration-check`

## Checklist

- [ ] No household data, real domains, tokens, or secrets in diff
- [ ] Error messages, logs, and health output remain redacted
- [ ] Relevant documentation / ADRs updated (`docs/architecture.md`, `docs/runbook.md`, `docs/specification.md`, `docs/adr/`)

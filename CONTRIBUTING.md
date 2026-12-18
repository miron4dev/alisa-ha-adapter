# Contributing to alisa-ha-adapter

Thank you for contributing to `alisa-ha-adapter`. This guide explains how to set up your environment, run the test pyramid, and submit changes.

## Prerequisites

- **Go `1.27.5`** (exact patch version pinned in [go.mod](go.mod); [Makefile](Makefile) sets `GOTOOLCHAIN=go1.27.5` automatically if a newer/older bootstrap Go binary is installed).
- **Make** and a **C compiler** (required by `go test -race`).
- **Docker** with BuildKit, Compose v2 (supporting `!override`), and `jq` for container and black-box integration tests. On ARM hosts, enable Linux `amd64` emulation.

## Local Development Workflow

Run all commands from the repository root:

```sh
# 1. Full local verification gate (format, vet, lint, staticcheck, govulncheck, race tests, coverage, build)
make check

# 2. Bounded fuzz testing across parsers and codecs
make fuzz FUZZTIME=5s

# 3. Experimental mutation testing (pure logic packages)
make mutate

# 4. Container hardening and mount persistence check
make container-check

# 5. Isolated Docker Compose black-box scenarios
make integration SCENARIOS=smoke,simulator,bootstrap,storage,subscription,recovery,tls
```

To run targeted package tests during iteration:

```sh
go test -race -v ./internal/storage/...
go test -race -v ./internal/device/...
go test -race -v ./internal/homeassistant/...
```

### Golden Discovery Fixtures

`internal/device` verifies discovery output against golden JSON fixtures in `internal/device/testdata/`. After an intentional discovery contract change, update them and carefully review the diff against [docs/specification.md](docs/specification.md):

```sh
go test ./internal/device -run TestGoldenDiscovery -update
```

## Engineering Standards

1. **Follow [AGENTS.md](AGENTS.md) and [docs/architecture.md](docs/architecture.md):** Respect package boundaries, lock ordering, redaction rules, and zero-redirect transport policies.
2. **All repository text in English:** Code, comments, diagnostics, tests, docs, commit messages, and PR descriptions must be in English and use synthetic data only.
3. **Keep `golangci-lint` at zero issues:** `.golangci.yml` enforces strict checks (`bodyclose`, `containedctx`, `contextcheck`, `errcheck`, `errorlint`, `exhaustive`, `gocritic`, `gosec`, `noctx`, `revive`, `staticcheck`, `unparam`). Avoid `//nolint` directives unless strictly justified with a clear inline comment.
4. **Maintain test rigor:**
   - Every package must stay above its floor in `scripts/check-coverage.sh` (80%–90%).
   - Write deterministic tests—never rely on `time.Sleep` for synchronization when channels or `tests/simulator.Controlled` (`HoldNext`) can be used.
   - Add fuzz seeds or unit regressions for any parser, protocol, or concurrency bug fix.
5. **Architecture Decision Records (ADRs):** Significant changes to security boundaries, persistence semantics, transport guarantees, or protocol contracts require a new ADR in `docs/adr/` and matching updates to [docs/specification.md](docs/specification.md), [docs/architecture.md](docs/architecture.md), and [docs/runbook.md](docs/runbook.md).
6. **Pin CI actions and tools:** GitHub Actions workflows must pin actions by full commit SHA and keep minimal `permissions`.

## Pull Request Expectations

- Keep PRs focused and logically scoped (use stacked PRs for multi-part refactors).
- Complete the checklist in `.github/pull_request_template.md`.
- Ensure all CI checks (`Go`, `Container`, `Secret Scan`, `CodeQL`) pass on the head commit.

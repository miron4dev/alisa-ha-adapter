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

# 4. Docker image build, hardening, and compose.yaml mount check
make image-check

# 5. Isolated Docker Compose black-box scenarios (all 20 currently implemented)
make integration SCENARIOS=broker,smoke,simulator,bootstrap,subscription,recovery,tls,storage,pairing,tokens,replay,restore,identity,discovery,actions,mappings,requests,readings,action-capacity,action-faults

# 6. Integration harness self-test (requires ADAPTER_IMAGE_ID from image-check)
make integration-selftest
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
3. **Keep `golangci-lint` at zero issues:** `.golangci.yml` enables the `standard` linter set (`errcheck`, `govet`, `ineffassign`, `staticcheck`, `unused`) plus `bodyclose`, `containedctx`, `contextcheck`, `durationcheck`, `errorlint`, `exhaustive`, `gocritic`, `gosec`, `misspell`, `nilerr`, `noctx`, `revive`, `unconvert`, and `unparam`. Avoid `//nolint` directives unless strictly justified with a clear inline comment.
4. **Maintain test rigor:**
   - Every package must stay above its floor in `scripts/check-coverage.sh` (80%–90%).
   - Write deterministic tests—never rely on `time.Sleep` for synchronization when channels or `tests/simulator.Controlled` (`HoldNext`) can be used.
   - Add fuzz seeds or unit regressions for any parser, protocol, or concurrency bug fix.
5. **Architecture Decision Records (ADRs):** Significant changes to security boundaries, persistence semantics, transport guarantees, or protocol contracts require a new ADR in `docs/adr/` and matching updates to [docs/specification.md](docs/specification.md), [docs/architecture.md](docs/architecture.md), and [docs/runbook.md](docs/runbook.md).
6. **Pin CI actions and tools:** GitHub Actions workflows must pin actions by full commit SHA and keep minimal `permissions`.

## Testing Levels

PR descriptions reference these automated and manual verification levels:

| Level | Scope | Commands / CI Gate |
| --- | --- | --- |
| **L0** | Static analysis, toolchain pin, module integrity, vulnerabilities, secret & code scanning | `make check` (static stages), `Gitleaks`, `CodeQL` — enforced by branch rulesets |
| **L1** | Unit tests with `-race`, per-package coverage floors (`80%`–`90%`), parser fuzzing, mutation tests | `go test -race`, `scripts/check-coverage.sh`, `make fuzz`, `make mutate` |
| **L2** | Component tests over real TLS/HTTP/WebSocket against `tests/simulator` | `go test -race ./internal/homeassistant ./internal/app ./cmd/alisa-ha-adapter` |
| **L3** | Isolated Docker Compose black-box scenarios against the immutable Linux `amd64` image (`B01`–`B33`) | `make image-check`, `make integration`, `make integration-selftest` |
| **L4** | Live household acceptance against the real private Yandex skill and HA instance (manual) | [docs/acceptance.md](docs/acceptance.md#household-acceptance) |

## Pull Request Expectations

- Keep PRs focused and logically scoped (use stacked PRs for multi-part refactors).
- Follow `.github/pull_request_template.md`: explain observable behavior changes, map each claim to its automated test level (`L1`–`L3`), and state gaps explicitly.
- Do not use PR checkboxes to substitute for automated CI gates; branch rulesets enforce `Go checks`, `Container checks`, `Gitleaks`, and `CodeQL` on the head commit.

### Device acceptance checks

Run the following command twice with the same `ADAPTER_IMAGE_ID` from `make image-check`. Each scenario creates and removes its own Compose project and volumes. Restarts inside a scenario keep the paired stores.

```sh
make integration SCENARIOS=mappings,requests,readings,action-capacity,action-faults,discovery,actions
```

| Family | Observable effect | Evidence |
| --- | --- | --- |
| B01–B02 | Changing a binding keeps its ID and link. A retry after replacement or removal cannot write. | `mappings` checks the CLI, subscription, descriptors, query, old request ID and actual service destination. `discovery` also checks the isolated room sensor. |
| B05–B06 | Rejected inputs cause no service call. | `requests` exercises all four routes, expires a real grant offline and revokes its successor. `actions` and `discovery` check exact response boundaries. |
| B11–B14 | Invalid measurements fall back independently. A disconnect invalidates both devices. | `readings` compares ordered queries against `roomValues` after compact events and a new snapshot. Future callback checks can reuse those values. |
| B15–B17 | Commands obey approved grids and per-room serialization. Replays and full stores cannot add a write. | `actions` covers range narrowing, concurrency and shutdown. `mappings` exercises explicit approval. `action-capacity` fills disposable stores by count and byte size. |
| B18 | A late or failed confirmation cannot turn a replay into a new write. | `actions` and `action-faults` check the public outcome and the complete ordered REST journal, including preliminary and confirming reads. |

Scenario times include setup and teardown. The longest recorded action duration comes from the adapter's action log. The runner independently bounds the HTTPS round trip. Run `make integration-selftest` to verify that one extra matched service POST fails the journal assertion. These checks cover query and action behavior. Notification delivery and live household acceptance remain separate checks.

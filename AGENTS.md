# AGENTS.md

Operational guide for coding agents and engineers working on `alisa-ha-adapter`.

## 1. Project Summary

`alisa-ha-adapter` is a single-household Go adapter bridging **Yandex Smart Home (Alisa)** and a private **Home Assistant (HA)** instance. It builds two static Linux `amd64` binaries (`alisa-ha-adapter` and `alisa-ha-broker`) packaged into hardened `FROM scratch` Docker images (`10001:10001`).

- **Language & Toolchain:** Go exact-patch pinned in [go.mod](go.mod) (`go1.27.5`), enforced by [Makefile](Makefile), [Dockerfile](Dockerfile), and CI.
- **Repository language:** All code, comments, diagnostics, docs, ADRs, commit messages, and PRs are in **English**. Never commit household data, real domains, tokens, or keys.

## 2. Package Map & Implementation Status

| Package | Responsibility | Status |
| --- | --- | --- |
| `cmd/alisa-ha-adapter` | Thin CLI entrypoint (`help`, `version`, `check`, `init`, `recover`, `serve`, `health`, `link`, `revoke`) supporting direct HA and Broker modes (links `brokerclient`/`brokerproto`, never `broker` server) | Implemented |
| `cmd/alisa-ha-broker` | Thin CLI entrypoint (`help`, `version`, `check`, `init`, `recover`, `serve`, `health`, `admit-client`, `extend-rotation`, `revoke-client`, `confirm-limits`) | Implemented |
| `internal/brokerproto` | Pure versioned wire protocol `v1` DTOs and strict `encoding/json/v2` codecs shared by Adapter and Broker | Implemented |
| `internal/brokerclient` | Adapter-side mTLS 1.3 client to `alisa-ha-broker`, `/v1/stream`, `/v1/check`, `/v1/actions` handoff, and `permitTracker` | Implemented |
| `internal/broker` | Private HA Broker (`alisa-ha-broker`) mTLS 1.3 daemon, paired `0700` store, `TrustManager`, cold-start limiters, 3-tier non-blocking audit log, Unix control socket | Implemented |
| `internal/config` | Strict YAML parsing (`home_assistant:` or mutually exclusive `broker:` logical-only mode), secret/TLS loading (`0600`/`0640` private checks), storage isolation | Implemented |
| `internal/haentity` | Device-agnostic HA `Entity` and `Snapshot` types shared by `homeassistant` and per-device mappers | Implemented |
| `internal/device` | Closed immutable device registry, Yandex discovery descriptors & 5,000-byte preflight | Implemented |
| `internal/device/climate` | Pure room sensor mapping (`temperature`, `humidity`, `co2_level`), fallback priority & tracker | Implemented |
| `internal/device/thermostat` | Pure exact-decimal (`*big.Rat`) grid planner, monotonic approval limits, preview | Implemented |
| `internal/homeassistant` | Scoped HA HTTPS REST + `/api/websocket` compact stream + thermostat confirmation engine | Implemented |
| `internal/storage` | Paired `state.json` + `installation.json` store, two-phase `"revoking"` marker, in-memory cache | Implemented |
| `internal/peeraddr` | Shared IPv4 `/32` and IPv6 `/64` peer prefix derivation for public rate and pairing limits | Implemented |
| `internal/terminal` | TTY detection helper for private pairing (`link`) and interactive confirmation prompts | Implemented |
| `internal/yandex` | Public HTTPS/1.1 server, strict envelope/header validation, IPv6 `/64` rate limits, TLS reload | Implemented (probes, OAuth request limits, and tracked action workers) |
| `internal/app` | Composition root with `deviceBackend` abstraction (direct HA & Broker), startup restore, private Unix `/healthz`, `/link`, `/revoke` (`os.Root`), authenticated discovery/query/action, graceful drain | Implemented |
| `internal/oauth` | Private pairing, browser consent, S256, durable token families, replay detection, authenticated unlink, descriptor baseline commits and final dispatch authorization | Implemented |
| Callbacks | Yandex Dialogs state & discovery callbacks | **Pending (next milestone)** |
| `tests/simulator`, `tests/integration` | Synthetic HA WS/REST simulator + isolated Docker Compose black-box test harness | Implemented (20 focused scenarios including `broker`; 33 release families B01–B33 gated for v1) |

## 3. Non-Negotiable Invariants

Always verify changes against the authoritative specs and ADRs before editing:

| Area | Invariant | Authoritative Source |
| --- | --- | --- |
| **Security & Trust Boundaries** | Closed entity/service allowlist; zero HTTP redirects (`http.ErrUseLastResponse`); separate HA CA pool vs public system roots; distinct credentials; zero secret/token/PII leaks in errors, logs, or health JSON; no test-only bypass routes | [docs/specification.md](docs/specification.md), [ADR-0001](docs/adr/0001-terminate-tls-in-adapter.md) |
| **Thermostat Safety** | Exact decimal grid arithmetic; monotonic limit narrowing across restarts (never widened automatically); at most one `POST` per action (no blind retries); bounded `G0`/`G` readback within shared 1.5s budget; lock order `execLock -> OAuth service -> store writer -> stream.dispatch -> ts.mu` | [ADR-0002](docs/adr/0002-thermostat-write-confirmation-and-limits.md), [docs/architecture.md](docs/architecture.md) |
| **HA Transport** | `DisableKeepAlives: true` on HA REST calls (prevents stdlog idle leaks and silent confirming-GET retries on reset); recheck the original bearer before dialing and at the first HTTP write for each action GET and POST, recheck `(subGen, controlRev, preWire)` for the POST and mark `handedOff` inside `serviceConn.Write` after TLS negotiation while releasing `stream.dispatch.RLock()` before socket I/O; ignore unknown compact WS metadata keys | [ADR-0003](docs/adr/0003-storage-revoking-marker-and-ha-transport.md) |
| **Storage Integrity** | Paired `state.json` + `installation.json` in separate `0700` dirs (`flock`); ordinary idle crashes restart cleanly from `"clean"`; interrupted revocations, unlinks, or grant replacements (`"revoking"`), torn commits, leftover `.tmp` files, and state-only rollbacks fail closed (`ErrInvalid`) until offline `recover` | [ADR-0003](docs/adr/0003-storage-revoking-marker-and-ha-transport.md), [docs/specification.md](docs/specification.md#installation-record-and-startup) |
| **Public HTTP** | HTTP/1.1 over TLS 1.2+; 64 KiB max body; strict `encoding/json/v2` envelope checks; IPv6 `/64` + IPv4 `/32` per-peer limits; sanitized panic recovery; HMAC-hashed `X-Request-Id` in logs | [docs/specification.md](docs/specification.md#resource-limits) |

## 4. Verification Commands

Run from the repository root (`Makefile` enforces exact `GOTOOLCHAIN=go1.27.5`):

| Command | Purpose |
| --- | --- |
| `make check` | **Primary gate:** toolchain check, `go mod tidy -diff`, `go mod verify`, `gofmt`, `go vet`, **blocking `golangci-lint`**, `staticcheck`, `govulncheck`, `go test -race`, per-package coverage gates (`scripts/check-coverage.sh`), and `go build` |
| `make lint` | Run `golangci-lint` v2 (`.golangci.yml`) across `./...` |
| `make fuzz FUZZTIME=5s` | Run all 7 fuzz targets (`broker`, `brokerproto`, `config`, `thermostat`, `homeassistant`, `storage`, `yandex`) |
| `make mutate` | Run `gremlins` mutation testing on pure domain, wire protocol, config, and public HTTP packages |
| `make image-check` | Build Linux `amd64` images (`adapter` & `broker`) and run hardening/persistence smoke checks (requires Docker) |
| `make integration SCENARIOS=broker,smoke,simulator,bootstrap,subscription,recovery,tls,storage,pairing,tokens,replay,restore,identity,discovery,actions,mappings,requests,readings,action-capacity,action-faults` | Run all 20 currently implemented isolated Docker Compose black-box scenarios |
| `make integration-selftest` | Self-test integration harness negative controls, redaction, and cleanup (requires `ADAPTER_IMAGE_ID`) |
| `go test ./internal/device -run TestGoldenDiscovery -update` | Regenerate discovery golden fixtures after intentional schema changes |
| `make clean` | Remove build artifacts (`bin/`, `coverage.out`, legacy binary) |

## 5. Coding & Testing Conventions

- **Dependencies:** Keep external dependencies minimal (currently only `github.com/coder/websocket` and `go.yaml.in/yaml/v3`). Discuss before adding any new dependency.
- **JSON:** Use `encoding/json/v2` with `RejectUnknownMembers(true)` for strict external or persisted JSON decoding; pass `Deterministic(true)` when hashing marshaled output.
- **Errors & Contexts:** Never wrap untrusted transport/decoder errors that could carry URLs, headers, or bodies—map to sanitized sentinel errors. Always use `errors.Is`/`errors.As`. Never embed `context.Context` in structs; pass `ctx` explicitly to every I/O or store method.
- **Redaction:** Every config/credential/client struct holding secrets must implement `String()`, `GoString()`, and `LogValue()` returning `"[redacted]"`, and `Secret` redacts `MarshalText`/`MarshalJSON`.
- **Deterministic Tests:** Avoid `time.Sleep` synchronization in tests. Use `tests/simulator.Controlled` (`HoldNext`, `LiveSession.Push`) and deterministic channels. Test concurrency with `-race`.
- **Coverage Floors:** `scripts/check-coverage.sh` enforces 90% on `config`/`climate`/`oauth`/`yandex`, 85% on `cmd/*`/`broker`/`brokerclient`/`brokerproto`/`device`/`thermostat`/`homeassistant`/`storage`, and 80% default on all other packages.

## 6. Build and Independent Review Workflow

Use this workflow for changes to authorization, concurrency, persistence or other safety invariants. Scale the evidence to the affected paths. Keep the issue, exact base revision and proposed head available for reproduction.

### Build

1. Read the acceptance criteria, [specification](docs/specification.md), [acceptance tests](docs/acceptance.md) and relevant ADRs. Separate mandatory behavior, deliberate policy and optional hardening. Resolve conflicts before changing an invariant.
2. Trace the real entry points across packages. Make a short table in the work notes with one row per observable effect. Include indirect reads, dialing and TLS, writes, no-ops, cached replies, retries, persistence and late completions where applicable.

   | Requirement and entry point | Wait or state change | Last check and effect | Expected failure | Regression evidence |
   | --- | --- | --- | --- | --- |
   | Authenticate before HA access, thermostat action | Access rotates while queued on `execLock` | Recheck before dialing for a preliminary GET or POST | Deny before any connection | Count dials, GETs and POSTs separately and compare approvals |
   | Final dispatch, thermostat POST | Storage fails after TLS | Recheck at first HTTP write | Preserve storage failure even when it cancels the caller | Assert error identity, zero POSTs and `OutcomeNotSent` |

3. Identify which changes cancel contexts and which only change the state an authorization check reads. Mark the exact handoff, the locks held there and the point where they are released before socket I/O. Trace each subsequent attempt independently.
4. Reproduce each defect with a failing test. Use controlled time and deterministic barriers to exercise both orderings of consequential races. Include a successful control. Check the caller-visible result and the resulting in-memory and durable state. Include production middleware and the real cross-package binding. If a caller is pending, exercise its documented binding and say what remains untested. Pair isolated tests with a normal-path test. Keep test helpers from translating errors, replacing the request context or granting extra access.
5. For durable transitions, distinguish issuance, rotation, replacement, expiry, unlink and local revoke. Inject failures around the affected renames and flushes on disposable storage, including persistent failures. Check acknowledgment, terminal behavior and two restart attempts against the policy for that transition.
6. Run the gates below. For critical checks, disable one guard at a time in a disposable copy or Go overlay and verify the corresponding test fails for the intended reason. Record any excluded mutation targets or untested paths.

### Independent review

Give a fresh reviewer the issue, base and proposed head. Keep the first pass independent of the author’s conclusions. Use this prompt with the actual revisions.

> Review `[BASE]..[HEAD]` read-only against [ISSUE], the specification and ADRs. Start at the production entry points and try to disprove each acceptance claim. Look for effects before the final guard, changes while waiting, differences between test and production bindings, loss of error identity and inconsistent recovery. Use disposable probes and negative controls. Check normative wording in the original source. Compare with the base to establish origin.
>
> For each finding, give the requirement, reachable path or missing caller, preconditions, smallest deterministic reproduction, expected and observed behavior, impact and negative control. Rank by demonstrated impact. Separate exposed defects, component gaps, intentional policy, optional hardening and unresolved assumptions. Identify any invariant a proposed fix might weaken and state what you could not verify.

Reproduce each finding before accepting it. Add regressions for confirmed defects, rerun affected tests and repository gates, then have the reviewer recheck the corrected head. State which revision was reviewed, remaining risks and any unavailable independent review. Keep deployment and publication within the user’s authorization.

## 7. Pre-PR Checklist

- [ ] `make check` passes locally with `0 issues.` from `golangci-lint` and all coverage floors green.
- [ ] `make fuzz FUZZTIME=5s` passes with zero panics or corpus regressions.
- [ ] If touching container, storage, TLS, or runtime startup: `make image-check`, `make integration SCENARIOS=broker,smoke,simulator,bootstrap,subscription,recovery,tls,storage,pairing,tokens,replay,restore,identity,discovery,actions,mappings,requests,readings,action-capacity,action-faults`, and `make integration-selftest` pass.
- [ ] No real household names, domains, IP addresses, or secrets appear anywhere in the diff (`git diff`).
- [ ] Updated `docs/architecture.md`, `docs/specification.md`, `docs/runbook.md`, or added an ADR in `docs/adr/` if behavior or invariants changed.

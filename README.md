# Alisa Home Assistant Adapter

`alisa-ha-adapter` is a single-household Go adapter that exposes selected **Home Assistant** entities through a private **Yandex Smart Home (Alisa)** skill, keeping Home Assistant on your private network while giving the family consistent voice control across device brands.

The first release focuses on writable **thermostats** and read-only **room climate sensors** (`temperature`, `humidity`, `co2_level`), regardless of vendor (for example, tado X and SwitchBot).

> **Project status:** Local configuration validation, strict paired storage (`init`/`recover`), live Home Assistant metadata checks (`check`), WebSocket state streaming, thermostat write confirmation, public HTTPS probes, browser authorization, OAuth token exchange and refresh rotation, and private `/healthz` monitoring are implemented and tested end-to-end in isolated Docker containers. Bearer authentication protects the user routes. Authenticated unlink and private revocation work even when HA is down. Discovery, queries and thermostat actions support both private direct mode and the [segmented Broker profile](docs/runbook.md#8-segmented-ha-broker-alisa-ha-broker-operations). Public rollout requires site acceptance. Yandex Dialogs delivery is pending.

## Quick Start

Install [Go 1.27.5](https://go.dev/dl/), `make`, and a C compiler (for `-race`). Run from the repository root:

```sh
make check                    # Toolchain, tidy, fmt, vet, golangci-lint, staticcheck, govulncheck, -race tests, coverage gates, build
./bin/alisa-ha-adapter --help
./bin/alisa-ha-adapter version
```

### CLI Commands

| Command | Purpose |
| --- | --- |
| `alisa-ha-adapter init --config <file>` | Offline: validate config and initialize empty paired storage (`state_dir` + `installation_dir`) |
| `alisa-ha-adapter check --config <file>` | Read-only: validate config and inspect live HA metadata & effective thermostat ranges |
| `alisa-ha-adapter serve --config <file>` | Run the public HTTPS server, HA WebSocket stream, and private Unix control socket |
| `alisa-ha-adapter health` | Query private `/healthz` over the local Unix socket (exit `0` when ready, `1` when degraded) |
| `alisa-ha-adapter revoke` | [Revoke the link](docs/runbook.md#revoking-access) and cancel pending pairing through the running adapter’s private socket |
| `alisa-ha-adapter link` | Open [private pairing](docs/runbook.md#browser-authorization) for ten minutes and print one eight-digit code |
| `alisa-ha-adapter recover --config <file>` | Offline destructive reset (requires interactive `RECOVER` confirmation) |
| `alisa-ha-adapter version` | Print embedded version and commit metadata |

Start from [examples/household.yaml](examples/household.yaml) or [examples/studio.yaml](examples/studio.yaml) for private direct mode, or [examples/adapter-broker.yaml](examples/adapter-broker.yaml) + [examples/broker.yaml](examples/broker.yaml) for the segmented Broker deployment (all use synthetic data). Copy your real configuration and credential files outside the Git checkout.

### Broker CLI (`alisa-ha-broker`)

In segmented deployments, `alisa-ha-broker` runs on the private backend network with `init`, `check`, `serve`, `health`, `admit-client`, `extend-rotation`, `revoke-client`, `confirm-limits`, `recover`, and `version` (see [docs/runbook.md §8](docs/runbook.md#8-segmented-ha-broker-alisa-ha-broker-operations)).

## Verification & CI

All required checks run on pull requests and pushes to `main` ([CI](.github/workflows/ci.yml): `Go checks`, `Container checks`, plus experimental PR/manual `Mutation check`; [Gitleaks](.github/workflows/secret-scan.yml); and [CodeQL](.github/workflows/codeql.yml)):

| Target | What it runs |
| --- | --- |
| `make check` | Exact Go `1.27.5` check, `go mod tidy -diff`, `go mod verify`, `gofmt`, `go vet`, blocking `golangci-lint`, `staticcheck`, `govulncheck`, `go test -race`, per-package coverage gates (`80%`–`90%`), and `go build` |
| `make fuzz FUZZTIME=5s` | Bounded fuzzing across all 7 targets (`broker`, `config`, `thermostat`, `homeassistant`, `storage`, and `yandex`) |
| `make mutate` | Mutation testing (`gremlins`) on pure domain, config, and public HTTP logic |
| `make image-check` | Linux `amd64` Docker image build, non-root/read-only hardening check, and mount persistence check |
| `make integration SCENARIOS=smoke,simulator,bootstrap,storage,subscription,recovery,tls,pairing,tokens,replay,restore,identity,discovery,actions,mappings,requests,readings,action-capacity,action-faults,broker` | Isolated Docker Compose black-box scenarios against both immutable production images |
| `make integration-selftest` | Integration harness self-test (negative controls, redaction, and cleanup; requires `ADAPTER_IMAGE_ID`) |

Each integration command stages the digest-pinned Go and WireMock images once with `docker compose pull --policy missing`. Setup may contact the registry even with cached images. Scenario helpers use `pull_policy: never`. A `dependency pull failed (registry)` result indicates a registry failure during setup. A result such as `identity store-seed-pending-missing-grant-before-installation failed` identifies the offline fixture operation, reason and next identity change. The harness keeps raw command output and fixture contents out of the report.

**Release gate:** Plain `make integration` enforces all [33 acceptance families](docs/acceptance.md#black-box-scenarios) (`B01`–`B33`) and fails until every family is implemented and registered.

## Documentation

| Document | Audience | Contents |
| --- | --- | --- |
| [docs/architecture.md](docs/architecture.md) | Engineers | Package map, trust boundaries, HA WebSocket/REST protocol, thermostat confirmation & fields reference |
| [docs/runbook.md](docs/runbook.md) | Operators | Host directory permissions, provisioning, `/healthz` fault table, TLS rotation, backups, offline `recover` |
| [docs/specification.md](docs/specification.md) | Engineers & reviewers | Authoritative v1 protocol, security, resource-limit, and persistence specification |
| [docs/acceptance.md](docs/acceptance.md) | QA & engineers | 33 black-box acceptance scenarios (`B01`–`B33`), CI gates, and live household checklist |
| [docs/network.md](docs/network.md) | Operators & reviewers | DMZ, private HA Broker, permitted traffic and staged rollout |
| [docs/adr/](docs/adr/) | Engineers | Architecture Decision Records ([0001](docs/adr/0001-terminate-tls-in-adapter.md), [0002](docs/adr/0002-thermostat-write-confirmation-and-limits.md), [0003](docs/adr/0003-storage-revoking-marker-and-ha-transport.md), [0004](docs/adr/0004-private-pairing.md), [0005](docs/adr/0005-oauth-token-families.md), [0006](docs/adr/0006-isolate-the-adapter-and-ha-broker.md), [0007](docs/adr/0007-ha-broker-protocol-and-handoff.md)) |
| [AGENTS.md](AGENTS.md) | Coding agents & engineers | Fast codebase map, non-negotiable invariants, commands, conventions, pre-PR checklist |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contributors | Local environment, testing pyramid, golden fixtures, PR standards |
| [SECURITY.md](SECURITY.md) | Security & operators | Threat model, vulnerability reporting, credential incident response |

## Why This Project Exists

> My goal is to make our smart home convenient for my family, including the way we use a voice assistant. So far, Alisa has been the best fit for us. You may feel differently about Yandex. This is first and foremost a technical project.

The adapter runs in Docker on a dedicated local Proxmox VM while Home Assistant stays private. Keep all household configs, tokens, keys, runtime state, and backups outside the repository; use synthetic data for examples and tests.

[MIT license](LICENSE)

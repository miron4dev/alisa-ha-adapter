# Alisa Home Assistant Adapter

`alisa-ha-adapter` will let a household use Alisa as a voice interface to Home Assistant. It will expose selected Home Assistant entities through a private Yandex Smart Home skill, using the same voice commands across device brands.

The first release focuses on thermostats and room climate. The adapter will work with compatible Home Assistant entities regardless of manufacturer. My first setup uses tado X and SwitchBot.

**Project status** — The CLI supports help and version. The service and container image are still to be built. [Go checks](.github/workflows/go.yml), [Gitleaks](.github/workflows/secret-scan.yml) and [CodeQL](.github/workflows/codeql.yml) run on pull requests to main and pushes to main. CodeQL analyzes both Go and GitHub Actions.

## Build and check

Install [Go 1.27.5](https://go.dev/dl/), Make and a C compiler for the race detector. Run these commands from the repository root.

```sh
make build
./alisa-ha-adapter --help
./alisa-ha-adapter version
make check
```

`make build` runs `go build ./cmd/alisa-ha-adapter` after checking the exact Go version in [go.mod](go.mod). With no arguments the binary prints help. Unknown commands and extra arguments print usage to stderr and exit with status 2. No command starts a listener or needs household credentials.

`make check` runs the same checks as CI and builds the binary. It needs network access to download pinned tools and query the Go vulnerability database. The application currently uses only the standard library. Commit `go.sum` alongside `go.mod` when dependencies are added.

| Target | What it checks |
| --- | --- |
| `make modules` | Clean `go mod tidy -diff` and module integrity |
| `make fmt-check` | Go formatting without changing files |
| `make vet`, `make staticcheck`, `make govulncheck` | Vet, static analysis and known vulnerabilities |
| `make test` | Race-enabled tests and statement coverage in `coverage.out` |

Each of `internal/mapping` and `internal/oauth` must reach 80% statement coverage independently once its directory exists. The check includes subpackages and fails on missing coverage data. Inspect the report with `go tool cover -func=coverage.out`.

## Why this project exists

> My goal is to make our smart home convenient for my family, including the way we use a voice assistant. So far, Alisa has been the best fit for us. You may feel differently about Yandex. This is first and foremost a technical project.

## How it will work

The Go adapter will run in Docker on a dedicated local Proxmox VM. Home Assistant stays private. Yandex receives the configured device descriptions and selected states through the skill. Voice control depends on Yandex's cloud.

Each household chooses which entities to expose, what to call them and which readings to prefer.

### First household setup

- **Heating** — set a target temperature or adjust it by a few degrees.
- **Room readings** — use tado X for temperature and humidity. Fall back to SwitchBot independently for each unavailable reading. Use SwitchBot for CO₂.
- **Updates** — send changes from Home Assistant to Yandex so the family can see them without refreshing the app.

Each writable thermostat requires household-approved temperature limits. The values in the examples are synthetic.

## Keeping household data private

Keep local configuration, credentials, runtime data and backups outside the checkout. Use synthetic data for examples and tests. The CI scan runs after a push, so review staged changes before publishing. If a credential is exposed, revoke it at its issuer. The [revocation procedure](docs/specification.md#revocation-and-dispatch) and [offline recovery procedure](docs/specification.md#offline-recovery) describe the planned adapter controls.

Clean adapter restarts will preserve the household link. After an unclean shutdown, including a power loss, the adapter will require offline recovery and fresh linking. A Home Assistant outage alone will trigger automatic reconnection.

See the [v1 specification](docs/specification.md) and [acceptance tests](docs/acceptance.md). A native Home Assistant integration is a future goal.

[MIT license](LICENSE)

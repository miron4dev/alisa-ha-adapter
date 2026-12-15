# Alisa Home Assistant Adapter

`alisa-ha-adapter` will let a household use Alisa as a voice interface to Home Assistant. It will expose selected Home Assistant entities through a private Yandex Smart Home skill, using the same voice commands across device brands.

The first release focuses on thermostats and room climate. The adapter will work with compatible Home Assistant entities regardless of manufacturer. My first setup uses tado X and SwitchBot.

**Project status** — The CLI and Linux amd64 image support help and version. The HTTPS service is still to be built. [Go checks](.github/workflows/go.yml), a [container smoke test](.github/workflows/container.yml), [Gitleaks](.github/workflows/secret-scan.yml) and [CodeQL](.github/workflows/codeql.yml) run on pull requests to main and pushes to main. CodeQL analyzes both Go and GitHub Actions.

## Build and check

Install [Go 1.27.5](https://go.dev/dl/), Make and a C compiler for the race detector. Run these commands from the repository root.

```sh
make build
./alisa-ha-adapter --help
./alisa-ha-adapter version
make check
```

`make build` runs `go build ./cmd/alisa-ha-adapter` after checking the exact Go version in [go.mod](go.mod). With no arguments the binary prints help. Unknown commands and extra arguments print usage to stderr and exit with status 2. No command starts a listener or needs household credentials.

`make check` runs the Go checks from CI and builds the binary. It needs network access to download pinned tools and query the Go vulnerability database. The application currently uses only the standard library. Commit `go.sum` alongside `go.mod` when dependencies are added.

| Target | What it checks |
| --- | --- |
| `make modules` | Clean `go mod tidy -diff` and module integrity |
| `make fmt-check` | Go formatting without changing files |
| `make vet`, `make staticcheck`, `make govulncheck` | Vet, static analysis and known vulnerabilities |
| `make test` | Race-enabled tests and statement coverage in `coverage.out` |

Each of `internal/mapping` and `internal/oauth` must reach 80% statement coverage independently once its directory exists. The check includes subpackages and fails on missing coverage data. Inspect the report with `go tool cover -func=coverage.out`.

## Container

Run `make container-check` with Docker BuildKit, Compose v2 and `jq`. On ARM hosts enable Linux amd64 emulation. The check tests the build context with a synthetic secret, builds the [production image](Dockerfile), runs help, inspects the container and checks both persistent mounts after recreation. It removes the temporary project and data and leaves the tested image in Docker.

To run help manually with empty directories, use the following commands from the repository root.

```sh
export ADAPTER_HOME=$(mktemp -d)
mkdir "$ADAPTER_HOME/config" "$ADAPTER_HOME/secrets" "$ADAPTER_HOME/tls" \
      "$ADAPTER_HOME/state" "$ADAPTER_HOME/installation"
docker build --platform linux/amd64 --load --iidfile "$ADAPTER_HOME/image.id" .
image=$(cat "$ADAPTER_HOME/image.id")
docker image inspect "$image" --format '{{.Id}} {{.Os}}/{{.Architecture}} {{.Config.User}}'
export ADAPTER_IMAGE_ID=${image#sha256:}
docker compose -p adapter-help -f compose.yaml config --quiet
docker compose -p adapter-help -f compose.yaml run --rm adapter --help
docker compose -p adapter-help -f compose.yaml down
```

For an already loaded image, skip the build and set `image` to its full verified `sha256:…` ID. Compare the inspected ID with the recorded ID before starting it. [Compose](compose.yaml) takes the 64 hexadecimal digits in `ADAPTER_IMAGE_ID`, adds the prefix and never pulls or builds. The image defaults to `--help` and exits. No host port is published. Port 8443 is reserved for the future HTTPS listener.

### Directory ownership on the Linux VM

Set `ADAPTER_HOME` to a dedicated absolute path outside the checkout. Pre-create five separate directories under it. Compose refuses to create missing bind sources. With standard Linux Docker UID mapping, use these permissions for the adapter running as `10001:10001`.

| Host directory | Container directory | Ownership and access |
| --- | --- | --- |
| `config` | `/etc/alisa-ha-adapter` | Read-only, root-owned with group 10001, directories 0750 and files 0640 |
| `secrets` | `/run/secrets` | Same read-only permissions, adapter credentials only |
| `tls` | `/run/tls` | Same read-only permissions, full chain and key only |
| `state` | `/var/lib/alisa-ha-adapter` | Writable, owner 10001:10001, mode 0700 |
| `installation` | `/var/lib/alisa-ha-installation` | Writable, owner 10001:10001, mode 0700 |

Back up **only the state directory** for state recovery. Exclude its sibling `installation` and keep both across container recreation. The private socket directory `/run/alisa-ha-adapter` is a temporary filesystem with mode 0700. Compose allows 30 seconds after SIGTERM and disables automatic restart. Follow [offline recovery](docs/specification.md#offline-recovery) after an unclean shutdown. Never automate recovery.

The local log driver rotates at 10 MiB and retains up to three files. The [seven-day age limit](docs/specification.md#retention-and-repository-safety) also requires a purge policy at the log destination.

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

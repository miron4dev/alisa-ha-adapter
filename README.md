# Alisa Home Assistant Adapter

`alisa-ha-adapter` will let a household use Alisa as a voice interface to Home Assistant. It will expose selected Home Assistant entities through a private Yandex Smart Home skill, using the same voice commands across device brands.

The first release focuses on thermostats and room climate. The adapter will work with compatible Home Assistant entities regardless of manufacturer. My first setup uses tado X and SwitchBot.

**Project status** — The CLI and Linux amd64 image validate local configuration and check live Home Assistant bindings. The public HTTPS transport is tested in isolation. Server startup integration is still pending. [Go checks](.github/workflows/go.yml), a [container smoke test](.github/workflows/container.yml), [Gitleaks](.github/workflows/secret-scan.yml) and [CodeQL](.github/workflows/codeql.yml) run on pull requests to main and pushes to main. CodeQL analyzes both Go and GitHub Actions.

## Build and check

Install [Go 1.27.5](https://go.dev/dl/), Make and a C compiler for the race detector. Run these commands from the repository root.

```sh
make build
./alisa-ha-adapter --help
./alisa-ha-adapter version
make check
```

`make build` runs `go build ./cmd/alisa-ha-adapter` after checking the exact Go version in [go.mod](go.mod). With no arguments the binary prints help. Unknown commands and extra arguments print usage to stderr and exit with status 2. Help and version need no credentials.

`make check` runs the Go checks from CI and builds the binary. It needs network access to download Go YAML and pinned tools and query the Go vulnerability database. Commit `go.sum` alongside `go.mod` when dependencies change.

| Target | What it checks |
| --- | --- |
| `make modules` | Clean `go mod tidy -diff` and module integrity |
| `make fmt-check` | Go formatting without changing files |
| `make vet`, `make staticcheck`, `make govulncheck` | Vet, static analysis and known vulnerabilities |
| `make test` | Race-enabled tests and statement coverage in `coverage.out` |

Each of `internal/device`, `internal/mapping` and `internal/oauth` must reach 80% statement coverage independently once its directory exists. The check includes subpackages and fails on missing coverage data. Inspect the report with `go tool cover -func=coverage.out`.

## Local configuration

Start with the [household example](examples/household.yaml) for independent fallbacks and CO₂ or the [studio example](examples/studio.yaml) for a smaller installation. Copy the file outside the checkout. The paths in both examples match the Compose mounts.

- Use one UTF-8 YAML document with simple mappings and lists. Unknown or repeated keys, aliases, explicit tags and nulls fail validation. Quote text that YAML might interpret as a number, date or boolean.
- Give each device a stable ID, name and room. Device, skill and OAuth client IDs start with an ASCII letter or digit and may also contain dots, underscores and hyphens. Names and rooms can use the household's language.
- Set explicit thermostat bounds as plain decimals. Add `step` only after verifying it on the device. A climate entity can supply many readings and have one writer. See the [selector rules](docs/specification.md#3-configuration-and-device-identity).
- Set `home_assistant.url` to a bare HTTPS origin. An optional `home_assistant.ca_file` supplies PEM roots for HA only. Provide the server certificate first, followed by its issuers in order, and a separate PEM file with one matching private key. Local checks cover server use and the supplied chain. Verify the public hostname and public trust separately before deployment.
- Use three distinct credentials for HA, Yandex notifications and the OAuth client. Store each in its own file as a single value without whitespace, with an optional final newline. Each input file is limited to 1 MiB.
- Create `state_dir` and `installation_dir` before validation. Use absolute paths to separate directories. The loader checks the opened directories and rejects aliases and nesting in either direction.

### Check a configuration against Home Assistant

Run `./alisa-ha-adapter check --config <file>`. Both `check` and `serve` validate local inputs and compile the mapping before any network activity. They reject a discovery response that could exceed 5,000 bytes with a 128-byte request ID. The pending `serve` command still exits with status 1 after local validation.

After local validation, `check` reads each distinct configured entity once with `GET /api/states/{entity_id}`. For thermostats or measured climate temperatures it first reads `unit_system.temperature` from [`GET /api/config`](https://contributors.home-assistant.io/core/internals/rest-api/#get-apiconfig). The reads share a 1.5-second deadline. An authentication rejection stops further requests. The command opens no listener, calls no services or callbacks and leaves authorization and stored records untouched.

- Exit 0 means every binding has compatible metadata. A verified temporary outage produces a warning on stderr. Review each primary and fallback separately. The selected source is marked on stdout.
- Exit 1 means local validation failed or a live check was incomplete or incompatible. A healthy fallback can still be selected when a primary fails. An unverified fallback fails the check even if the primary works.
- Exit 2 indicates incorrect command arguments.

Compare each thermostat's effective range and step with the configured bounds. This preview uses the proposed file and current HA metadata. It neither reads nor updates persisted approvals, so an earlier runtime restriction can remain tighter.

## Device mapping

`internal/device` compiles the validated devices into one immutable registry: Yandex descriptors, ordered reading selectors, a sorted and deduplicated subscription list, the devices to remap for each HA entity, and the single permitted write for each thermostat. Room sensors never resolve an action. Discovery carries only configured IDs, names, rooms, types, units and flags, never HA entity IDs or attributes. Each device fingerprint covers its type, selectors, units, operation and approved limits, but not its name or room.

`internal/device/climate` maps each room sensor from a current HA snapshot. Each property takes the first valid source in configured order, independently of the others, so a primary answers again as soon as it recovers. A sensor state needs the matching unit and, when supplied, the matching device class. For climate entities, only `current_temperature` and `current_humidity` count as readings. HA must use °C for climate temperature. If the entity supplies `temperature_unit`, it must match. Values are checked before and after rounding to 0.1 °C or whole units, with ties away from zero. Queries and state callbacks share one state that omits invalid properties and carries no source identifiers. The sensor is offline when no property is valid. Callbacks carry availability transitions, changed values and recovered readings, even at their previous value, and nothing for an unused fallback.

`internal/device/thermostat` uses exact decimals for discovery and write planning. `Evaluate` intersects household and HA bounds and rounds both ends inward to multiples of the step. A verified `step` can replace a missing HA step or coarsen it by a whole multiple. Save the returned approval by logical device ID and supply it on subsequent evaluations and restarts. Narrower bounds and coarser steps take effect immediately. Widening or refining the grid requires changing the configured bounds or step. Reformatting a number keeps the prior restrictions, and the returned approval uses the configured form.

`Ranges` supplies approved descriptors to discovery. Both `check` and new approvals require HA's `supported_features` to include single-target temperature control and `hvac_modes` to list `heat` or `cool`, even while the thermostat is off. When heating or cooling is active, `hvac_modes` must include that exact mode. Only those two active modes accept writes. Both absolute and relative commands require a current numeric target. Relative changes and no-ops also require confirmation.

HA temperature bounds, steps, targets and incoming action values are limited to 64 bytes per JSON number before exact arithmetic. Step errors describe the failed rule without printing the supplied numbers.

Save `Plan.Approval` from every thermostat call to `Prepare`, including rejected requests. A failed command can still reveal tighter limits. On success, the plan is either a no-op or one `climate.set_temperature` call with only `entity_id` and `temperature`. The planner performs no I/O. Run `go test -race ./internal/device/thermostat/...` for the acceptance examples and generated grid checks.

Run `go test -race ./internal/device/...` to compare both examples against the golden discovery fixtures in `internal/device/testdata`. After an intended descriptor change, regenerate them with `go test ./internal/device -run TestGoldenDiscovery -update` and review the diff against the [Yandex contracts](docs/specification.md#mapping).

## Home Assistant REST client

`internal/homeassistant` reads individual entities from the compiled registry and submits planned thermostat writes to `climate.set_temperature`. The client verifies the configured HTTPS origin with its own trust pool, refuses redirects and never retries a service call. It limits response headers to 32 KiB and decoded bodies to 1 MiB.

Each HA REST request opens a fresh TLS connection. This adds a handshake per call and prevents Go’s HTTP transport from logging unsolicited data on idle connections.

Start one `WithBudget` context per batch and pass it to every HA call, including readback. The deadline is the earlier of the caller's deadline and 1.5 seconds.

For each authorized thermostat action, serialize planning and execution per device. Call `Client.PrepareTemperature` with the current snapshot, the verified installation unit and the previous approval. Save the returned approval even on failure. Pass the same snapshot and approved plan to `Client.ExecuteTemperature`. Both calls share the batch context. Admission, authorization and duplicate suppression belong to the dispatcher.

The client intersects valid hardware restrictions from the stream, service response and readback. A mode change, removed feature, dual target or rejected confirmation can still tighten an existing approval. Once the installation unit is verified for a thermostat on a connection, even a short-lived stream restriction survives later wider reports. A reconnect keeps the approval and requires fresh unit verification. `PrepareTemperature` restores the validated approval and verifies a Celsius unit for the snapshot's connection in one step before planning, even when it rejects the command or the thermostat is missing. On first deployment or after a change to the configured limits, the first valid live observation on that verified connection establishes the range. If the thermostat is missing or unsupported, the client waits for a valid stream update. Later restrictions apply even during planning. Before releasing the device guard, read `Client.ThermostatApproval(deviceID)` after execution, including on failure. Persist any tighter approval for discovery and restart. The client enforces these restrictions during planning and at transport handoff, even while the stream lags or reconnects. The caller owns durable storage.

`ExecuteTemperature` rechecks the plan and skips satisfied targets. The underlying `SetTemperature` checks freshness before dialing and again at the first HTTP write after TLS setup. The first write and snapshot publication share a lock. A change to another entity leaves the plan valid. Replacement, removal or disconnect invalidates it. A request already handed off may still complete.

After HA accepts the POST, a matching service change, a fresh stream target or one targeted GET can confirm the result. The current mode, features, units and grid must still support the dispatched target. REST evidence must preserve the dispatched mode. Any metadata it supplies must also permit that target. Missing optional fields inherit the live metadata. Only a nil error means success. A redirect after dispatch leaves the outcome uncertain even though the client refuses to follow it. Never retry automatically.

After a single uncertain call, a fresh target report can restore relative control even if the command never took effect. A room reading alone cannot. If REST contradicts write eligibility, the next command on that subscription needs a targeted GET that independently confirms the mode, single-target support, limits, step and target. A target-only report cannot resolve that conflict. A verified Celsius observation with an incompatible step blocks writes but still tightens an existing approval on its previous grid when at least two setpoints remain.

Once the stream catches up with the latest REST confirmation, subsequent reports on that subscription take precedence. Someone can manually return to an earlier setpoint.

If overlapping writes or conflicting observations leave the target ambiguous, `Client.Thermostat` marks it unconfirmed. The next valid `PrepareTemperature` call can reconcile it with one bounded GET for that entity. A GET matching the preexisting stream value still leaves earlier events outstanding. If the GET changes the target and an older write could match it, even a matching stream report leaves the order uncertain. The next command then needs a fresh read. A failed or superseded read yields no executable plan. This recovery never retries the previous POST, changes the live snapshot or generates callbacks. The tracker keeps only the current call and the last unresolved result per thermostat.

## Home Assistant state stream

`Client.RunStream` opens one verified WebSocket connection to the configured HA origin. It sends the token only in the HA authentication message and subscribes once per connection with the registry's exact entity list. It allows five seconds for setup, including both the matching subscription result and the initial snapshot. Messages and retained state data are each limited to 1 MiB.

Use `Client.Snapshot()` for a fresh read. While disconnected it returns a zero-generation snapshot that maps to nil through `Snapshot.Climate`. Supply the installation temperature unit verified for the connection when mapping a live snapshot. `Snapshot.Entity` returns an isolated copy. Retained snapshots describe past events. Check `Client.Current` before using a retained observation as live evidence.

The observer receives complete events in order. Remap the listed devices from the supplied snapshot, then return promptly so the reader can process the next message. Hand off callback delivery to a separate worker. Stream loss produces one offline update for all bindings. Failed reconnects report faults with no devices to remap. A fresh subscription replaces the entire snapshot.

The stream pings every five seconds and allows three seconds for a pong. A data message has its own three-second completion deadline starting with the first data frame. Pongs and continuation frames cannot extend that deadline. A quiet connection can remain healthy indefinitely. Transient failures trigger reconnects with jittered exponential delays of one to ten seconds. There is no REST polling fallback.

An HTTP 401 during upgrade or an HA `auth_invalid` message stops automatic reconnects. `RunStream` reports `ErrUnauthorized` and refuses further attempts on the same client. Check the credential and [HA IP ban settings](https://www.home-assistant.io/integrations/http/#ip-filtering-and-banning) before restarting. Create a fresh client after replacing the credential or on an explicit operator restart.

Run `go test -race ./internal/homeassistant/...` for the synthetic REST and WebSocket tests. Run `go test -race ./cmd/...` for read-only CLI validation of both example files against synthetic HTTPS fixtures.

## Public HTTPS transport

Run `go test -race ./internal/yandex` to exercise the [public request limits](docs/specification.md#resource-limits) with synthetic certificates on loopback. The tests cover both HEAD probes, strict request validation, protocol negotiation, cancellation, stalled clients and certificate rotation.

The public listener negotiates HTTP/1.1 over TLS. HTTP/2 stays disabled until the two-second header timeout covers its preface and header reads. A test-only server still exercises per-peer limits across concurrent HTTP/2 streams.

Logs record an HMAC-SHA-256 fingerprint of each validated request ID. Each server generates a fresh key in memory, so fingerprints change after restart. Handlers receive the original ID for protocol responses.

The server checks the configured certificate and key every minute while serving. A failed reload logs a diagnostic and leaves the previous pair active. Only the two probes bypass the application handler. Startup must verify local storage and install the OAuth and device handlers before opening the listener.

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

### Isolated integration tests

Use the Go toolchain from [Build and check](#build-and-check), Linux amd64 support and Docker Compose with [`!override` support](https://docs.docker.com/reference/compose-file/merge/#replace-value). Run the smoke and simulator checks from the repository root.

```sh
make integration SCENARIOS=smoke,simulator
```

By default this builds the production image once and prints its ID. To reuse a local build, set `ADAPTER_IMAGE_ID` to that full ID, with or without the `sha256:` prefix. An empty, mutable, missing or incompatible image fails the run. CI reuses the image from `make container-check`.

```sh
export ADAPTER_IMAGE_ID="$image"
make integration SCENARIOS=smoke,simulator
make integration-check
```

Both targets run uncached Go tests. The tests compile a separate [Linux runner](tests/integration/runner) and stream the binary into an offline fixture container. Go generates the certificates and the pinned Go image supplies OpenSSL to package WireMock's PKCS#12 keystores. The adapter image stays unchanged.

Docker can download pinned helper images before the tests start. Each scenario gets internal networks, fresh certificate authorities, synthetic credentials and disposable volumes. The [Compose overlay](tests/integration/compose.yaml) replaces the production bind mounts. It publishes no ports. The runner checks both WireMock services over verified HTTPS, captures a redirect without following it and checks for unexpected requests. The smoke scenario runs the production CLI against synthetic HA metadata, checks the narrowed thermostat range and verifies the two authenticated GETs and empty callback and WebSocket journals.

Run `make integration SCENARIOS=simulator` to exercise the [HA simulator](tests/simulator) with a synthetic client. The client authenticates at `wss://ha.test/api/websocket`, subscribes to one entity, receives a snapshot and deletions, then reconnects after an interrupted update. It verifies the changed snapshot and a delayed REST failure at the same origin. The runner checks the exact subscription and the WireMock request count, method, path, headers and body.

To script a scenario, pass one `simulator.Session` per connection to [`program`](tests/integration/runner/simulator.go). Use `Frame.Event` for compact payloads or `Frame.Raw` for malformed messages. An empty frame list withholds the snapshot. Use `journal()` to verify the observed filters before calling `program()` to close active connections and clear the script and journal. Verify and reset WireMock separately. The [self-test](tests/integration/runner/selftest.go) shows both steps.

The [stream fixtures](tests/simulator/stream.go) are shared with the Go client tests. For B19, use `program(simulator.Session{Frames: simulator.EntityChanges(zone)})` to send partial changes, deletions, removals and a new entity. Set `OmitResult` or `ResultID` to test a missing or mismatched acknowledgment. For B20, `program(simulator.Recovery(zone)...)` interrupts an update, returns HTTP 503 on the next upgrade and restores a changed target. Set `StallHeartbeat` on a session to withhold pongs or `Stall` on a frame to withhold the final fragment while answering pings.

The WebSocket journal flags query strings and credential headers without storing their values. Setup checks that the simulator blocks one admin request with dummy credentials. Any later blocked admin request fails verification, even across script resets.

Only the runner and simulator share the control socket during tests. HA WireMock uses a separate internal network and certificate. Select the trusted test root with `newMock(host, trust)`. The adapter receives the HA root through its configuration and trusts the Dialogs root separately. No journals are exported.

`make integration-check` requires a prebuilt image. It repeats the smoke and injects failures to check cleanup and output redaction. Reports include the image ID, outcomes and elapsed times. Docker removes test containers, volumes and networks after each scenario. Ordinary `make check` runs the registration and input tests without starting Docker.

**Release gate** — `make integration` requires all [33 acceptance families](docs/acceptance.md#black-box-scenarios). It fails before starting Docker while any family is missing. Register completed families in [integration_test.go](tests/integration/integration_test.go). Use `SCENARIOS` with comma-separated registered names for focused runs. The focused scenarios are `smoke` and `simulator`.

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

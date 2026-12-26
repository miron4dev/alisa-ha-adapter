# Operator Runbook

> **Deployment boundary.** Direct HA mode (`home_assistant:` in `adapter.yaml`) holds the HA token and connects directly to HA; do not deploy direct mode in the DMZ or expose it to the internet. Public rollout requires the segmented Broker profile (`alisa-ha-adapter` in `broker:` mode on the DMZ VM + `alisa-ha-broker` on the BACKEND VM per [ADR-0007](adr/0007-ha-broker-protocol-and-handoff.md)), the [Proxmox network controls](network.md#mandatory-firewall-controls), `permitTTL` calibration on the target Proxmox VM, and [acceptance evidence](acceptance.md#segmented-deployment-review) in [ADR-0006](adr/0006-isolate-the-adapter-and-ha-broker.md). See [Section 8](#8-segmented-ha-broker-alisa-ha-broker-operations) for full Broker operational procedures.

This runbook covers host setup, initialization, live checks, daily health monitoring, TLS rotation, upgrades, backups, and offline recovery for `alisa-ha-adapter`.

---

## 1. Host Directory Layout and Permissions

Run the container as non-root UID/GID `10001:10001` on a dedicated Linux `amd64` Proxmox VM. Set `ADAPTER_HOME` to a dedicated absolute path outside any Git checkout and pre-create five separate directories:

| Host directory (`$ADAPTER_HOME/...`) | Container path | Mount mode | Ownership & permissions | Contents |
| --- | --- | --- | --- | --- |
| `config` | `/etc/alisa-ha-adapter` | Read-only | `root:10001`, dir `0750`, file `0640` | `adapter.yaml` |
| `secrets` | `/run/secrets` | Read-only | `root:10001`, dir `0750`, files `0640` | `notify_token`, `oauth_client_secret`, plus `ha_token` in direct mode only |
| `tls` | `/run/tls` | Read-only | `root:10001`, dir `0750`, cert `0640`, key `0640` | `fullchain.pem`, `privkey.pem`, plus Broker CA and separate client credentials in segmented mode |
| `state` | `/var/lib/alisa-ha-adapter` | Read-write | `10001:10001`, dir `0700` | `state.json` (`0600`) |
| `installation` | `/var/lib/alisa-ha-installation` | Read-write | `10001:10001`, dir `0700` | `installation.json` (`0600`) |

Both services run as `10001:10001`. Use `0640` for secrets and private keys owned by `root:10001`. For `0600`, assign file ownership to `10001:10001`. Keep both mounts read-only.

**Strict permission enforcement:**
- Secret files (`token_file`, `notify_token_file`, `oauth_client_secret_file`) and `tls.key_file` **must not** be group-writable or world-accessible (`mode & 0027 == 0`, i.e. `0600`, `0400`, `0640`, or `0440`).
- `state_dir` and `installation_dir` must be separate, non-nested, local directories owned by the adapter user with mode `0700`, supporting exclusive `flock`, hard links, atomic rename, and directory `fsync`.
- Keep `/run/alisa-ha-adapter` as an in-memory `tmpfs` (`0700`) for the private control socket (`control.sock`, `0600`).

---

## 2. First-Time Provisioning

Start from [examples/household.yaml](../examples/household.yaml) or [examples/studio.yaml](../examples/studio.yaml), copy it into `$ADAPTER_HOME/config/adapter.yaml`, and populate the three distinct credential files in `$ADAPTER_HOME/secrets/`.

For segmented mode, use [section 8](#8-segmented-ha-broker-alisa-ha-broker-operations) instead of the direct-mode setup in this section.

### Step 1: Verify the Immutable Image

Record and verify the exact `sha256` image ID built by CI (never rebuild between testing and deployment):

```sh
docker image inspect "sha256:${ADAPTER_IMAGE_ID}" --format '{{.Id}} {{.Os}}/{{.Architecture}} {{.Config.User}}'
```

### Step 2: Initialize Paired Storage Offline

Run `init` once against two empty storage directories:

```sh
docker compose -f compose.yaml run --rm adapter init --config /etc/alisa-ha-adapter/adapter.yaml
```

This validates local YAML, secrets, TLS chains, and device descriptors offline, then creates `state.json` (revision 1, unlinked) and `installation.json` (`marker: "clean"`, SHA-256 digest). It refuses to overwrite existing files.

### Step 3: Validate Live Home Assistant Metadata

```sh
docker compose -f compose.yaml run --rm adapter check --config /etc/alisa-ha-adapter/adapter.yaml
```

- **Exit 0:** All bindings have compatible metadata (temporary entity outages print a warning on stderr). Review the printed effective thermostat ranges and selected primary/fallback sources.
- **Exit 1:** Local validation failed or a live entity/unit check is incompatible or incomplete. Fix before starting `serve`.
- **Exit 2:** Invalid CLI arguments.

### Step 4: Start the Adapter

`compose.yaml` defaults to `serve --config /etc/alisa-ha-adapter/adapter.yaml` and deliberately omits published ports. For private checks start the direct client without an override. Keep public forwarding closed. If an isolated test harness needs container TCP 8443, constrain it to the test network and verify the resulting exposure.

```sh
docker compose -f compose.yaml up -d
```

For local runs outside Compose, set `ALISA_HA_RUNTIME_DIR` to an existing absolute `0700` directory owned by the same user for `serve`, `health`, `link` and `revoke`.

### Browser authorization

The private startup above cannot receive broker traffic. Exercise this flow with an isolated test broker, or with a real private skill only after the selected deployment passes its ingress prerequisites. Do not open the direct client for the proposed DMZ.

Configure the broker to use `/oauth/authorize` for consent and `/oauth/token` for both exchange and refresh. Use the same registered client ID and secret as the adapter. Approval alone leaves the existing link unchanged. After the broker exchanges the code, check `health` for `"linked": true`.

Run this command in a private, unrecorded terminal against the running container. The CLI refuses files, pipes and other non-terminal output before it contacts the adapter. A wrapper that allocates a pseudo-terminal can still record the code. Avoid logged sessions and output redirection.

```sh
docker compose -f compose.yaml exec adapter alisa-ha-adapter link
```

The command prints eight digits once. Keep leading zeroes. Enter them only on your own adapter’s HTTPS page after starting the skill’s linking flow. Review the household permissions before approving. Never paste the code, browser URL or cookies into logs, tickets or chat.

The broker has 60 seconds to exchange the code. A successful exchange replaces the previous link. Access expires after 24 hours. Each successful refresh replaces both tokens and starts a new 180-day refresh lifetime. A clean restart preserves the link.

If the broker loses a successful response, avoid retrying the same code or refresh token. Reuse revokes the link, even when two requests arrive together. Start fresh pairing after replay, refresh expiry or exhaustion of the 4,096 rotations. For a storage fault, follow the offline recovery procedure before relinking.

The window closes after ten minutes, five incorrect entries across all browsers, success or a restart. Running `link` again invalidates every earlier form and any unredeemed code. Start the browser flow again after replacement. A browser with its current cookie can reload the form. Use the newest form only. Two browsers can start at the same time from one public IPv4 address or IPv6 `/64`, with eight slots across the household. For HTTP 429, wait for the one-minute request limit to clear. If abandoned forms still occupy the available slots, run `link` again from the private terminal.

### Revoking access

If unlink delivery is uncertain or a credential may have leaked and the running adapter is still trusted, use its private Unix socket. This works with HA and Yandex offline. If the guest may be compromised, [isolate it externally](../SECURITY.md#secret-exposure--incident-response). Its own confirmation cannot establish containment.

```sh
docker compose -f compose.yaml exec -T adapter alisa-ha-adapter revoke
docker compose -f compose.yaml exec -T adapter alisa-ha-adapter health
```

A successful clean `revoke` exits silently with code **`0`**. In Broker mode, if local durable revocation succeeded while one or more thermostat writes were already handed off to HA or remained uncertain across the 150 ms drain window, `/revoke` returns HTTP `200` JSON (`{"revoked":true,"handed_off_in_flight":H,"uncertain_in_flight":U}`), prints a warning to `stderr`, and exits with code **`3`** — inspect physical heating state in HA directly before issuing another command. Repeating `revoke` is safe and keeps returning exit `3` until `permitTTL` after the first Broker frame received once the action budget has expired. Check `health` for `"linked": false` and `"callback_backlog": 0` even if HA/Broker downtime makes `health` exit with code `1`. Each invocation also closes pending pairing and discards unredeemed codes.

Exit code **`1`** means revocation is unconfirmed (exit **`2`** is reserved for invalid CLI arguments or Go panics). Verify the adapter is running and the socket is accessible. For a storage fault, keep the adapter offline, repair storage and perform [offline recovery](#6-offline-recovery) before restarting, even if the files appear clean. Rotate compromised upstream credentials at their issuers and start fresh pairing.

---

## 3. Health Monitoring & Troubleshooting

Inspect readiness over the private Unix socket (requires no config or secrets):

```sh
docker compose -f compose.yaml exec adapter alisa-ha-adapter health
```

Keep the JSON output private—it lists configured device IDs and HA selectors.

| Exit code | Private HTTP | Meaning |
| --- | --- | --- |
| `0` | `200` | Ready (`ha_connected: true`, `snapshot_ready: true`, `fault: ""`). An unlinked instance can still be ready. |
| `1` | `503` | Live but degraded. Inspect `fault`, `last_fault`, `ha_connected`, `snapshot_ready`, and `sources[]`. |
| `1` | No reply | Container stopped, wrong `ALISA_HA_RUNTIME_DIR`, or socket/directory permission error. |

### Fault Reference

Corrupt persisted thermostat approvals fail startup (`serve` exits nonzero before opening listeners or `/healthz`); inspect configured `min`/`max`/`step` or run [Offline Recovery](#6-offline-recovery). Live `/healthz` reports the normalized fault codes below (in `fault`, `last_fault`, and per-entry `sources[].fault`):

| `fault` value | Cause | Operator action |
| --- | --- | --- |
| `snapshot_pending` | Adapter is live, waiting for the first complete HA WebSocket snapshot. | Transient on startup/reconnect; inspect HA reachability if persistent. |
| `ha_unauthorized` | HA returned HTTP `401` or WS `auth_invalid`. Client permanently suspended retries to avoid HA IP bans. | Check HA token and [HA IP ban settings](https://www.home-assistant.io/integrations/http/#ip-filtering-and-banning), replace token file, restart container cleanly. |
| `ha_forbidden` | HA returned HTTP `403`. | Verify HA account permissions on configured entities. |
| `ha_unavailable` / `ha_timeout` | HA unreachable, timed out, or transport error; automatic exponential backoff (`1s`–`10s` with jitter) is active. | Check HA availability and network connectivity; no restart needed once HA returns. |
| `ha_tls` | HA TLS certificate verification failed. | Check `home_assistant.ca_file` expiry, issuer chain, and hostname in `home_assistant.url`. |
| `ha_subscription` / `ha_heartbeat` / `ha_redirect` / `ha_invalid_response` | HA refused `subscribe_entities`, stalled WebSocket pings, returned a disallowed `3xx` redirect, or sent an invalid/oversized payload. | Inspect HA URL/reverse proxy (no redirects permitted) and HA WebSocket logs. |
| `unit_pending` | Fresh WS subscription waiting for `GET /api/config` `°C` verification. | Transient during connect; if persistent, inspect HA `/api/config` reachability. |
| `incompatible_unit` / `incompatible_class` | HA installation or entity unit is not `°C`/`%`/`ppm`, or sensor `device_class` conflicts with the configured property. | Fix HA unit system or entity configuration. |
| `incompatible_metadata` / `unsupported_mode` | Thermostat missing `TARGET_TEMPERATURE`, `min_temp`/`max_temp`, compatible step, valid approval bounds, or in an unsupported/dual-target HVAC mode. | Run `check` and verify entity attributes in HA. |
| `missing_entity` / `missing_value` / `unavailable` | Configured HA entity or attribute is absent or currently `unavailable`/`unknown`. | Check device/integration health in HA; healthy fallbacks continue serving unaffected properties. |
| `out_of_range` / `invalid_value` | Sensor reading is non-numeric/outside Yandex bounds (`0..100`% humidity, `> 0` ppm CO₂), or active thermostat target is missing/non-numeric. | Inspect raw HA entity state/attributes for malformed readings. |
| `tls_reload_failed` | Periodic 1-minute TLS reload rejected replacement files; previous valid pair remains active. | Check `fullchain.pem` ordering (leaf followed by intermediates) and matching `privkey.pem` (`0600`/`0640`). |
| `tls_expired` | Currently serving public leaf certificate has expired. | Renew and replace `fullchain.pem` + `privkey.pem`; server reloads within 1 minute. |
| `broker_unauthorized` | Broker rejected the Adapter mTLS client certificate (`401` / SPKI not admitted or revoked). | Verify client cert SPKI and run `alisa-ha-broker admit-client --spki <64-hex>`. |
| `broker_disconnected` / `broker_unavailable` | Adapter cannot reach Broker or `/v1/stream` dropped; automatic backoff reconnect is active. | Check Broker service health, mTLS CA/certs, and DMZ↔BACKEND network path. |
| `broker_stream_conflict` | Broker rejected `/v1/stream` with `409 Conflict` because another stream is active. | Ensure only one Adapter instance is running against this Broker. |
| `broker_rate_limited` | Broker rejected stream/check requests with `429 Too Many Requests`. | Wait for the Broker rate-limit window to clear; check for crash-restart loops. |
| `broker_invalid_frame` | Broker sent a malformed or incompatible wire frame. | Verify Adapter and Broker are running compatible protocol versions (`v1`). |
| `storage_failure` | Live storage verification failed (external tamper, permission loss, disk error). Process exits nonzero. | Keep offline, diagnose storage, and run [Offline Recovery](#6-offline-recovery) if corrupted or revoking. |

### Action Logs

Each accepted action batch logs one `action_status` record. Match its `request_id` to the `public request` record for the HTTP status. `results` lists configured device IDs with the outcome observed from HA. `NOT_STARTED` means the adapter sent no write. A warning with `saved: false` means the final result is missing from the deduplication ledger. If its outcome is `DONE`, HA confirmed the change although Yandex may have received an error. Check disk latency if these warnings repeat.

---

## 4. Certificate Rotation, Upgrades, and Shutdown

### TLS Rotation
Replace `fullchain.pem` and `privkey.pem` (preferably atomically). The server polls every minute, performs a brief retry (`100ms`) if an external ACME hook writes cert and key non-atomically, logs `"tls_reloaded"` on change/recovery, and retains the previous valid pair if validation fails.

### Graceful Shutdown and Upgrades
1. Validate the new config with `check` before replacing the container.
2. Stop the running container with `SIGTERM` (`docker compose -f compose.yaml stop`). Compose provides a 30-second grace period; the adapter enforces a 25-second internal drain timeout across listeners, HA monitor, and storage writers.
3. Update `ADAPTER_IMAGE_ID` to the tested immutable digest and start the replacement container.
4. Confirm `health` returns exit `0` and `linked` / approvals survived cleanly.

---

## 5. Backups and Crash Behavior

- **Back up ONLY `state` (`state_dir`).** Exclude `installation` (`installation_dir`) from state backups so a stale state restore cannot silently match an old installation record.
- **Ordinary idle crashes and power cuts:** Because normal operation keeps `marker: "clean"` and advances `state.json` + `installation.json` atomically with `fsync`, an unexpected process crash (`SIGKILL`) or VM power loss between commits restarts cleanly from the last committed pair without losing the household link or narrowed thermostat approvals.
- **When startup refuses to boot (`ErrInvalid`):** Startup fails closed before opening any listener or contacting HA if:
  - A revocation was interrupted (`marker: "revoking"` in `installation.json`),
  - A commit was torn mid-write (mismatched `sha256` / `revision` or leftover `.tmp` staging file),
  - A state-only backup rollback occurred (mismatched `installation_id`, `revision`, or `sha256`),
  - Files are missing, corrupt, symlinked, hard-linked, unwritable, or have wrong permissions.

---

## 6. Offline Recovery

> **Warning:** `recover` permanently discards the household OAuth link, pending callbacks, deduplication records, and persisted thermostat approvals, issuing a brand-new `installation_id`. Never edit `installation.json` manually, never run `init` as a repair, and never automate `recover`.

Run offline recovery after any interrupted revocation, torn commit, corrupted storage, or **any backup/VM restore** (even when restoring both directories together):

1. **Isolate:** Stop the adapter and keep automatic restart disabled. Disconnect any restored VM from the live network before booting it so a restored pair cannot resume stale tokens or pending work.
2. **Audit:** Verify `state_dir` and `installation_dir` mounts are not swapped or mixed, check permissions (`0700`, `10001:10001`), inspect `adapter.yaml` limits and bindings, and rotate any potentially exposed secrets at their issuers.
3. **Run `recover` offline:**
   ```sh
   docker compose -f compose.yaml run --rm adapter recover --config /etc/alisa-ha-adapter/adapter.yaml
   ```
   Type `RECOVER` and press Enter when prompted. The command invalidates the old `installation.json` first, clears leftover `.tmp` files, creates a fresh installation ID with empty unlinked state (`marker: "clean"`), and verifies both files without making any network calls.
4. **Verify and resume:** For any incident in the segmented deployment, skip this step and return to [containment and verification](network.md#suspected-guest-compromise). For direct-client recovery, proceed only from a trusted host and image after isolation and any necessary credential rotation. Verify the approved mappings and narrowest trusted limits independently before resuming. Reconnect the VM to the network, run `check`, start `serve`, verify `health` reports `ready: true`, `linked: false`, and `callback_backlog: 0`, then re-link the household skill.

---

## 7. Log Retention

Configure Docker's local log driver to rotate at 10 MiB (max 3 files) and enforce a 7-day age purge at the log destination per [docs/specification.md](specification.md#retention-and-repository-safety).

---

## 8. Segmented HA Broker (`alisa-ha-broker`) Operations

In the segmented deployment ([ADR-0006](adr/0006-isolate-the-adapter-and-ha-broker.md), [ADR-0007](adr/0007-ha-broker-protocol-and-handoff.md)), `alisa-ha-broker` runs on the private BACKEND VM (`compose.broker.yaml`, `restart: "no"`) and `alisa-ha-adapter` runs on the DMZ VM in `broker:` mode (`examples/adapter-broker.yaml`) with **zero HA credentials, URLs, entities, or thermostat limits**. Both VMs must have an approved synchronized time source (NTP/chrony or host-synchronized RTC).

### 8.1 Migration from Direct v1 Mode

Before enabling `alisa-ha-broker` in production:
1. Issue a **brand-new dedicated non-admin HA bearer token** exclusively for `alisa-ha-broker` and place it in `$BROKER_HOME/secrets/ha_token` (`0640` with `root:10001` or `0600` with `10001:10001`).
2. **Revoke the prior direct-v1 HA token** in Home Assistant (which may still exist on the old DMZ VM, disk images, or backups).
3. Remove the old HA token file and HA CA from the adapter mounts. Remove `home_assistant:` and all HA entity/limit fields from the DMZ `adapter.yaml` and switch to `broker:` + logical `devices:` ([examples/adapter-broker.yaml](../examples/adapter-broker.yaml)).

### 8.2 Broker Host Directory Layout (`$BROKER_HOME`)

| Host directory (`$BROKER_HOME/...`) | Container path | Mount mode | Ownership & permissions | Contents |
| --- | --- | --- | --- | --- |
| `config` | `/etc/alisa-ha-broker` | Read-only | `root:10001`, dir `0750`, file `0640` | `broker.yaml` ([examples/broker.yaml](../examples/broker.yaml)) |
| `secrets` | `/run/secrets` | Read-only | `root:10001`, dir `0750`, file `0640` | `ha_token` |
| `tls` | `/run/tls` | Read-only | `root:10001`, dir `0750`, key `0640` | `broker.crt`, `broker.key`, `client-ca.crt`, `ha-ca.crt` |
| `state` | `/var/lib/alisa-ha-broker` | Read-write | `10001:10001`, dir `0700` | `state.json` (`0600`) |
| `installation` | `/var/lib/alisa-ha-broker-installation` | Read-write | `10001:10001`, dir `0700` | `installation.json` (`0600`) |

### 8.3 First-Time Provisioning & `confirm-limits`

Export `BROKER_HOME` on BACKEND and `ADAPTER_HOME` on the DMZ guest. Use absolute paths outside the checkout. Before connectivity checks, verify the site-specific private routing and certificate name mappings in [the network plan](network.md). The base Compose files publish no ports.

1. **Verify the tested Broker image.** Load the verified archive on BACKEND and use its recorded full image ID. Compare the output with the release record before starting either service. Compose expects the 64 hexadecimal digits without the prefix.
   ```sh
   printf 'Enter the verified Broker image ID > '
   read -r tested_id
   BROKER_IMAGE_ID="${tested_id#sha256:}"
   export BROKER_IMAGE_ID
   docker image inspect "sha256:${BROKER_IMAGE_ID}" --format '{{.Id}} {{.Os}}/{{.Architecture}} {{.Config.User}}'
   ```
   For an isolated local build only, obtain the full ID with `docker build --platform linux/amd64 --target broker --load --quiet .`. Never rebuild a release image for deployment.
2. **Initialize empty Broker storage offline** (starts with empty `allowed_spkis: {}` and empty `confirmed_thermostats: {}` — fail-closed):
   ```sh
   docker compose -f compose.broker.yaml run --rm broker init --config /etc/alisa-ha-broker/broker.yaml
   ```
3. **Verify HA connectivity read-only:**
   ```sh
   docker compose -f compose.broker.yaml run --rm broker check --config /etc/alisa-ha-broker/broker.yaml
   ```
4. **Start Broker (`restart: "no"`):**
   ```sh
   docker compose -f compose.broker.yaml up -d
   docker compose -f compose.broker.yaml exec -T broker alisa-ha-broker health
   ```
   For local runs outside Compose, set `ALISA_HA_BROKER_RUNTIME_DIR` to an existing absolute `0700` directory owned by the same user for `serve`, `health`, `admit-client`, `extend-rotation`, `revoke-client`, and `confirm-limits`.
5. **Admit the DMZ Adapter client SPKI** (compute `SHA-256` of `SubjectPublicKeyInfo`, 64 lowercase hex). Can also be run offline when Broker is stopped by passing `--config /etc/alisa-ha-broker/broker.yaml`:
   ```sh
   openssl x509 -in adapter-client.crt -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum
   docker compose -f compose.broker.yaml exec -T broker alisa-ha-broker admit-client --spki <64-hex>
   ```
6. **Review and explicitly confirm thermostat limits** (shows `installation_fp`, HA `entity`, configured bounds, and effective live ranges; offline thermostats remain write-blocked):
   ```sh
   docker compose -f compose.broker.yaml exec broker alisa-ha-broker confirm-limits
   ```
   Interactive confirmation requires a terminal on both stdin and stdout. For automation, review the displayed limits and supply the reviewed value with `--expect-digest <64-hex>`. Piping `CONFIRM` is refused.
7. **Provision DMZ Adapter in Broker mode.** Export the verified `ADAPTER_IMAGE_ID` without the prefix. Run `init` only for a fresh pair of empty directories.
   ```sh
   docker compose -f compose.yaml run --rm adapter init --config /etc/alisa-ha-adapter/adapter.yaml
   docker compose -f compose.yaml run --rm adapter check --config /etc/alisa-ha-adapter/adapter.yaml
   docker compose -f compose.yaml up -d
   docker compose -f compose.yaml exec -T adapter alisa-ha-adapter health
   ```

### 8.4 Proxmox `permitTTL` Calibration (Required Before Production Writes)

The provisional `limits.permit_ttl_ms: 100` default must be calibrated on the target Proxmox VM storage before enabling production thermostat writes:
1. Measure actual paired-store commit latency (`fsync` p99 on both DMZ and BACKEND VM disks under representative load).
2. Confirm `permit_ttl_ms` comfortably exceeds `p99(adapter_dispatch_fsync) + RTT(dmz↔backend)` while staying within the 100 ms wire ceiling (`MaxPermitTTL`), and record the measured values in your site rollout notes.

The Broker reserves a daily write before requesting the final POST permit. A crash can leave that slot charged for up to 24 hours plus the action budget and timestamp rounding. A rejected permit releases its reservation on normal completion.

### 8.5 Client Key & CA Rollover

Keep the public TLS and Broker client keys distinct at provisioning and during rotation. Broker health reports `tls_reload_failed` and `client_ca_reload_failed`. Adapter health reports `broker_tls_reload_failed`. The last validated credentials remain active on a reload error. Correct the mounted files and verify that the flags clear. Active Broker sessions expire at the earliest expiry in the verified client chain.

An interrupted online admission or extension can leave `pending_trust` set. If startup refuses the store or finalization reports a storage failure, stop the Broker and follow offline recovery before re-admitting clients. A normal restart cannot accept a pending candidate.

- **Start client SPKI rotation** (admits `<new>` as permanent and sets a bounded grace expiry on `<old>`, default `24h`, max `72h`):
  ```sh
  docker compose -f compose.broker.yaml exec -T broker alisa-ha-broker admit-client --spki <new-64-hex> --rotate-ttl 24h
  ```
- **Extend an active rotation window** (rejected for permanent or already-expired keys; hard cap 72 h from rotation start):
  ```sh
  docker compose -f compose.broker.yaml exec -T broker alisa-ha-broker extend-rotation --spki <old-64-hex> --ttl 24h
  ```
- **Multi-CA rollover:** Place `[old CA, new CA]` in `client-ca.crt` / `broker-ca.crt` (hot-reloaded every 5 s), rotate leaves, then remove the old CA; Broker immediately severs live connections chained to the removed CA.

### 8.6 Emergency Client Containment & Broker Offline Recovery

- **Online containment (revokes all clients by default, or one explicit `--spki`):**
  ```sh
  docker compose -f compose.broker.yaml exec -T broker alisa-ha-broker revoke-client
  ```
  | Exit code | Meaning |
  | --- | --- |
  | `0` | Revoked in memory, active connections severed, and persisted cleanly (`writes_already_handed_off == 0`). |
  | `3` | Revoked and persisted, **but `writes_already_handed_off > 0`** — verify physical HA heating state directly. |
  | `1` | Failure, `404` unknown SPKI, control-socket EOF, or **`persisted: false`**. On `persisted: false`, Broker latches terminal failure and stops (`restart: "no"`); **do not restart** until running offline `recover` and revoking the HA token if storage integrity is uncertain. |
  | `2` | Invalid CLI arguments or Go panic. |
- **Offline revocation (when Broker is stopped):**
  ```sh
  docker compose -f compose.broker.yaml run --rm broker revoke-client --config /etc/alisa-ha-broker/broker.yaml
  ```
- **Offline Broker recovery** (mandatory after any `persisted: false` revocation, torn commit, `"revoking"` marker, or **any Broker VM snapshot restore**):
  ```sh
  docker compose -f compose.broker.yaml run --rm broker recover --config /etc/alisa-ha-broker/broker.yaml
  ```
  Type `RECOVER` to confirm. `recover` rotates `fp_key` (changing `installation_fp`, which forces fresh Yandex household re-linking on Adapter), clears `allowed_spkis: {}`, and locks all thermostat writes (`confirmed_thermostats: {}`) until re-admitted and re-confirmed.

  The warning count covers matching actions in flight at the revocation cutoff, including a handoff that completes during the dispatch barrier. Previously completed actions and other client keys are excluded. Once admission closes, persistence continues even if the CLI disconnects. Treat a missing acknowledgement as unconfirmed and follow the recovery instructions.

### 8.7 Off-VM Broker Audit Sink (`virtio-serial`)

Check the private Broker health counters after startup and during operations. `dropped_log_entries` covers both queues and `dropped_audit_entries` covers the client queue. Both count queue drops and failed or short writes. `operator_write_failures` and `audit_write_failures` isolate the sink failures since startup. On any increase, check the corresponding collector and preserve the available evidence. Counters cannot prove delivery beyond the local writer.

In production Proxmox deployments, forward `alisa-ha-broker`'s Tier 1 operator control logs (`stderr`) and Tier 2/3 client action & aggregated refusal audit logs (`stdout`) off the BACKEND VM via an **unidirectional hypervisor-attached `virtio-serial` device** into two separate, size-bounded rotating host files (e.g., dedicated operator audit file + 50 MiB bounded client audit file), isolated from HA VM storage.

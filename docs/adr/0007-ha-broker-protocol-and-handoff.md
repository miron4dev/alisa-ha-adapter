# 7. Private HA Broker (`alisa-ha-broker`) wire protocol, authorization handoff, and storage split

**Status** — Accepted, 25 December 2026 · **Context** — [MIR-48](https://linear.app/miron4dev/issue/MIR-48/checkpoint-b-demonstrate-authenticated-russian-voice-control), [ADR-0006](0006-isolate-the-adapter-and-ha-broker.md), [Network design](../network.md)

This record defines the wire protocol (`v1`), cross-process authorization handoff, client admission and containment model, configuration split, keyed identity binding, resource limits, non-blocking audit logging, and durable storage boundary between the internet-facing `alisa-ha-adapter` (DMZ) and the private privilege-separation broker `alisa-ha-broker` (BACKEND). The existing direct-HA v1 mode in `alisa-ha-adapter` remains unchanged and supported alongside Broker mode.

## Context

[ADR-0006](0006-isolate-the-adapter-and-ha-broker.md) separates the internet-facing Yandex Smart Home adapter (DMZ) from Home Assistant (HOME) with a private **HA Broker** (`alisa-ha-broker`, BACKEND) so that a compromised DMZ adapter holds no HA token, no HA entity mappings, and no route to HA or host management.

Splitting one process into two requires resolving six safety obligations before implementation:

1. **Final authorization handoff without exporting the bearer (B30 & ADR-0002/0003).** In single-process v1, `oauth.Service.Dispatch` rechecks the original Yandex bearer under the OAuth and store locks immediately before dialing and immediately before the first HTTP bytes leave the TLS socket for preliminary `GET` (`G0`), service `POST`, and confirming `GET` (`G`). OAuth token rotation invalidates the original bearer without canceling the HTTP request context. Across two VMs, all grant-invalidation paths (local `/revoke`, `/unlink`, rotation, expiry, `UNKNOWN_USER`, replay, link replacement, and B28 `installation_fp` change) must cover **every** HA-touching stage (`G0`, `POST`, and confirming `G`), actively cancel broker actions via a dedicated wire frame, treat only an explicit Broker `action_result{handed_off}` (never a bare TCP/WebSocket EOF) as clearance, wait boundedly so offline `/revoke` never hangs, and explicitly surface both already-handed-off and uncertain writes to the operator.
2. **Non-malleable, unified client trust and fail-closed containment.** Full-certificate SHA-256 denylists fail under X.509 CA signature re-encoding and leave alternate unexpired certificates for the same SAN valid. Admission must use a single atomic `TrustSnapshot` (admitted SPKIs with expiries + trusted CA digests + monotonic revocation epoch), enforce trust on **every** connection and **every** stream push (including `/v1/check`, tracked from `Accept()`, with keep-alives disabled), register connections only *after* TLS 1.3 `CertificateVerify` proves key possession, place the bounded rotation expiry on the **old** key, execute in-memory revocation without waiting on disk-bound control locks, check `Epoch` on every competing trust mutation, sever raw TCP sockets *after* releasing all locks, support offline revocation when Broker is stopped, and run with `restart: "no"` so a failed disk persistence cannot resurrect a revoked key on restart.
3. **Fail-closed initialization, migration, and positive write confirmation.** Both `init` (including migration from direct v1, which also requires issuing a fresh HA token and revoking the old v1 token) and destructive `recover` must start with an empty client allowlist and an empty positive `confirmed_thermostats` map (`device_id -> mapping_fp`) so new, changed, rebuilt, or previously offline thermostats cannot write until explicit operator confirmation bound to `(installation_fp, device_id, mapping_fp, effective_range)`.
4. **Independent policy, hostile-adapter dial/stream/action bounds, and non-blocking flood-proof audit logs.** Broker must enforce pre-authentication TCP limits (`limitedListener`), per-route concurrency caps, non-refundable HA dial tokens consumed *before* every `*_dial` (preventing dial-only TLS handshake floods), confirming-`GET` reservation before `post_dial`, restart-safe short-term and daily write limits, rate limits on both `/v1/stream` opens and `action_start`, and a three-tier **non-blocking** audit log with bounded host quota via unidirectional `virtio-serial`.
5. **Keyed, revert-proof installation and mapping binding (B28 and B29).** Both `installation_fp` and `mapping_fp` must use `HMAC-SHA256` with a Broker-only random `fp_key` plus persisted monotonic generation counters (`ha_generation` and per-device `mapping_generation`, preserved even across device removal) so offline `A → B → A` HA reverts and `M1 → M2 → M1` mapping reverts never revive stale links or cached replies.
6. **Certificate lifecycle, mandatory time sync, and strict EKU/CA validation.** Empty CA bundles must fail closed (never falling back to Go's `nil` system trust pool), `ExtKeyUsageClientAuth` / `ExtKeyUsageServerAuth` must be checked explicitly, trust expiry (`min(NotAfter, spkiExpiry)`) must be enforced both via timer and synchronously on every stream push/request/permit, removing an old CA must sever live connections chained to it, and the Broker VM requires a synchronized time source for certificate, SPKI, and daily-limit clocks.

## Decision

### 1. Process and configuration split

Introduce a second static Linux `amd64` binary, `cmd/alisa-ha-broker`, sharing `internal/homeassistant`, `internal/device`, `internal/device/climate`, `internal/device/thermostat`, and `internal/storage` primitives, while keeping `cmd/alisa-ha-adapter`'s existing `home_assistant:` direct mode intact.

| Responsibility | `alisa-ha-adapter` (DMZ, Broker mode) | `alisa-ha-broker` (BACKEND) |
| --- | --- | --- |
| Credentials held | Public TLS key, OAuth client secret, Dialogs notify token, Broker mTLS client key, Broker CA | Fresh dedicated HA bearer token, HA CA, Broker mTLS server key, Client CA, random 256-bit `fp_key` |
| Credentials forbidden | HA token, HA URL, HA CA, raw HA `entity_id`s, `fp_key` | Yandex OAuth secrets, Dialogs token, bearer tokens, Yandex `X-Request-Id`s |
| Device configuration | Logical catalog: `id`, `type`, `name`, `room`, sensor `properties` list (no HA selectors or entity IDs) | Authoritative HA mapping: required `home_assistant.installation_id`, `id`, `type`, HA `entity`/selectors, household `[min, max, step]`, dial/read/write/daily rate limits |
| Durable `0700` store | OAuth grant families, action deduplication ledger (`Requests`), callback queue, committed `installation_fp`, cached narrowed approvals for discovery | Random `fp_key`, `ha_generation` + `last_ha_identity_hash`, per-device `mapping_generation` + `last_mapping_hash` (retained across removals), admitted SPKI allowlist with `{expiry, rotation_started}`, positive `confirmed_thermostats` map (`device_id -> mapping_fp`), authoritative narrowed `Approvals`, per-thermostat `last_write_unix` + 24 h write window |
| Runtime control socket (`os.Root`) | `/healthz`, `/link`, `/revoke` | `/healthz`, `/admit-client`, `/extend-rotation`, `/revoke-client`, `/confirm-limits` |
| Backend mode selection | `home_assistant:` **or** `broker:` (strictly mutually exclusive; validated at config load; never falls back to direct HA) | Always connects to configured HA origin; container runs with `restart: "no"` |

In Broker mode, `alisa-ha-adapter` validates its logical device catalog at startup (including worst-case 5,000-byte discovery preflight) and rejects any HA fields (`home_assistant`, `devices[].entity`, `devices[].min/max/step`, or selector objects under `properties`).

**Migration from direct v1:** Before deploying `alisa-ha-broker`, the operator **must** issue a brand-new dedicated non-admin HA bearer token exclusively for `alisa-ha-broker` and revoke the prior v1 HA token in Home Assistant (which may still exist on the old DMZ VM, disk images, or backups).

### 2. Mutual TLS transport, unified `TrustSnapshot`, and containment

All Adapter-to-Broker communication runs over HTTPS/1.1 and WebSocket (`github.com/coder/websocket`) with strict mutual TLS:

- **TLS 1.3 only** (`MinVersion: tls.VersionTLS13`) on both client and server.
- **No session resumption:** `SessionTicketsDisabled: true` on the Broker server and `ClientSessionCache: nil` on the Adapter client so a revoked client can never resume an earlier session.
- **Separate non-empty private PKI:** `client_ca_file` (Broker), `broker.ca_file` (Adapter), and `home_assistant.ca_file` (when configured) are parsed into dedicated `*x509.CertPool` instances and **must contain at least one valid X.509 certificate**; an empty or unparseable CA file is a hard startup/reload error and never falls back to `nil` (system roots).
- **No HTTP keep-alive on Broker HTTPS:** Broker calls `http.Server.SetKeepAlivesEnabled(false)` (and Adapter sets `DisableKeepAlives: true` on its `/v1/check` client) so `/v1/check` never reuses an older TLS connection after revocation or expiry.
- **Single atomic `TrustSnapshot` (SPKIs + expiries + CA roots + revocation epoch):**
  - Broker publishes an immutable `TrustSnapshot` via `trust atomic.Pointer[TrustSnapshot]` containing:
    - `Epoch uint64` (monotonic counter incremented under `admissionMu` on every `revoke-client` and CA removal),
    - `Allowed map[Digest]spkiEntry` where `spkiEntry = { Expiry int64, RotationStarted int64 }` (`Expiry == 0` means permanent),
    - `Roots *x509.CertPool` and `RootDigests map[Digest]struct{}` (SHA-256 digests of every currently trusted CA certificate in `client_ca_file`).
  - A connection is authorized under `snap := trust.Load()` at wall-clock `now` if and only if:
    1. `spki` is present in `snap.Allowed`,
    2. `entry.Expiry == 0 || now < entry.Expiry`,
    3. the current time precedes the earliest expiry in the verified chain, and
    4. `rootCADigest` is present in `snap.RootDigests`.
- **Pre-handshake vs. post-handshake enforcement (TLS 1.3 `CertificateVerify` ordering):**
  - Inside TLS `VerifyConnection` (which executes *before* TLS 1.3 `CertificateVerify` proves client key possession), Broker performs early rejection only: requires `tls.RequireAndVerifyClientCert`, `slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth)` (rejecting empty EKU lists), exact `allowed_client_dns` SAN `DNSName` (never wildcard), and current `TrustSnapshot` authorization. **`VerifyConnection` never registers a connection or modifies `/v1/stream` state.**
  - On the Adapter client, `VerifyConnection` verifies Broker's chain against `broker.ca_file`, exact `ServerName` matching normalized `broker.url`, `slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth)`, and `now < leafNotAfter`.
  - **Strictly after `tls.Conn.HandshakeContext` succeeds** (proving key possession), Broker enters the post-handshake admission step under `admissionMu`: re-checks the full `TrustSnapshot` (catching any revocation, SPKI expiry, or CA removal that occurred during the handshake), registers `(rawConn, spki, rootCADigest, leafNotAfter, entry.Expiry, cancelFunc)` in the active connection registry, and arms a close timer for **`min(leafNotAfter, entry.Expiry)`** (ignoring `entry.Expiry == 0`).
  - Broker also re-checks `trust.Load()` synchronously at **every** HTTP request (`/v1/stream`, `/v1/actions`, `/v1/check`), **before every frame written to `/v1/stream`**, on every permit step, and inside `PreWrite` under `stream.dispatch.RLock()`.
- **Tracked pre-auth listener (`limitedListener`):**
  - Broker wraps its TCP listener in a bounded `limitedListener` (mirroring `internal/yandex/server.go:153`, `maxBrokerConns = 16`) that enforces the global pre-authentication connection cap and tracks every accepted **raw TCP `net.Conn`** from `Accept()` until `Close()`.
- **Key rotation with bounded expiry on the OLD key and durable pruning:**
  - An empty allowlist admits **no clients**. At most **2** active SPKIs may be admitted simultaneously.
  - **Automatic durable pruning of expired keys:** Whenever an expiring SPKI reaches `now >= entry.Expiry` (checked at `serve` startup, on expiry timer, and before `admit-client` checks the 2-slot cap), Broker removes it from both `TrustSnapshot` and disk so it frees the rotation slot and can never revive if the VM clock steps backward. **Pruning holds `controlMu` throughout. It removes expired entries under `admissionMu`, then persists `Allowed` as read from `trust.Load()` at that moment.**
  - Initial admission (empty allowlist): `alisa-ha-broker admit-client --spki <key>` admits `<key>` as permanent (`Expiry = 0, RotationStarted = 0`).
  - Rotation (1 key already admitted): `alisa-ha-broker admit-client --spki <new> --rotate-ttl 24h` (default `24h`, maximum `72h`) admits **`<new>` as permanent (`Expiry = 0`)** and updates the **existing `<old>` key**:
    - `old.RotationStarted` is set to `now` if previously `0` (preserved if already rotating);
    - `old.Expiry` is set to **`min(old.Expiry, now + rotate_ttl)`** when `old.Expiry > 0` (so repeating `admit-client` can never silently extend an expiring key), or `now + rotate_ttl` if previously permanent, updating `<old>`'s active connection timers immediately.
  - Explicit grace extension: `alisa-ha-broker extend-rotation --spki <old> --ttl <duration>` rejects permanent or already-expired keys (`old.Expiry == 0 || now >= old.Expiry` → `409 Conflict`, never reviving an expired key) and enforces `new_expiry <= old.RotationStarted + 72h`.
  - Trade-off: if deployment of the new key fails and is neither rolled back nor extended before `<old>`'s expiry, Adapter connectivity stops after the grace window (fail-closed).
  - Because `installation_fp` and OAuth grants do not depend on client certificates, routine leaf/CA rotation preserves the household link.
  - **Broker server leaf rollover:** Hot-reloaded from disk (retaining last valid pair on error, mirroring `internal/yandex`).
  - **CA rollover:** `client_ca_file` and `broker.ca_file` accept multi-CA PEM bundles (`[old CA, new CA]`). When `client_ca_file` reloads, Broker acquires `admissionMu`, clones the latest `TrustSnapshot`, updates **only `Roots` and `RootDigests`** (never altering `Allowed`), increments `Epoch` if any CA was removed, publishes the new `TrustSnapshot`, and immediately severs every active or post-handshake connection chained to a removed CA (raw TCP close).
- **Zero redirects:** Both Adapter→Broker and Broker→HA enforce `http.ErrUseLastResponse`.
- **Non-blocking memory-first containment (`POST /revoke-client` online + `alisa-ha-broker revoke-client -config <path>` offline):**
  - Accepts `target: "all"` (default — works even when the DMZ VM is powered off or isolated) or an explicit `--spki <64-hex>`.
  - **Field-scoped `TrustSnapshot` updates and `Epoch` discipline (zero delay from disk-bound control operations, zero resurrection race):**
    - Under `admissionMu`, **every** trust mutation reads the latest `cur := trust.Load()`, clones it, and modifies **only its own field** (CA reload updates only `Roots`/`RootDigests`; SPKI mutations update only `Allowed`).
    - `revoke-client` steps 1–3 **never acquire `controlMu`**, so a slow or blocked disk commit in `admit-client` or `extend-rotation` cannot delay closing admission or severing connections.
    - Under `controlMu`, admission and extension derive both the epoch and the allowlist from the same immutable in-memory snapshot. They stage the candidate on disk with `pending_trust: true`. Startup rejects a pending store.
    - Under `admissionMu`, publish only the new allowlist if the epoch still matches and the original rotation window being extended has not expired, retaining any concurrent CA additions. On mismatch, leave the current snapshot intact. Release `admissionMu` before disk I/O.
    - While still holding `controlMu`, persist the authoritative allowlist and clear the pending flag independently of CLI cancellation. Return `409 Conflict` only after a successful rollback. A failed final commit triggers a terminal storage fault, an operator audit record and HTTP 500 requiring recovery.
  - Online execution order ([specification.md §5](../specification.md#revocation-and-dispatch)):
    1. **Without `controlMu`**, acquire `admissionMu`: remove matching SPKI(s) from `Allowed` (cloning the latest `TrustSnapshot` and updating only `Allowed` + `Epoch++`), publish via `trust.Store(next)`, and scan **both** `Allowed` and the active-connection registry (so an already-expired SPKI with a live `/v1/stream` is still found and severed; also include all still-handshaking raw TCP conns when `target == "all"`). Collect matching `(rawConn, cancelFunc)` entries, remove them from the registry, and release `admissionMu`.
    2. **With all locks released (and without waiting on `stream.dispatch` or `controlMu`):** invoke every collected `cancelFunc()` and close every collected **raw TCP `net.Conn`** (`SetDeadline(time.Unix(1, 0))` + `rawConn.Close()` — never `tls.Conn.Close()`, avoiding 5 s send-buffer stalls).
    3. **Without `controlMu`**, briefly acquire and release `stream.dispatch.Lock()` (nanosecond barrier with zero I/O; **`admissionMu` is never acquired inside `stream.dispatch.RLock()`**) so any in-flight `PreWrite` already inside `stream.dispatch.RLock()` completes before snapshotting `writes_already_handed_off`. Count only actions in flight for the affected keys at step 1. Keep their handoff flags through the barrier, even if cancellation has already finished the worker.
    4. Continue independently of the CLI connection. Acquire `controlMu`, read the **current authoritative in-memory `Allowed`** (from `trust.Load()`, plus checking whether disk held a raced entry for `--spki`), and persist it to Broker's paired `0700` store via the two-phase `"revoking"` protocol ([ADR-0003](0003-storage-revoking-marker-and-ha-transport.md)). **Only after step 4 completes**: if an explicit `--spki` matched nothing in memory, active connections, or disk, return **`404 Not Found`** (CLI exit `1`).
    5. Push an operator control audit record to the dedicated non-blocking operator reserve channel (**never waiting on log flush**).
    6. Response JSON always reports `{ "persisted": bool, "removed": int, "connections_closed": int, "writes_already_handed_off": int, "admitted_remaining": int }`. The `alisa-ha-broker revoke-client` CLI exits **`0`** when `persisted: true && writes_already_handed_off == 0`, exits **`3`** (warning to `stderr`) when `persisted: true && writes_already_handed_off > 0`, and exits **`1`** on failure (`2` remains reserved for CLI argument errors and Go panics).
    7. **Persistence failure vs. CLI socket EOF:** If Broker's disk commit fails (`persisted: false`), **Broker** latches terminal failure (admission permanently closed, listeners stopped, exits nonzero under `restart: "no"`) and returns **HTTP `500`** with `persisted: false` and `action_required: "run_recover_and_revoke_ha_token"`. Separately, in the **`alisa-ha-broker revoke-client` CLI** only, any control-socket EOF without a complete `persisted: true` response is treated identically to `persisted: false` (CLI exits `1` and warns the operator, without halting Broker on a client disconnect). After any `persisted: false` failure, the operator **must** run offline `alisa-ha-broker recover` before restarting and revoke/rotate the HA token if storage integrity is uncertain.
  - **Offline `alisa-ha-broker revoke-client -config <path> [--spki <hex>|all]`:** Acquires exclusive `flock` on the stopped Broker's `0700` store (failing if `serve` holds the lock) and durably removes target SPKIs via the two-phase `"revoking"` protocol.

### 3. Broker durable store, `init`, `recover`, and `confirm-limits`

Broker maintains its own paired `0700` directories (`state_dir` + `installation_dir`, exclusive `flock`, atomic rename + `fsync`, `"clean"`/`"revoking"` marker, strict `encoding/json/v2` with `RejectUnknownMembers(true)`), separate from Adapter's store and never writable by Adapter.

Persisted Broker state contains:
- `fp_key`: 256-bit cryptographically random HMAC key.
- `ha_generation` (`uint64`) and `last_ha_identity_hash`: monotonic HA installation counter and HMAC of `(normalized_ha_origin, ha_installation_id)`.
- `mappings`: per-device `{ mapping_generation uint64, last_mapping_hash Digest, present bool }`. **Removed devices retain their `mapping_generation` entry** (with `present: false`) so removing and later re-adding the same `device_id` with its previous HA entity increments `mapping_generation` and produces a fresh `mapping_fp`.
- `allowed_spkis`: map of admitted SPKI digests to `{ expiry int64, rotation_started int64 }` (max 2 entries).
- **`confirmed_thermostats` (positive write allowlist):** `map[device_id]mapping_fp`. A thermostat write is permitted **if and only if** `confirmed_thermostats[device_id] == current_mapping_fp` (checked lock-free via atomic snapshot inside `PreWrite`). Any new, changed, rebuilt, removed-and-re-added, or previously offline thermostat is absent from this map and therefore **write-blocked by default** (`outcome: "not_sent"`, `code: "DEVICE_UNREACHABLE"`, `err_kind: "writes_locked"`).
- `approvals`: authoritative map of narrowed `thermostat.Approval` per logical device ID.
- `write_windows` contains bounded sliding 24-hour timestamps. Before requesting the POST write permit, reserve one slot durably through the end of the action budget, rounded up to seconds. Settle only this slot with the actual debit time, releasing it on a denied permit. A crash leaves the conservative charge in place. The newest retained timestamp seeds the cold limiter.
- The stream, action completion and confirmation paths read live approvals under the store writer. A replacement mapping drops write confirmation and retains household restrictions for unchanged configured limits. Adapter commands pin the installation and mapping when preparing the ledger entry. A discarded pending entry finishes as a mapping conflict.

Lifecycle commands for `cmd/alisa-ha-broker`:
- **`init --config <path>`:** Requires two empty `0700` directories. Generates a fresh random `fp_key`, sets `ha_generation = 1`, seeds `last_ha_identity_hash` and per-device `mappings` (`mapping_generation = 1`), sets `allowed_spkis: {}` (fail-closed), **`confirmed_thermostats: {}`** (all thermostats write-blocked until explicitly confirmed), clears `approvals`, and writes `marker: "clean"`.
- **`recover --config <path>`:** Destructive offline recovery (requires explicit terminal confirmation). Discards torn, corrupt, or `"revoking"` files, generates a **fresh** random `fp_key` (**which changes `installation_fp` and therefore requires fresh Yandex household re-linking on Adapter**), resets `ha_generation = 1` and `mapping_generation = 1`, sets `allowed_spkis: {}`, **`confirmed_thermostats: {}`**, and clears `approvals`. **Mandatory operational rule:** run `recover` after *any* Broker VM snapshot restore or after any `persisted: false` revocation failure before starting `serve`.
- **`confirm-limits` (Unix control socket):**
  1. Queries Broker (`GET /confirm-limits`, private Broker Unix socket only — never exposed to DMZ) for `installation_fp` and each thermostat's `(device_id, entity, mapping_fp, configured_limits, observed_ha_range, effective_range, online, confirmed)` plus a canonical `limits_digest = SHA-256(installation_fp || sorted ready entries)`.
  2. Displays the exact `installation_fp` prefix, mapped HA `entity` (`climate.*`), and per-thermostat ranges to the operator's terminal; offline/unverified thermostats are explicitly listed as **excluded (remaining unconfirmed / write-blocked)**.
  3. Requires explicit confirmation (interactive TTY or `--expect-digest <64-hex>`) and posts `{ "limits_digest": "<64-hex>", "devices": [...] }` to `POST /confirm-limits`.
  4. Broker re-computes `limits_digest` from current live state under lock: if it matches, Broker persists the confirmed `approvals` and records `confirmed_thermostats[device_id] = current_mapping_fp` **only** for those confirmed thermostats. Any thermostat that was offline, newly added, or changed remains write-blocked until explicitly confirmed.
- **`check --config <path>`:** Validates Broker config, HA origin/CA/token, non-empty CA bundles, mTLS certs, and performs read-only HA source inspection (zero writes).
- **`serve --config <path>`:** Opens paired store (failing closed on `"revoking"`, torn commit, or corruption); compares configured HA identity against `last_ha_identity_hash` (if changed, atomically increments `ha_generation++`, clears `approvals` and `confirmed_thermostats`, and commits before opening mTLS); compares each configured device against `mappings[id]` (if removed, marks `present: false` while retaining `mapping_generation`; if newly added after prior removal or mapping hash changed, increments `mapping_generation++`, removes `id` from `confirmed_thermostats`, and commits); starts the dedicated Unix control socket, HA stream, and mTLS server; drains cleanly on shutdown.
- **`health`, `admit-client`, `extend-rotation`, `revoke-client`, `confirm-limits`:** Thin CLI wrappers over Broker's private Unix control socket (plus offline modes for `revoke-client` and `admit-client`).

### 4. Keyed, revert-proof installation and mapping fingerprints (B28 and B29)

Both fingerprints use `HMAC-SHA256` with Broker's 256-bit random `fp_key` (never exported to Adapter), eliminating offline dictionary guessing of HA URLs, installation IDs, or entity IDs:

- **Installation fingerprint (`installation_fp`, 64-char lowercase hex):**
  $$\text{installation\_fp} = \text{HMAC-SHA256}\!\left(\text{fp\_key},\; \texttt{"alisa-ha-broker/installation/v1\textbackslash x00"} \parallel \text{ha\_generation} \parallel \texttt{"\textbackslash x00"} \parallel \text{normalized\_ha\_origin} \parallel \texttt{"\textbackslash x00"} \parallel \text{ha\_installation\_id}\right)$$
  `ha_installation_id` is a **required** operator-provisioned identifier (`home_assistant.installation_id`) in `alisa-ha-broker`'s YAML config (startup fails if omitted); the operator changes it when replacing HA behind an unchanged URL. Because `ha_generation` increments monotonically on every HA identity change persisted at Broker startup, an offline `A → B → A` switch while Adapter is stopped produces `ha_generation = 3 != 1`, yielding a distinct `installation_fp` that forces durable revocation when Adapter reconnects. Equivalent normalized origins and routine cert/token rotations leave `ha_generation` unchanged.
- **Device mapping fingerprint (`mapping_fp`, 64-char lowercase hex):**
  $$\text{mapping\_fp} = \text{HMAC-SHA256}\!\left(\text{fp\_key},\; \texttt{"alisa-ha-broker/mapping/v1\textbackslash x00"} \parallel \text{device\_id} \parallel \texttt{"\textbackslash x00"} \parallel \text{mapping\_generation} \parallel \texttt{"\textbackslash x00"} \parallel \text{device\_binding\_json}\right)$$
  Because `mapping_generation` is retained even across device removals and incremented on every mapping change or re-addition, an offline `M1 → M2 → M1` switch or remove-and-re-add while Adapter is stopped produces a distinct `mapping_fp`, preventing stale cached action results or projections from reviving ([architecture.md](../architecture.md)).

**Adapter behavior before `installation_fp` confirmation and on mismatch:**
- `installation_fp` is **confirmed** only upon receiving a valid initial `snapshot` frame (`protocol_version == 1`) over an authenticated `/v1/stream` mTLS connection (or valid `/v1/check` during offline `check`). Any disconnect clears live confirmation until the next verified stream snapshot arrives.
- **While `installation_fp` is unconfirmed:**
  - `POST /link` is refused; any active pairing window whose Broker confirmation drops closes/rejects `POST /oauth/authorize` without issuing a code.
  - `POST /oauth/token` runs **full client authentication, request/PKCE validation, and refresh/code replay detection first** ([specification.md §5](../specification.md#oauth-replay-retention)): a detected replay immediately and durably revokes the grant family (`400 invalid_grant`). Only after passing client auth and replay checks does token issuance/rotation fail closed with `503` (`temporarily_unavailable`).
  - `GET /v1.0/user/devices` (discovery) fails closed with `503`.
  - `POST /v1.0/user/devices/query` and `POST /v1.0/user/devices/action` (including cached action replays) return `DEVICE_UNREACHABLE`; callbacks are suspended.
  - `POST /v1.0/user/unlink` and local `POST /revoke` remain operational offline.
- **On confirmed `installation_fp` mismatch (B28):** Adapter binds grants to `SHA-256(adapter_install_id || broker_origin || "\x00" || installation_fp || "\x00" || skill_id || "\x00" || oauth_client_id)` and persists the committed `installation_fp`. When Broker confirms a different `installation_fp`, Adapter executes the unified grant invalidation and Broker-confirmed drain path (two-phase `"revoking"`), clears `Requests` and `Notifications`, closes pairing, and commits the new `installation_fp` before serving requests.
- **On `mapping_fp` change under the same `installation_fp` (B29):** The link survives; Adapter discards affected pending/cached action entries (retaining `Discarded: true` markers for the 10-minute window) and drops obsolete queued notifications for that device while preserving unchanged sibling devices.

### 5. Wire protocol (`v1`) and hostile-adapter resource limits

All JSON frames are decoded strictly with `encoding/json/v2` and `RejectUnknownMembers(true)`, bounded to 64 KiB for stream snapshots and 16 KiB for action/permit/cancel frames. Unknown protocol versions, unknown message types, or malformed frames close the connection immediately.

#### 5.1 Broker ingress, stream, dial, read, and write limits

Broker enforces all limits independently of Adapter:

- **Dedicated control socket:** The private Unix control server runs independently of the mTLS server with its own connection cap so mTLS traffic can never starve `/revoke-client`, `/healthz`, or `/confirm-limits`.
- **Pre-authentication and per-route connection limits:**
  - Pre-auth TCP cap via `limitedListener`: `maxBrokerConns = 16` total active + handshaking TCP sockets.
  - Post-auth route caps:
    - `/v1/stream`: max **1** active stream; a second authenticated `/v1/stream` attempt while an active stream exists is **rejected with `409 Conflict`** (aggregated in refusal buckets, no silent takeover); stream opens are rate-limited to **6 opens/min, burst 2** (cold start, excess `429 Too Many Requests` aggregated in refusal buckets); every stream frame write has a strict **2-second write timeout**.
    - `/v1/actions`: max 8 concurrent actions (`maxBrokerActions = 8`), plus an admitted-client **`action_start` rate limiter** (default 30 requests/min, **burst 8** matching `maxBrokerActions` so a full 8-device batch is not partially rejected; excess rejected immediately with `DEVICE_BUSY` and aggregated in refusal buckets).
    - `/v1/check`: max 2 concurrent requests, rate-limited to 10/min (burst 2), answered directly from Broker's live HA snapshot (**0 extra HA dials**).
  - Timeouts: TLS handshake 3 s, HTTP headers 2 s, `action_start` read 500 ms, WebSocket heartbeat 10 s ping / 5 s pong, `permit_reply` read bounded by `permitTTL` (provisional initial default **100 ms**, clamped to remaining budget; **must be calibrated and confirmed on the target Proxmox VM before production deployment**, as development Mac `fsync` measurements of 26–45 ms are not representative of the target hypervisor/storage).
- **Non-refundable HA dial limiter + restart-safe read/write/daily limiters:**
  - **Non-refundable HA dial limiter:** per-thermostat **20 dials/min, burst 4** and global **30 dials/min, burst 16** (allowing an 8-thermostat batch with `POST` + confirming-`GET` reservation without partial batch failure), starting cold (`0` burst tokens on startup). **Consumed atomically BEFORE dialing HA** on every `g0_dial`, `post_dial`, and `g_dial` — **never refunded** if the adapter subsequently denies `*_write` (eliminating dial-only TLS handshake floods against HA).
  - **Confirming-`GET` reservation before `post_dial`:** Before `post_dial`, Broker atomically consumes 1 non-refundable dial token for `POST` AND reserves 1 confirming-`GET` dial+read slot (refunded only if `G` is not needed; the `POST` dial token itself is never refunded). Thus Broker's own limiters never turn an accepted `POST` into `OutcomeUncertain`.
  - **Per-thermostat short-term write (`POST`) limiter:** configurable (default 6 writes/min, burst 2), starting **cold** (`0` burst tokens on startup) and seeded with the newest persisted write timestamp. Checked without spending before `post_dial`; consumes **1 token** atomically inside `PreWrite` immediately before `handedOff = true` (valid no-ops and failed dials consume 0 write tokens).
  - **Per-thermostat daily write cap:** configurable (default 100 writes / 24 hours), persisted across restarts in `write_windows`, checked alongside the short-term write limiter.
  - **Mandatory time synchronization (both VMs):** Because OAuth token expiry and Broker certificate validity depend on Adapter's clock ([specification.md §7](../specification.md#7-implementation-and-operations)) and SPKI rotation TTL, certificate `NotAfter`, and the 24-hour daily write cap depend on Broker's clock, an approved time source (UDP 123 or host-synchronized RTC/chrony, [docs/network.md §Connection policy](../network.md#connection-policy)) is **mandatory for both VMs**. Short-term intervals (`permitTTL`, per-minute limiters) use monotonic clocks.

#### 5.2 Read-only state stream (`GET /v1/stream`, mTLS WebSocket) and preflight (`GET /v1/check`, mTLS HTTPS)

Broker owns the HA WebSocket subscription and `/api/config` (`°C`) verification and pushes sanitized logical snapshots whenever generation, unit verification, device readings, thermostat state/approval, or fault codes change. Per-source HA diagnostics stay strictly on Broker's own `/healthz` and logs and are **omitted** from `/v1/stream`. Before writing every snapshot frame, Broker re-verifies `trust.Load()` (SPKI, `spkiExpiry`, `leafNotAfter`, `RootDigests`) and closes the stream immediately if trust expired:

```json
{
  "protocol_version": 1,
  "type": "snapshot",
  "installation_fp": "<64-hex>",
  "generation": 4,
  "ready": true,
  "fault": "",
  "devices": [
    {
      "id": "living-room-thermostat",
      "type": "devices.types.thermostat",
      "mapping_fp": "<64-hex>",
      "online": true,
      "fault": "",
      "thermostat": {
        "state": "heat",
        "target": 21.5,
        "error_code": "",
        "approval": {
          "limits": {"min": "16", "max": "24", "step": "0.5"},
          "range": {"min": "17", "max": "23", "precision": "0.5"}
        }
      }
    },
    {
      "id": "living-room-air",
      "type": "devices.types.sensor.climate",
      "mapping_fp": "<64-hex>",
      "online": true,
      "fault": "",
      "properties": [
        {"type": "devices.properties.float", "state": {"instance": "temperature", "value": 20.4}},
        {"type": "devices.properties.float", "state": {"instance": "humidity", "value": 45}},
        {"type": "devices.properties.float", "state": {"instance": "co2_level", "value": 735}}
      ]
    }
  ]
}
```

- **Catalog validation:** Adapter matches each Broker device against its local catalog (`id`, `type`, and sensor property set). Missing or mismatched devices are treated as `DEVICE_UNREACHABLE`; extra devices sent by Broker are ignored.
- **Offline check (`GET /v1/check`, non-keep-alive mTLS HTTPS):** Used only by `alisa-ha-adapter check`; answered from Broker's current live HA snapshot (zero extra HA dials), validating mTLS auth, `protocol_version`, `installation_fp`, catalog alignment, and HA readiness with zero HA writes.

#### 5.3 Interactive thermostat action handoff (`GET /v1/actions`, mTLS WebSocket)

Each admitted logical thermostat command opens a dedicated mTLS WebSocket to `/v1/actions` (bounded by `maxBrokerActions` and the `action_start` rate limiter).

```mermaid
sequenceDiagram
    participant Y as Yandex
    participant A as Adapter (DMZ)
    participant B as HA Broker (BACKEND)
    participant HA as Home Assistant

    Y->>A: POST /v1.0/user/devices/action
    A->>A: reserveAction (durable ledger)
    A->>B: mTLS WS /v1/actions: action_start(protocol_version=1, device_id, installation_fp, mapping_fp, req, budget_ms)
    B->>B: Rate-limit action_start + generate action_id + acquire ts.execLock & actionSlot
    B->>A: permit_request(action_id, seq=1, stage="queued", ttl_ms=100)
    A->>A: oauth.Service.Dispatch(id): validate ttl_ms<=100 + register permit inside callback
    A->>B: permit_reply(seq=1, allow=true)
    Note over B,HA: Optional G0 consumes non-refundable dial token + permit_request at g0_dial & g0_write
    B->>B: Check write/daily limiters + consume non-refundable POST dial token + reserve G token
    B->>A: permit_request(action_id, seq=2, stage="post_dial", ttl_ms=100)
    A->>A: oauth.Service.Dispatch(id): register permit inside callback
    A->>B: permit_reply(seq=2, allow=true)
    B->>HA: TCP dial + TLS handshake (DisableKeepAlives: true)
    B->>B: Reserve daily write durably and recheck remaining budget
    B->>B: t0 = monotonic.Now()
    B->>A: permit_request(action_id, seq=3, stage="post_write", ttl_ms=100)
    A->>A: oauth.Service.Dispatch(id): register post_write permit inside callback
    A->>B: permit_reply(seq=3, allow=true)
    B->>B: stream.dispatch.RLock() -> PreWriteHook: trust.Load() (SPKI, spkiExpiry, NotAfter, RootCA), confirmed_thermostats[id]==mapping_fp, fps, subGen, controlRev, preWire, elapsed<permitTTL (last), consume 1 write token -> handedOff=true -> RUnlock
    B->>HA: Write HTTP POST /api/services/climate/set_temperature
    HA-->>B: HTTP 200 (changed states or empty)
    Note over B,HA: Optional confirming G uses reserved token + permit_request at g_dial & g_write
    B->>B: Persist live approvals, settle reserved write and audit action
    B-->>A: action_result(action_id, handed_off, outcome, code, err_kind, target, approval, installation_fp, mapping_fp)
    A->>A: Clear permit ONLY on action_result + persistLimits + finishAction + recheck bearer
    A-->>Y: HTTP 200 (or 401/503 on auth/storage failure)
```

**Wire message schema:**

- **Adapter → Broker (`action_start`):** `protocol_version` (`1`), `device_id`, `installation_fp`, `mapping_fp`, `capability`, `instance`, `value` (exact JSON number), `relative` (`bool`), `budget_ms` (`1..1500`).
- **Adapter → Broker (`cancel`):** `{"type": "cancel"}` — sent immediately by Adapter on any grant revocation/rotation/invalidation while keeping the read side open to receive Broker's final `action_result` ack.
- **Broker → Adapter (`permit_request`):** `action_id` (Broker-generated random 128-bit hex ID sent from the very first `permit_request`), `seq` (strictly monotonic `uint32`), `stage` (`"queued" | "g0_dial" | "g0_write" | "noop" | "post_dial" | "post_write" | "g_dial" | "g_write"`), `ttl_ms` (`uint32`, `1..maxPermitTTL`, clamped to remaining budget). Up to **7** permit requests occur on a single action. Adapter rejects any `permit_request` with `ttl_ms == 0 || ttl_ms > maxPermitTTL`.
- **Adapter → Broker (`permit_reply`):** `seq`, `allow` (`bool`), `reason` (`"" | "denied" | "adapter_storage_invalid"`).
- **Broker → Adapter (`action_result`):** `action_id`, **`handed_off` (`bool` — `true` iff HA `POST` bytes entered `serviceConn.Write`)**, `outcome` (`"done" | "not_sent" | "rejected" | "uncertain"`), `code` (Yandex error code when not `"done"`), `err_kind` (`"" | "denied" | "adapter_storage_invalid" | "broker_storage_invalid" | "stale_mapping" | "installation_changed" | "rate_limited" | "writes_locked"`), `target` (JSON number on `"done"`), `approval` (wire `Approval`), `installation_fp`, `mapping_fp`.

**Unified invalidation, explicit `action_result` ack, orphaned-permit retention, and operator reporting:**

1. **Permit registration inside `oauth.Service.Dispatch`:** Adapter registers every granted HA-touching permit (`g0_dial`, `g0_write`, `post_dial`, `post_write`, `g_dial`, `g_write`) strictly **inside** the `handoff func() error` callback passed to `a.grants.Dispatch`, guaranteeing mutual exclusion with every concurrent revocation or rotation.
2. **Active cancellation via `cancel` frame across ALL invalidation paths:** On **every** grant invalidation or bearer supersession — local `/revoke`, authenticated `/unlink`, refresh token rotation (for the superseded bearer), grant expiry, `UNKNOWN_USER`, replay revocation, link replacement, and B28 `installation_fp` change — Adapter immediately closes admission for the affected bearer/generation, sends `{"type": "cancel"}` on every active `/v1/actions` socket for that bearer/generation (keeping the read side open), and runs the bounded **150 ms** Broker-confirmed drain before completing the operation:
   - **`POST /revoke` (local Unix socket):**
     - If `handed_off_in_flight == 0 && uncertain_in_flight == 0` (and no unresolved counts remain from a prior unacknowledged revoke): returns `204 No Content`, CLI exits **`0`** (100% compatible with v1).
     - If `handed_off_in_flight > 0 || uncertain_in_flight > 0`: local durable revocation succeeded, returns **`200 OK`** JSON `{"revoked": true, "handed_off_in_flight": H, "uncertain_in_flight": U}`, logs a `WARN` with both counts and affected `action_id`s, and `alisa-ha-adapter revoke` prints an explicit `stderr` warning instructing the operator to verify HA heating state directly and exits with **distinct nonzero exit code `3`** (`0` = clean revoke, `1` = revoke failed / not confirmed, `2` = reserved for CLI argument errors and Go panics).
   - **`POST /v1.0/user/unlink` (Yandex webhook):** runs the same 150 ms drain before responding `200 {"request_id": ...}` to Yandex and emits a `WARN` log with `(handed_off_in_flight, uncertain_in_flight, action_id[])` if either is nonzero.
   - **Refresh token rotation (`POST /oauth/token`):** cancels active actions using the superseded bearer and runs the same 150 ms drain before returning rotated tokens, emitting a `WARN` log if any superseded-bearer action was handed off or uncertain.
   - **Expiry, `UNKNOWN_USER`, replay, link replacement, and B28:** follow the exact same cancel + 150 ms drain + `WARN` log path.
3. **Only `action_result{handed_off: false}` is completely clean:**
   - After the first permit request, all later requests and the result must match its action ID. The result must also match the installation and mapping and include a boolean `handed_off`. A missing, null or unrelated acknowledgement leaves the permit unresolved.
   - `action_result{handed_off: false}` proves zero HA write occurred and clears the permit with zero warning.
   - `action_result{handed_off: true}` proves the write was handed off before Broker exited (so no *new* write can occur after ack, satisfying B30), increments `handed_off_in_flight` so the operator is explicitly notified that HA may still apply that write, and clears the permit.
   - A TCP/WebSocket EOF, `Close` frame, or timeout **without** receiving `action_result` **never** clears a permit as clean — it increments `uncertain_in_flight` and (when `post_write` was granted) records `OutcomeUncertain` (`DEVICE_UNREACHABLE`) in Adapter's ledger without retrying.
4. **Retention of orphaned permits and `/revoke` counters:** An orphaned permit (an action that timed out or disconnected without `action_result` after granting an HA-touching permit), and any nonzero `(handed_off_in_flight, uncertain_in_flight)` count reported by `/revoke`, is cleared `permitTTL` after the first Broker frame (snapshot or heartbeat) received once the action budget has expired. A matching `action_result` clears an orphaned permit earlier. Thus, repeating `alisa-ha-adapter revoke` immediately after a warning—or while Broker remains paused or silent—continues returning `200` + exit code `3` rather than a false `204`.
5. **Error isolation between Adapter and Broker storage:** If Broker's store fails after `POST`, Broker latches terminal failure and returns `err_kind: "broker_storage_invalid"`, `handed_off: true`, `outcome: "uncertain"`, `code: "DEVICE_UNREACHABLE"` (degrading Broker availability without bricking Adapter's healthy store). Conversely, `reason: "adapter_storage_invalid"` from Adapter aborts only that single action at Broker (`outcome: "not_sent"`) and **never** stops Broker or latches Broker terminal failure.

#### 5.4 Implementation invariants

To prevent subtle runtime defects during implementation, the following five mechanics are normative:

1. **Decoupled `/v1/actions` reader and action contexts:** Broker's `/v1/actions` WebSocket reader uses a dedicated `connCtx` separate from `gwCtx` (passed into `ExecuteThermostatAction`). Receiving `cancel` **or any client disconnect / WebSocket read error** cancels **only `gwCtx`** — leaving the WebSocket open on `connCtx` until Broker writes the final `action_result{handed_off}` frame (when the peer is still writable, bounded by a 500 ms write deadline) and only then closes the socket.
2. **Conflated `/v1/stream` writer goroutine:** HA snapshot publication never writes directly to `/v1/stream`. Publication writes the newest snapshot into a single-slot mailbox (`latestSnapshot` + non-blocking signal); a dedicated writer goroutine drains that single latest slot with a 2-second write timeout so a slow or non-reading client can never stall HA WebSocket event processing or heartbeats.
3. **Panic isolation:** A goroutine serving one connection or action recovers a panic, logs a fixed fault code without secrets, and closes only that connection (or returns `OutcomeUncertain`). Shared locks it can hold are released with `defer`. A panic in a process-wide goroutine (HA stream monitor, certificate reloader, expiry pruning) latches terminal failure and exits, because shared state may be inconsistent.
4. **Never halt Broker on Adapter storage errors:** `permit_reply{reason: "adapter_storage_invalid"}` returns a per-action failure (`err_kind: "adapter_storage_invalid"`) without affecting Broker health or triggering Broker shutdown under `restart: "no"`.
5. **CLI-only EOF rule on control socket:** Broker control CLI commands (`revoke-client`, `admit-client`, `confirm-limits`) treat an unexpected EOF or truncated response on the Unix socket as an unconfirmed failure (exit `1`; for `revoke-client`, identical to `persisted: false`), whereas a CLI disconnect on the server side never halts Broker.

### 6. Non-blocking, three-tier flood-proof Broker audit logging

Broker **never blocks** actions, stream writes, or `/revoke-client` on stdout or a stalled log driver (preserving `internal/app/log.go:11`). Logs are partitioned into three isolated non-blocking tiers:

1. **Operator control & terminal fault reserve (dedicated non-blocking channel, capacity 64):** Exclusively records operator Unix socket commands (`admit_client`, `extend_rotation`, `revoke_client`, `confirm_limits`, with SPKI prefix, `removed`, `persisted`, `connections_closed`, `writes_already_handed_off`) and storage/terminal faults. Adapter traffic can never enter or evict this channel, and `/revoke-client` never waits for log flush.
2. **Admitted client session & HA action audit queue (non-blocking, capacity 256):** Records rate-limited `/v1/stream` opens/closes (capped at 6 opens/min, burst 2, with client SPKI prefix), every **admitted** `action_start` (bounded by the 30/min `action_start` limiter), `handed_off`, `action_result` (with `action_id` and client SPKI prefix), and narrowed approval commits. Queue the handoff event at the first POST write boundary and emit `approval_narrowed` only after a successful range change commit. Expose `dropped_audit_entries` on `/healthz`. Count failed and short writes as dropped records and expose per-sink counters `operator_write_failures` and `audit_write_failures`.
3. **Aggregated refusal & rate-limit summary buckets:** All mTLS/TLS refusals, invalid frames, duplicate-stream `409 Conflict` rejections, and **all rate-limit denials** (`/v1/stream` `429`, `action_start`, `/v1/check`, dial, read, write, daily) are coalesced in fixed-size in-memory buckets by fixed reason code (`missing_eku`, `san_mismatch`, `spki_not_admitted`, `expired`, `ca_untrusted`, `conn_limit`, `stream_conflict`, `rate_limited`, `invalid_frame`, `tls_error`), emitting at most one summary record per bucket every 5 seconds with `count`, `suppressed_count`, and global `dropped_log_entries`.
4. **Off-VM audit delivery with separate operator file and bounded host quota (respecting `docs/network.md:69`):** Production deployments forward Broker's audit stream off the VM via an **unidirectional hypervisor-attached `virtio-serial` device** (append-only host sink outside the IP stack) into **two separate, strictly size-bounded rotating files on the host** (isolated from HA VM storage): one dedicated file exclusively for **operator control & terminal fault records** (so steady client traffic within rate limits can never rotate away operator history), and a separate bounded file (e.g., max 50 MiB total) for client action/stream and aggregated refusal logs.

### 7. Reconciliation with ADR-0002, ADR-0003, and `internal/homeassistant`

| Invariant | Single-process v1 (ADR-0002 / ADR-0003) | HA Broker deployment (ADR-0007) |
| --- | --- | --- |
| **Thermostat confirmation engine** | 5 orthogonal layers (`restAhead`, `targetAmbiguous`, 64-entry echo set, `eligibilityRevoked`, `controlRev`), max 1 `G0`, 1 `POST`, 1 `G` | Reused in Broker with two narrow, backward-compatible hooks in `internal/homeassistant/service.go`: `DispatchStage` passed to `Authorize`, and an optional `PreWriteHook(stage)` executed inside `actionGuard.check` under `stream.dispatch.RLock()` right before `handedOff.Store(true)` (with TTL check executed last). Direct v1 leaves both as no-ops. |
| **Shared deadlines** | 2.0 s public budget − 500 ms `actionSaveWindow` = 1.5 s HA budget | Preserved: Adapter passes remaining HA budget (`<= 1500 ms`); local bridge mTLS WS + up to 7 permit hops add ~3–7 ms (<0.5% of budget); provisional 100 ms `permitTTL` calibrated on target Proxmox VM before deployment |
| **Lock order & deadlock freedom** | `execLock -> OAuth -> store -> stream.dispatch -> ts.mu` | Zero locks held across mTLS I/O; `trust.Load()` and `confirmed_thermostats` checks are lock-free inside `stream.dispatch.RLock()`; `revoke-client` steps 1–3 never wait on `controlMu` and close raw TCP sockets only *after* releasing `admissionMu` and `stream.dispatch.Lock()`; every other trust mutation checks `TrustSnapshot.Epoch` before publishing |
| **HA REST isolation** | `DisableKeepAlives: true` per `G0`/`POST`/`G` | Preserved verbatim inside Broker, plus `SetKeepAlivesEnabled(false)` on Broker's mTLS HTTPS server |
| **Storage integrity** | Paired `state.json` + `installation.json` in `0700` dirs with `"clean"`/`"revoking"` marker | Preserved in Adapter and reused in Broker with fail-closed `init`/`recover` (`allowed_spkis: {}`, `confirmed_thermostats: {}`), offline `revoke-client`, persisted `ha_generation` + retained `mapping_generation` + `write_windows`, and `restart: "no"` |

## Residual risks

1. **Compromised DMZ Adapter before operator containment.** Permit replies enforce OAuth/storage invariants for an honest adapter; they do **not** stop a compromised adapter holding an admitted client key from fabricating `permit_reply(allow=true)`. Until `/revoke-client`, an attacker can read allowed room sensor values (including temperature, humidity, and CO₂, which can reveal household occupancy) and send thermostat commands within Broker's independently enforced bounds, dial limit (20/min), short-term write limit (6/min, burst 2), and daily write cap (100/day). The HA token never leaks.
2. **Broker VM pause during the permit window or clock drift.** Guest monotonic clocks (`kvm-clock`) freeze while the **Broker VM** is paused by the hypervisor at *any* point inside the permit window, and wall-clock time can lag immediately after a VM pause until time sync converges. On a live reachable Broker, Adapter's `cancel` + `action_result{handed_off}` drain closes the B30 revocation race; if Broker is unreachable or frozen past the 150 ms drain timeout (or if an action timed out beforehand and Broker has not yet responded again), Adapter completes offline revocation and explicitly reports `uncertain_in_flight > 0` (exit code `3`) or `handed_off_in_flight > 0` (exit code `3`).
3. **Unwritable Broker disk during `/revoke-client` or Broker VM snapshot rollback.** If both Broker storage directories are unwritable before `/revoke-client`, `"revoking"` cannot be written to disk, leaving old `allowed_spkis` in `state.json`. Broker blocks access in memory, returns HTTP `500` (`persisted: false`), and exits nonzero with `restart: "no"`, requiring the operator to run offline `alisa-ha-broker recover` before restarting (and revoke the HA token if storage integrity is uncertain). Restoring a Broker VM snapshot similarly requires running `recover` before starting `serve`.
4. **Broker or hypervisor compromise.** Compromise of the BACKEND Broker VM or the shared Proxmox hypervisor exposes the HA token and defeats both VM boundaries (inherited from [ADR-0006](0006-isolate-the-adapter-and-ha-broker.md)).

## Alternatives considered

| Alternative | Reason for declining |
| --- | --- |
| Full-certificate SHA-256 denylist for `/revoke-client` | Vulnerable to CA signature re-encoding without the CA key and leaves alternate unexpired certificates with the same SAN admitted. |
| Negative `locked_devices` set instead of positive `confirmed_thermostats` allowlist | Fails open for newly added or removed-and-re-added thermostats without explicit `confirm-limits`. |
| Treating WebSocket `Close`/EOF as Broker revocation acknowledgment | `coder/websocket` responds to `Close` before the action handler exits, falsely reporting clean revocation while a `POST` is still in flight or handed off. |
| Putting rotation TTL on the new SPKI instead of the old SPKI | Leaves the old (potentially leaked) key permanent if operator forgets finalization. |
| Synchronous blocking audit logging | A stalled log driver would hang actions and `/revoke-client`, violating `internal/app/log.go` resilience. |
| One-shot HTTP `POST /v1/actions` without interactive permit checkpoints | Cannot detect OAuth bearer rotation, revocation, expiry, or storage failure while queued on `execLock`, during HA TLS negotiation, or between `POST` and confirming `G`. |
| Unkeyed SHA-256 fingerprints or omitting `ha_generation` / retained `mapping_generation` | Exposes HA URLs/entities to offline dictionary search from DMZ and allows offline `A → B → A` / `M1 → M2 → M1` / remove-and-re-add reverts to revive old links or cached replies. |

## Verification plan

Implementation proceeds in three gated slices, each passing `make check` and `make fuzz`:

1. **Slice 1 (`internal/homeassistant` hooks, `internal/broker` server/store/protocol, and `cmd/alisa-ha-broker`):**
   - Add `DispatchStage` and `PreWriteHook` in `internal/homeassistant/service.go` (no-op in direct v1 mode).
   - Implement Broker config (rejecting empty CA bundles), paired `0700` store (`fp_key`, `ha_generation`, retained per-device `mapping_generation`, `allowed_spkis` with `{expiry, rotation_started}`, positive `confirmed_thermostats`, `approvals`, `write_windows`), fail-closed `init`/`recover`, per-thermostat `confirm-limits` bound to `(installation_fp, device_id, mapping_fp, effective_range)`, offline and online `revoke-client` (steps 1–3 without `controlMu`, scanning active connections too, `404` on unknown SPKI, `removed` count, EOF treated as `persisted: false`), `admit-client` with old-key `min()` `--rotate-ttl` + `extend-rotation` (never reviving expired keys) + `Epoch` checks on all non-revoke mutations including CA reload, `limitedListener` (`internal/yandex/server.go:153` pattern) + post-handshake registration + `SetKeepAlivesEnabled(false)`, unified `TrustSnapshot` checked on every stream write/request/permit and `min(NotAfter, spkiExpiry)` timer, conflated `/v1/stream` writer goroutine (`409` on second stream, 6/min burst 2 open limiter, 2 s write timeout, no `sources`), live-snapshot `/v1/check`, `/v1/actions` continuous `connCtx` reader (`cancel` canceling only `gwCtx`, mandatory `action_result{handed_off}`, early `action_id`, `adapter_storage_invalid` never halting Broker), non-refundable HA dial limiter (global burst 16) + confirming-`GET` reservation + cold-start write/daily/`action_start` (burst 8) limiters, three-tier non-blocking audit log, and dedicated `os.Root` Unix control socket.
   - Adversarial `-race` tests covering every security claim above: re-encoded CA signature, alternate cert with same SAN, empty EKU, empty CA file, `VerifyConnection` pre-`CertificateVerify`, TLS 1.2 & session tickets, live `/v1/stream` & `/v1/check` closure on revoke/CA removal/`spkiExpiry`/`NotAfter` (including simulated clock jump past `NotAfter`/`spkiExpiry`, durable pruning of expired rotation keys, concurrent expiry pruning vs `revoke-client` never resurrecting a revoked key on disk, and `revoke-client --spki <expired>` against an already-expired SPKI on an open connection), stalled `admit-client` disk write never blocking `revoke-client` steps 1–3 (with socket closure preceding the `stream.dispatch.Lock()` barrier), concurrent `admit-client`/`extend-rotation`/CA add or removal vs `revoke-client` (confirming field-scoped `TrustSnapshot` updates, disk restore on `409`, `404` only after step 4, and zero key resurrection), stalled TCP send buffer during `revoke-client`, panic isolation (per-connection/action panic closes only that connection while process-wide goroutine panic latches terminal failure and exits), `post_dial`-only TLS flood blocked by non-refundable dial limiter, confirming-`GET` reservation under 8-device batch, cold write/daily limiters across restart, `/v1/stream` open flood & `action_start` flood & mTLS refusal flood cannot evict operator reserve, stalled stream client never blocks HA WS processing, blocked log writer never stalls actions or `/revoke-client`, `/revoke-client` on read-only storage returns HTTP `500` + `persisted: false` (and `writes_already_handed_off > 0` exits `3`, CLI EOF exits `1` without halting Broker) and restart test verifies offline `recover`, offline `A → B → A` increments `ha_generation`, offline `M1 → M2 → M1` and device remove-and-re-add increment `mapping_generation` and leave thermostat unconfirmed, `confirm-limits` displays HA `entity`, rejects wrong `installation_fp`/`mapping_fp`, and leaves offline/new thermostats write-blocked, `adapter_storage_invalid` keeps Broker healthy.
   - Add fuzz targets for Broker config YAML and all Broker wire JSON frames to `make fuzz`.
2. **Slice 2 (`internal/broker` client and `internal/app` / `internal/config` integration):**
   - Introduce a narrow backend interface in `internal/app` implemented by both `*homeassistant.Client` (v1 direct) and `*broker.Client` (Broker mode).
   - Add mutually exclusive `broker:` config support and logical-only device compilation (verifying zero HA tokens/entities in DMZ config).
   - Deterministic cross-package tests: permit registration inside `oauth.Service.Dispatch` callback; rotation, revocation, unlink, expiry, `UNKNOWN_USER`, replay, link replacement, B28, and storage failure while queued on `execLock`, after HA TLS handshake, and between `POST` and confirming `G`; `cancel` + client-disconnect cancellation + `action_result{handed_off}` drain across `/revoke`, `/unlink`, and token rotation (0 false-clean revocations, `handed_off: true` or bare EOF or timed-out orphaned permit before `/revoke` returning `200` JSON with `handed_off_in_flight`/`uncertain_in_flight` + CLI exit code `3` persistently across repeated `/revoke`, staying active across snapshots received before action budget expiry and clearing only `permitTTL` after the first Broker snapshot or heartbeat received after action budget expiry—or earlier on matching `action_result`—and clean drain returning `204` + exit code `0`); Adapter rejection of `ttl_ms > maxPermitTTL`; distinction between `adapter_storage_invalid` and `broker_storage_invalid`; dropped Broker response after `post_write` (preserving early `action_id`); unconfirmed `installation_fp` enforcing `/oauth/token` client auth + replay revocation before `503`, refusing `/link`, `/oauth/authorize`, discovery (`503`), queries, actions, and cached replays while allowing `/unlink` and `/revoke`; B28 (including offline `A → B → A`) and B29 (including offline `M1 → M2 → M1`) through Broker.
3. **Slice 3 (Broker container image, Proxmox TTL calibration, runbook update, and Docker Compose black-box scenarios):**
   - Add hardened non-root Linux `amd64` container target for `alisa-ha-broker` (`restart: "no"`), calibrate `permitTTL` on the target Proxmox VM before enabling production writes, configure unidirectional `virtio-serial` host audit sink with separate operator file and bounded host quotas, and update `docs/runbook.md` (including exit code `3` for `revoke` / `revoke-client` and full Broker operational and migration procedures with fresh HA token issuance and v1 token revocation).
   - Add isolated Docker Compose black-box scenarios (`Adapter ↔ HA Broker ↔ HA Simulator`) verifying B28 (including offline revert), B29 (including remove-and-re-add), incident containment (online & offline `revoke-client`, `recover`, per-thermostat `confirm-limits`, `admit-client`, `extend-rotation`), restart/disconnect recovery, and absence of HA credentials in the adapter container, while keeping all 19 existing direct-mode integration scenarios green.

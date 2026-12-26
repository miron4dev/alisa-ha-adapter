# Architecture: Alisa Home Assistant Adapter

This document describes the package architecture, trust boundaries, runtime subsystems, Yandex/Home Assistant communication protocols, and complete thermostat control reference for `alisa-ha-adapter`.

---

## 1. High-Level System Overview

> The diagram shows private direct HA mode. In [segmented mode](network.md), the adapter sends logical requests over mTLS to a separate `alisa-ha-broker` on BACKEND. The Broker owns HA credentials, transport, mappings and thermostat limits. [ADR-0007](adr/0007-ha-broker-protocol-and-handoff.md) specifies how it coordinates handoff and revocation with the adapter.

In direct mode the adapter runs as a single static Go binary (`cmd/alisa-ha-adapter`) inside a hardened non-root container (`10001:10001`) on a private network that can reach Home Assistant while exposing only its public HTTPS routes to Yandex Smart Home and the linking browser.

```mermaid
flowchart LR
    User["Family Speaker or App"] --> Yandex["Yandex Smart Home"]
    Yandex -->|"Sync HTTPS Webhook (REST)\ndiscovery, query, action, unlink"| Adapter["HA Adapter (Go)"]
    Adapter -->|"Async HTTPS Callbacks (REST)\nstate & discovery notifications"| Dialogs["Yandex Dialogs API"]
    Adapter -->|"Private HTTPS REST\n/api/config, /api/states, /api/services"| HA["Home Assistant"]
    HA -->|"Private WSS Stream\n/api/websocket (subscribe_entities)"| Adapter
    Op["Operator CLI (health, link, revoke)"] -->|"Private Unix Socket\n/run/alisa-ha-adapter/control.sock"| Adapter
    Adapter <-->|"Paired 0700 Storage\nstate.json + installation.json"| Disk["Local Volumes"]
```

### Package Architecture & Dependency Graph

Dependencies flow strictly downward from `cmd` and `internal/app` into pure domain packages (`internal/device/...`) and isolated I/O subsystems (`config`, `storage`, `homeassistant`, `yandex`):

```mermaid
flowchart TD
    CMD["cmd/alisa-ha-adapter (Adapter CLI)"] --> APP["internal/app (Runtime, deviceBackend & /healthz)"]
    CMD --> BC["internal/brokerclient (Adapter mTLS Client)"]
    CMD --> BP["internal/brokerproto (Wire v1 DTOs & Codecs)"]
    CMD --> CFG["internal/config (YAML, Secrets, TLS)"]
    CMD --> DEV["internal/device (Registry & Discovery)"]
    CMD --> CLIM["internal/device/climate (Pure Sensor Mapper)"]
    CMD --> THERM["internal/device/thermostat (Pure Decimal Grid Planner)"]
    CMD --> HA["internal/homeassistant (REST, WS, Thermostat Engine)"]
    CMD --> STO["internal/storage (Paired Store & Revoking Marker)"]
    CMDB["cmd/alisa-ha-broker (Broker CLI)"] --> BRK["internal/broker (Private HA Broker Daemon)"]
    CMDB --> DEV
    CMDB --> HA
    CMDB --> TERM["internal/terminal (TTY Detection)"]
    APP --> BC
    APP --> BP
    APP --> CFG
    APP --> DEV
    APP --> CLIM
    APP --> THERM
    APP --> HA
    APP --> STO
    APP --> TERM
    APP --> OAUTH["internal/oauth (Pairing and token families)"]
    APP --> YDX["internal/yandex (Public HTTPS & Limits)"]
    BC --> BP
    BC --> CFG
    BC --> THERM
    BC --> HA
    BC --> OAUTH
    BC --> STO
    BRK --> BP
    BRK --> CFG
    BRK --> DEV
    BRK --> CLIM
    BRK --> THERM
    BRK --> HA
    BRK --> OAUTH
    BRK --> STO
    OAUTH --> STO
    OAUTH --> CFG
    OAUTH --> PEER["internal/peeraddr (Peer prefixes)"]
    YDX --> PEER
    YDX --> CFG
    DEV --> CFG
    CLIM --> DEV
    CLIM --> HAE["internal/haentity (Device-Agnostic HA Entities)"]
    THERM --> DEV
    HA --> CFG
    HA --> DEV
    HA --> HAE
    HA --> THERM
    STO --> CFG
    STO --> DEV
    STO --> THERM
```

| Package | Responsibility | Key Design Choices |
| --- | --- | --- |
| `cmd/alisa-ha-adapter` | Thin CLI entrypoint (`help`, `version`, `check`, `init`, `recover`, `serve`, `health`, `link`, `revoke`) | Links only `brokerclient`/`brokerproto` (never the Broker server); ignores `SIGPIPE` in `serve`; sets `log.SetOutput(io.Discard)` |
| `cmd/alisa-ha-broker` | Thin CLI entrypoint (`help`, `version`, `check`, `init`, `recover`, `serve`, `health`, `admit-client`, `extend-rotation`, `revoke-client`, `confirm-limits`) | Offline & Unix-socket operator controls for segmented deployments ([ADR-0007](adr/0007-ha-broker-protocol-and-handoff.md)) |
| `internal/brokerproto` | Pure wire protocol `v1` DTOs and strict `encoding/json/v2` codecs | Shared by `brokerclient` and `broker` with zero I/O; rejects unknown JSON members and enforces frame/budget/TTL bounds |
| `internal/brokerclient` | DMZ Adapter mTLS 1.3 client to `alisa-ha-broker` | Separated from `internal/broker` so the DMZ binary never links Broker server code; decomposed `actionCall` and `permitTracker` |
| `internal/broker` | Private HA Broker daemon (`alisa-ha-broker`) | mTLS 1.3 server with `TrustManager` (SPKI pinning & memory-first revocation), paired `0700` store, cold-start limiters, 3-tier audit log, decomposed `actionSession`, dedicated Unix control socket |
| `internal/config` | Offline validation of YAML, secrets, TLS chains, and storage isolation | Rejects YAML aliases/tags/nulls/duplicates; `O_RDONLY\|O_NONBLOCK` + `fstat` (no TOCTOU); enforces `0600`/`0640` on secrets & TLS key; clears secret byte buffers; distinct public/broker key separation |
| `internal/haentity` | Device-agnostic HA `Entity` and `Snapshot` types | Decouples `homeassistant` transport from `device/climate` so future device types reuse one snapshot model |
| `internal/device` | Closed immutable device registry & Yandex discovery preflight | Pure (no I/O); validates `config.ValidEntityID`; enforces 301-device and 5,000-byte response limits; generalized `Capability.Parameters`; computes per-device binding fingerprints excluding `name`/`room` |
| `internal/device/climate` | Pure room climate sensor mapper & change tracker | Independent per-property priority fallback; exact pre/post-rounding bounds; aliases `haentity.Entity`/`Snapshot` |
| `internal/device/thermostat` | Pure exact-decimal (`*big.Rat`) grid planner & monotonic limits | Intersects household + HA + persisted bounds; narrows immediately, never widens automatically; 64-byte numeric input cap |
| `internal/homeassistant` | Scoped HA REST + `/api/websocket` stream + thermostat confirmation | `DisableKeepAlives: true` on REST (ADR-0003); explicit `ActionHooks.AuthorizeStage` (no `context.WithValue` smuggling); zero import of `oauth`, `storage`, or `device/climate`; `serviceConn.Write` pre-wire handoff |
| `internal/storage` | Paired `state.json` + `installation.json` persistence | Exclusive `flock` on separate `0700` dirs; two-phase `"revoking"` marker (ADR-0003); lossless `json.Number` projections; `PendingNotificationsFor` supporting both direct and Broker mapping fingerprints |
| `internal/peeraddr` | Shared per-peer limits | Derives the IPv4 `/32` or IPv6 `/64` from the socket address for connections, requests and browser transactions. |
| `internal/terminal` | Terminal detection | Verifies stdout/stdin TTY before `link` or interactive `confirm-limits` / `recover` prompts. |
| `internal/oauth` | [Browser authorization](adr/0004-private-pairing.md) and [token families](adr/0005-oauth-token-families.md) | One process-local window with up to two transactions per peer and eight overall, or one pending code digest. A mutex serializes replacement, approval, expiry, consumption and shutdown. |
| `internal/yandex` | Public HTTPS/1.1 transport, request bounds, and TLS reloader | HTTP/1.1 over TLS 1.2+; 64 KiB body + strict `json/v2` envelope checks; IPv6 `/64` + IPv4 `/32` rate/concurrency buckets; sanitized panic recovery (`public_panic`); HMAC-SHA-256 request IDs; 1-min TLS poll with retry |
| `internal/app` | Composition root, `deviceBackend` (direct HA & Broker), private control socket, graceful drain | Uniform `deviceBackend` interface across handlers/health/monitor; `os.Root`-anchored Unix socket (`control.sock`, `0600`, `os.SameFile`, 16-conn cap); non-blocking 128-entry JSON log queue; 25s coordinated shutdown drain |

### Browser authorization

The CLI verifies that stdout is a terminal before it opens a pairing window through `POST /link` on the owner-only Unix socket. The public listener exposes the probes, `GET` and `POST /oauth/authorize`, and `POST /oauth/token`. Its existing limits and browser headers apply before dispatch, including on rejected requests.

The browser receives an independent CSRF token and a host-only cookie. The transaction holds their digests, the peer prefix, optional state and S256 challenge in memory. An accepted GET presenting the current cookie rotates both credentials and invalidates the previous form. The peer prefix limits admission only. A network change during submission does not invalidate the browser binding. Successful consent returns a 303 to the registered broker and replaces the entire window with a single pending authorization. The authenticated token handler consumes it using the code digest, client ID, exact redirect and optional verifier. Browser approval alone leaves storage, HA and the current link unchanged.

### Token families and bearer admission

The [OAuth service](adr/0005-oauth-token-families.md) serializes exchange, refresh, replay detection, grant expiry and bearer admission. Private `POST /link` uses `Service.OpenPairing` under the same service lock. A delayed expiry timer cannot clear a new window opened after the previous grant expired. The store verifies the live pair under its writer lock and exposes the current grant without copying the replay history or queued work. Rotation records the old refresh digest with its successor. A replacement or revocation cancels requests and clears the old generation’s work through the two-phase storage protocol.

The public user routes require a valid access token and a request ID. The service removes the bearer header before passing a verified identity and cancellable context to the handler. `GET /v1.0/user/devices` serves compiled descriptors with persisted/validated thermostat ranges (returning 500 when a thermostat has no validated range yet, preserving last validated descriptors across HA outages, and atomically persisting the per-link `Notifications.Descriptor` baseline via `oauth.Service.RecordDescriptor`). `POST /v1.0/user/devices/query` evaluates all requested IDs in request order from one immutable live WebSocket snapshot (`homeassistant.Client.LiveSnapshot`), enforcing `thermostat.Query` metadata quarantine, independent `climate.Map` fallback selection, and the 5,000-byte response bound without truncation. `POST /v1.0/user/devices/action` reserves each validated batch before executing thermostat commands. Authenticated `POST /v1.0/user/unlink` checks the bearer and revokes in one transaction. Its success body contains only `request_id`. The private `POST /revoke` also cancels pairing when already unlinked. Both acknowledge only after the [two-phase commit](adr/0003-storage-revoking-marker-and-ha-transport.md) completes.

### Revocation and final authorization

Discovery and query recheck the original bearer immediately before writing a successful response. Discovery does this after committing the descriptor baseline and checking for changes. A refresh can rotate the bearer without canceling the request. If refresh or unlink wins before the final check, the adapter returns an empty 401 with a Bearer challenge.

At startup, the adapter binds the grant to the installation ID, normalized HA origin including effective port, skill ID and OAuth client ID. A change discards the old grant and work before either listener opens or the HA stream starts. Rotating secrets preserves the binding.

`oauth.Service.Dispatch` checks the live pair, generation and binding under the same locks as grant changes. Writes and cached replies also require the original, unexpired access digest. Pass the current exposure and operation checks as the handoff function. Run this check after each wait and on every attempt. The function must only check in-memory state and record handoff. It cannot call the store or perform network I/O.

Every thermostat action request (preliminary GET, POST and confirming GET) checks the original bearer inside the dial hook and again at the first HTTP write after TLS. For a thermostat POST the order is `execLock → OAuth service → store writer → stream.dispatch.RLock → ts.mu`. The POST also checks the current plan and limits and marks handoff before releasing the dispatch and grant locks. No socket I/O holds those locks. A revoked request can finish a previous handoff but cannot initiate another. A blocked confirming GET leaves an already dispatched POST uncertain.

The action caller binds `Authorize` directly to `grants.Dispatch(ctx, id, check)` with the admitted request context. Check `ActionResult.Err` for `oauth.ErrDenied` or `storage.ErrInvalid` before using a device result or caching a response. These errors survive transport wrapping and grant cancellation. A no-op uses the same decision and retains the current approval on denial.

Initial issuance and same-generation rotation use ordinary paired commits. A failed final directory flush stops the run and withholds the token response. If both renamed files survive as a consistent clean pair, startup accepts that revision, including the spent refresh digest on rotation. Invalidation and generation replacement use the separate two-phase recovery rule.

Callback workers use `WithCallback` to register a cancellable context and `Dispatch` on each attempt. A refresh preserves the callback generation. Only a verified HTTP 400 from the configured skill endpoint with a valid `UNKNOWN_USER` error can revoke that generation. Late responses leave replacement grants intact. The callback sender is still pending.

### Action reservations

Each device ID must occur once per action batch. A device can carry several distinct capability and instance pairs. The action handler projects the largest possible response before admitting a batch. Concurrent deliveries with the same link generation and request ID wait for one owner within the shared 1.5-second budget. Each waiter checks its own bearer and the durable record after waking. The store writer verifies the original access digest, binding, generation and expiry at reservation and completion. Grant replacement and revocation clear the ledger in the same commit.

Each record binds the request ID digest to the exact body digest and the combined fingerprints of the requested device IDs, including absent devices. Only hashed IDs and outcome codes are stored. Changed content or mapping returns 400. Each pending slot reserves the longest possible code, `DEVICE_UNREACHABLE`. The complete record omits the pending flag and fits in the same space. The serialized array is limited to 8 MiB and 1,024 entries. Full capacity returns 503 for new work. Expiration is measured from reservation, with expired slots reclaimed at admission and startup.

Commands for distinct thermostats run concurrently. A room acquires its execution lock before it competes for one of eight HA slots. All results commit together. Unknown devices get a device-level result. Unsupported capabilities and invalid values get capability-level errors before any HA work. Replay reconstructs those errors from the matching request even when a pending batch survived restart. Each device has at most one writable temperature capability. A pending batch without an owner returns an uncertain error for each write, even if some siblings succeeded. A fresh subscription supplies the new target snapshot after restart. A source change or removal replaces the entire affected record with its request digest, expiry and discard marker before serving, so a revert cannot revive a cached reply.

The public two-second deadline starts before body upload. Reservation, queueing and all HA calls share at most 1.5 seconds and stop 500 ms before that deadline. The ledger gets at least the remaining public deadline or a local 500 ms window after HA work, independent of a client disconnect. A blocked writer can outlast the HTTP deadline. In that case the public handler returns an empty 503 and drops any late reply. The action worker keeps its peer and global admission slots until it exits. A normal reply waits for that exit, up to the deadline, so a client within its limit never competes with its own finished request. Each decoded batch that fits the response limit logs one `action_status` record with the hashed request ID, configured device IDs, outcomes, duration and whether the ledger holds the final result. Shutdown drains those workers before closing storage. Saving narrower installation limits survives both deadlines and grant cancellation. If the result cannot be committed in time, the reservation remains pending and prevents another POST. The result commit still requires the original bearer under the store writer lock. Revocation cancels access to the ledger. HA and response handoffs retain the original request cancellation.

Installation limits survive revocation. When a commit changes approvals, a failed write or flush of the staged state file leaves that file in place. Startup then requires offline recovery to prevent reuse of a wider range. A failed reservation or result commit with unchanged approvals keeps the ordinary paired-store recovery rules.

### Trust Boundaries and Credentials

The adapter keeps three credentials and two HTTP transports completely separate:

| Credential | Where it is sent | TLS trust |
| --- | --- | --- |
| Adapter OAuth access & refresh tokens | Received from Yandex on public HTTPS routes | Public HTTPS server TLS |
| HA long-lived access token | Sent only to the configured HA origin (`Authorization: Bearer` on REST, `auth` message on WebSocket) | Optional private `home_assistant.ca_file` scoped only to HA |
| Yandex Dialogs notification token | Sent only to `dialogs.yandex.net` (`Authorization: OAuth`) | Standard public system roots (never trusts `home_assistant.ca_file`) |

- **No HTTP redirects**: Both HA REST, HA WebSocket upgrade, and Yandex callbacks disable redirects (`http.ErrUseLastResponse`). Any `3xx` response is treated as an error so tokens can never be forwarded to another host.
- **Closed allowlist**: Only devices and entities declared in the validated YAML config can be subscribed to, read, or written. Caller `custom_data` never changes routing, target entities, or limits.

---

## 2. Communication Nuances: Webhook, REST, and WebSocket

### 2.1 Yandex <-> Adapter (Synchronous Webhook REST)

Yandex Smart Home calls the adapter's public HTTPS endpoint synchronously:

| Endpoint | Purpose | Auth |
| --- | --- | --- |
| `HEAD /v1.0`, `HEAD /v1.0/` | Availability probe (200, empty body, no redirect) | None |
| `GET /v1.0/user/devices` | Discovery: returns device descriptors and effective thermostat ranges | Bearer token |
| `POST /v1.0/user/devices/query` | Reads current live state from the synchronized HA WebSocket snapshot | Bearer token |
| `POST /v1.0/user/devices/action` | Executes temperature commands and returns per-capability `DONE` or `ERROR` | Bearer token |
| `POST /v1.0/user/unlink` | Revokes the local link and cancels queued outbound work | Bearer token |

Key webhook and REST nuances:

- **Strict latency budgets**:
  - Yandex gives **3 seconds** total including network transit.
  - The adapter enforces a **2-second** budget for the whole request batch.
  - All Home Assistant work for a batch shares a single **1.5-second** deadline (`WithBudget`), covering per-thermostat lock wait, optional pre-read `G₀`, `POST`, optional confirming read `G`, and optional WebSocket wait. No phase gets a fresh 1.5-second timer.
  - If Yandex or the client disconnects early, the adapter cancels in-flight HA calls right away.
- **No blind retries**:
  - A thermostat write (`POST /api/services/climate/set_temperature`) is sent **at most once** per accepted logical request.
  - If a write fails before the first HTTP bytes reach HA, it is `OutcomeNotSent` (safe).
  - If HA explicitly returns `401`, `403`, or `404` on `POST`, it is `OutcomeRejected` (HA refused the call; the previous confirmed target stays valid).
  - If HA returns `5xx`, `204`, `3xx`, malformed JSON, a TCP reset, or times out after bytes were sent, the result is `OutcomeUncertain`: the adapter never retries automatically, returns an error (`DEVICE_UNREACHABLE` for timeout/reset/unconfirmed, `INTERNAL_ERROR` for unexpected status/format/redirect/auth), and marks the thermostat target ambiguous.
- **Per-thermostat serialization**:
  - Commands for the same thermostat run one at a time. If the wait exceeds the caller budget, the waiting command returns `DEVICE_BUSY` without touching HA.
  - Commands for different thermostats run in parallel without blocking each other.

### 2.2 Adapter -> Yandex (Asynchronous Callbacks)

When real device state or discovery ranges change in Home Assistant, the adapter pushes updates asynchronously to Yandex Dialogs:

- **State callback**: `POST https://dialogs.yandex.net/api/v1/skills/{skill_id}/callback/state`
- **Discovery callback**: `POST https://dialogs.yandex.net/api/v1/skills/{skill_id}/callback/discovery`

Key callback nuances:

- **Live WebSocket source of truth**: Query and callbacks always follow the live HA WebSocket stream. Confirming a command over REST does **not** invent a fake WebSocket update or sensor measurement. If REST confirmed `20.5 °C` while WebSocket still shows `19 °C`, a query may briefly return `19 °C` until the real HA event arrives, while the next relative command (`+1 °C`) still uses the confirmed `20.5 °C` base.
- **Event ordering and batching**: Callbacks keep non-decreasing per-device `ts` timestamps, group up to 5 devices per request, suppress unchanged repeats, and require HTTP `202` with `status: ok` before advancing the accepted projection.
- **Revocation on `UNKNOWN_USER`**: A verified HTTP `400` with `error_code: UNKNOWN_USER` for the active link stops callbacks and revokes the local link.

### 2.3 Adapter <-> Home Assistant (WebSocket + Scoped REST)

The adapter combines a single live WebSocket stream with narrowly scoped REST calls:

1. **WebSocket stream (`/api/websocket`) — primary state channel**:
   - Connects once, completes `auth_required -> auth -> auth_ok`, and sends `subscribe_entities` with a non-empty deduplicated list of configured entities (an empty list in HA would subscribe to every entity in the house).
   - Waits for both `result: {success: true}` and the initial full `"a"` snapshot before marking the stream current.
   - Applies compact incremental events (`a` add, `c` change with `+` additions and `-` attribute removals, `r` remove) atomically before notifying observers.
   - Runs periodic heartbeats. On disconnect, heartbeat timeout, or malformed frame, invalidates the current snapshot immediately and reconnects with exponential backoff (`1s` to `10s` with jitter).
   - **Generation isolation**: Each connection gets a new monotonic `subGen`. State is never merged across connections, and late REST responses from an old generation are discarded. There is no periodic REST polling fallback.

2. **Scoped REST calls — validation, writes, and bounded readback only**:
   - `GET /api/config`: Called once per new WebSocket subscription to verify that HA's installation temperature unit is `°C`. Until verified for the current `subGen`, thermostat writes are blocked and WS frames cannot narrow saved limits.
   - `POST /api/services/climate/set_temperature`: The only write endpoint in v1. The JSON body contains **only** `entity_id` and numeric `temperature` (never `hvac_mode`, so HA preserves the current `heat`/`cool` mode).
   - `GET /api/states/{entity_id}`: Used only for targeted per-entity reads:
     - **`G₀` (pre-planning read)**: Executed before planning (for both relative and absolute commands) whenever the thermostat is in `targetAmbiguous` or `eligibilityRevoked` state, up to the next full WebSocket reconnect.
     - **`G` (post-write readback)**: Executed at most once after an accepted HTTP `200` `POST` when neither the `POST` body nor a qualifying WebSocket event already confirmed the requested target.

### 2.4 Thermostat Write Sequence

```mermaid
sequenceDiagram
    participant Y as Yandex
    participant A as HA Adapter
    participant REST as HA REST
    participant WS as HA WebSocket

    Y->>A: POST /v1.0/user/devices/action (within 2s / 1.5s HA budget)
    Note over A: 1. Validate the batch, project reply size and reserve before HA work
    Note over A: 2. Acquire per-thermostat lock (DEVICE_BUSY on timeout)

    opt targetAmbiguous OR eligibilityRevoked
        A->>REST: G0 GET /api/states/{entity_id}
        REST-->>A: 200 state (or 404 sets eligibilityRevoked)
        Note over A: Retain valid bounds and reject if controlRev changed during G0
    end

    Note over A: 3. Plan target on exact decimal grid (no-op returns DONE with 0 POST)

    A->>REST: TLS connect and pre-wire check (subGen, controlRev, limits)
    A->>REST: P POST /api/services/climate/set_temperature (entity_id, temperature)
    REST-->>A: 200 empty list or changed states

    alt Confirmed by POST or qualifying WS event
        A-->>Y: 200 DONE
    else Accepted but not yet confirmed
        A->>REST: G GET /api/states/{entity_id} (canceled early if qualifying WS arrives)
        REST-->>A: 200 state
        alt Exact target match in G
            A-->>Y: 200 DONE
        else Valid differing target in G
            WS-->>A: Wait for qualifying WS match until original 1.5s deadline
            A-->>Y: 200 DONE (if matched in time) or DEVICE_UNREACHABLE (Uncertain)
        end
    end
```

### 2.5 Why Confirmation Needs Orthogonal State

A temperature number in HA is **not** a unique command ID. If command 1 (`20.5 °C`) timed out with `504` and command 2 (`20.5 °C`) later runs, a WebSocket event reporting `20.5 °C` might be a delayed echo of command 1.

To handle all interleavings cleanly without a growing ledger and without trusting HA timestamps, the adapter separates thermostat state into five orthogonal layers:

1. **Subscription generation (`subGen`)**: Resets per-subscription target ambiguity and eligibility flags when a fresh full WebSocket snapshot arrives after reconnect, while keeping persisted safety limits.
2. **Monotonic control revision (`controlRev`)**: Incremented only when a field planning reads changes (`state`, target, bounds, step, features, modes, unit, dual-target fields, removal, or reconnect; see `thermostat.ControlAttribute`). Room measurements (`current_temperature`, `current_humidity`), `hvac_action` and every other attribute leave it unchanged. Checked under `stream.dispatch.RLock()` inside `serviceConn.Write` after TLS negotiation right before the first HTTP bytes enter the socket (releasing the lock prior to `Conn.Write` and recording `handedOff` at that exact boundary; see [ADR-0003](adr/0003-storage-revoking-marker-and-ha-transport.md)), catching ABA returns (`19 -> 22 -> 19` or `heat -> off -> heat`) while allowing harmless room-sensor updates.
3. **Target certainty (`restAhead`, `targetAmbiguous`, bounded echo marker)**:
   - A single REST-confirmed write ahead of WebSocket sets `restAhead`. If the matching WS target arrives first, it syncs cleanly without ambiguity. The adapter processes these updates even when a later command is rejected or never sent.
   - An uncertain write, a second write before WS catches up, or an unexpected WS target while `restAhead` switches the thermostat to `targetAmbiguous` for the rest of that subscription.
   - The adapter remembers successful and uncertain targets from the start of each subscription. In `targetAmbiguous` mode, every valid command (relative or absolute) runs `G₀` first, and a fixed-capacity replay-echo marker blocks WS confirmation for targets that could be delayed echoes of earlier writes (requiring REST `POST` or `G` confirmation instead).
4. **Eligibility revocation** (`eligibilityRevoked`) prevents partial reads from reusing old metadata after a `GET 404` or conflicting evidence during an uncertain write. Conflicts include `off`, a mode switch, lost single-target support and incompatible metadata. Recovery requires a fresh subscription, a complete valid pre-read or one WebSocket event reporting the active mode, numeric target, bounds, capabilities, supported modes and step. A configured device-verified step can supply a missing step. With no uncertainty, an ordinary `off` state still returns `DEVICE_OFF` without a read.
5. **Safety limits (`approved`, `gridBlocked`, `verifiedGen`, `corruptApproval`)**: Restored at startup before live data, verified per subscription for `°C`, narrowed immediately by every valid Celsius observation (from WS, `POST`, `G₀`, or `G` — even during `off`, lost support, or failed commands), and never widened automatically. Incompatible steps narrow bounds onto the last allowed grid while setting `gridBlocked`; degenerate intersections (`< 2` points) keep the last valid discovery descriptor while blocking writes until a valid `>= 2`-point intersection returns.

---

## 3. Complete Thermostat Fields Reference

### 3.1 Operator Configuration Fields (`adapter.yaml`)

Declared by the operator under `devices[]` in the strict YAML configuration file:

| Field | Type | Required | Purpose |
| --- | --- | --- | --- |
| `id` | string | Yes | Stable Yandex logical device ID (unique within the skill; never reused for another device or type). |
| `type` | string | Yes | Must be `thermostat` for writable heating/cooling control. |
| `name` | string | Yes | Display name shown in Yandex Smart Home (operator text; changing it does not widen saved limits). |
| `room` | string | Yes | Room name shown in Yandex Smart Home (operator text; changing it does not widen saved limits). |
| `entity` | string | Yes | Single HA `climate.*` entity ID. Only one thermostat device may write to a given HA entity. |
| `min` | YAML number | Yes | Unquoted finite decimal minimum target temperature in °C (quoted strings are rejected). Must be strictly less than `max`. |
| `max` | YAML number | Yes | Unquoted finite decimal maximum target temperature in °C (quoted strings are rejected). Changing `min`, `max`, or `step` in config is the operator's explicit approval of a new range. |
| `step` | YAML number | No | Optional unquoted finite decimal device-verified temperature step in °C (quoted strings are rejected). Used when HA omits `target_temp_step`, or to coarsen HA's step by a positive whole multiple. |

---

### 3.2 Home Assistant `climate.*` Entity Fields

Read from HA WebSocket (`subscribe_entities`) and scoped REST (`/api/states/{entity_id}` and `/api/services/climate/set_temperature`):

| HA Field | JSON Type | Control Rev? | Purpose and Rules |
| --- | --- | --- | --- |
| `entity_id` | string | N/A | Must exactly match the configured `climate.*` entity. Mismatches fail with `INTERNAL_ERROR`. |
| `state` | string | Yes | Current HVAC mode (`heat`, `cool`, `off`, `heat_cool`, `unavailable`, `unknown`, etc.). V1 allows writes only when active mode is `heat` or `cool`. `off` -> `DEVICE_OFF`; `unavailable`/`unknown`/missing -> `DEVICE_UNREACHABLE`; other modes -> `INVALID_ACTION`. Switching `heat <-> cool` mid-write blocks `DONE`. |
| `attributes.temperature` | JSON number | Yes | **Target setpoint** in °C (never a room measurement). Must be finite and numeric. Used as base for relative commands and checked with exact decimal equality (no rounding) for confirmation. |
| `attributes.current_temperature` | JSON number | **No** | Measured room temperature. Exposed only via `sensor.climate` if configured. Never used as target base or confirmation proof. Updating it alone does **not** increment `controlRev` and does **not** cancel an in-flight plan. |
| `attributes.current_humidity` | JSON number | **No** | Measured room humidity. Exposed only via `sensor.climate` if configured. Updating it alone does **not** increment `controlRev`. |
| `attributes.min_temp` | JSON number | Yes | Hardware minimum target temperature in °C. Intersected with configured `min` and persisted `approved.Range.Min`, rounded inward to the step grid. Must satisfy `min_temp <= max_temp`. |
| `attributes.max_temp` | JSON number | Yes | Hardware maximum target temperature in °C. Intersected with configured `max` and persisted `approved.Range.Max`, rounded inward to the step grid. |
| `attributes.target_temp_step` | JSON number | Yes | Hardware setpoint step in °C (positive). If absent, configured `step` is required. Incompatible steps block writes while still narrowing valid bounds onto the last allowed grid. |
| `attributes.supported_features` | unsigned integer | Yes | HA `ClimateEntityFeature` bitmask. Bit `1` (`TARGET_TEMPERATURE`) is required for single-target writes. Missing/malformed -> `INTERNAL_ERROR`; bit `1` unset -> `INVALID_ACTION`. |
| `attributes.hvac_modes` | array of strings | Yes | Non-empty strings listing modes supported by the device. Must contain `heat` or `cool`, and must include the current active mode when active. |
| `attributes.target_temp_low` | JSON number or `null` | Yes | Dual-target lower bound. Must be absent or `null` in v1; a numeric value rejects writes with `INVALID_ACTION`. |
| `attributes.target_temp_high` | JSON number or `null` | Yes | Dual-target upper bound. Must be absent or `null` in v1; a numeric value rejects writes with `INVALID_ACTION`. |
| `attributes.temperature_unit` | string (optional) | Yes | Optional per-entity unit override. When present, must equal `"°C"` (matching HA's `/api/config` `unit_system.temperature`). Any mismatch rejects the observation without corrupting saved limits. |

#### HA Compact WebSocket Envelope Fields (`subscribe_entities`)

| Wire Key | Meaning |
| --- | --- |
| `a` (top-level) | Entity additions (full state snapshot for each entity). Required for the initial event. |
| `c` (top-level) | Incremental entity changes containing `+` (added/updated fields) and/or `-` (removed attribute names under `a`). |
| `r` (top-level) | List of removed entity IDs (deletes the entity from the live snapshot and increments `controlRev`). |
| `s` (inside entity) | Entity `state` string. |
| `a` (inside entity) | Entity `attributes` map (merged on `+`, deleted by key on `-`). |
| `c`, `lc`, `lu`, unknown metadata keys | HA context, timestamps, and future compact metadata keys (such as `lr`). Accepted on the wire and intentionally ignored — confirmation and ordering never depend on HA timestamps. |

---

### 3.3 Yandex Smart Home Thermostat Fields

#### Discovery (`GET /v1.0/user/devices`)

| Field | Value / Type | Meaning |
| --- | --- | --- |
| `id` | string | Configured logical device ID. |
| `name`, `room` | string | Configured device name and room. |
| `type` | `"devices.types.thermostat"` | Yandex device type for thermostats. |
| `status_info.reportable` | `true` | Adapter sends asynchronous availability callbacks. |
| `capabilities[0].type` | `"devices.capabilities.range"` | Single writable capability in v1. |
| `capabilities[0].retrievable` | `true` | Current target can be queried. |
| `capabilities[0].reportable` | `true` | Target changes are reported via callbacks. |
| `capabilities[0].parameters.instance` | `"temperature"` | Target temperature instance. |
| `capabilities[0].parameters.unit` | `"unit.temperature.celsius"` | Always Celsius in v1. |
| `capabilities[0].parameters.random_access` | `true` | Supports setting an exact temperature directly. |
| `capabilities[0].parameters.range.min` | number | Effective approved minimum on the grid (`approved.Range.Min`). |
| `capabilities[0].parameters.range.max` | number | Effective approved maximum on the grid (`approved.Range.Max`). |
| `capabilities[0].parameters.range.precision` | number | Effective approved step (`approved.Range.Precision`). |

#### Query (`POST /v1.0/user/devices/query`) & State Callbacks

| Field | Value / Type | Meaning |
| --- | --- | --- |
| `capabilities[0].state.instance` | `"temperature"` | Target temperature instance. |
| `capabilities[0].state.value` | number | Live HA `attributes.temperature` from the WebSocket snapshot (never room temperature). |
| `error_code` | string (on device error) | Set when the thermostat is unavailable/offline; capability state is omitted. |

#### Action Request & Response (`POST /v1.0/user/devices/action`)

| Field | Direction | Type / Values | Meaning |
| --- | --- | --- | --- |
| `capabilities[0].type` | Request & Response | `"devices.capabilities.range"` | Must match the thermostat's single supported capability (`INVALID_ACTION` otherwise). |
| `state.instance` | Request & Response | `"temperature"` | Must be `temperature` (`INVALID_ACTION` otherwise). |
| `state.value` | Request | finite JSON number | Requested absolute target or relative delta (`INVALID_VALUE` for strings, `null`, booleans, overflow, etc.). |
| `state.relative` | Request (optional) | boolean (default `false`) | `true` adds `value` to the latest confirmed target; `false` or omitted sets an absolute target. Non-boolean -> `INVALID_VALUE`. |
| `state.action_result.status` | Response | `"DONE"` or `"ERROR"` | Result of executing and confirming the command. |
| `state.action_result.error_code` | Response (on error) | `DEVICE_NOT_FOUND`, `INVALID_ACTION`, `INVALID_VALUE`, `DEVICE_OFF`, `DEVICE_BUSY`, `DEVICE_UNREACHABLE`, `INTERNAL_ERROR` | Standardized Yandex error code (raw HA errors are never exposed). |

---

### 3.4 Adapter Internal Thermostat State & Component Result Fields

#### Internal Orthogonal State (`internal/homeassistant`, per writable entity)

| Field | Layer | Lifetime | Purpose |
| --- | --- | --- | --- |
| `execLock` | Concurrency | Process | Size-1 channel serializing actions on this thermostat while keeping other thermostats parallel. |
| `subGen` | WebSocket | Current WS session | Active subscription generation ID. Resets target certainty and eligibility flags on reconnect. |
| `controlRev` (`Snapshot.revs[entity]`) | WebSocket | Monotonic in session | Increments when the state, a `thermostat.ControlAttribute` or the entity's presence changes; ignores room readings, `hvac_action` and other attributes. Used by the pre-wire guard to catch ABA changes. |
| `restAhead` | Target certainty | Current WS session | `true` when one REST-confirmed write has not yet appeared on the WebSocket stream. |
| `restTarget` | Target certainty | Current WS session | Canonical decimal target of that single ahead write (used as base for the next delta without overwriting query). |
| `targetAmbiguous` | Target certainty | Until reconnect | `true` after any uncertain write, second write while `restAhead`, or unexpected WS target while `restAhead`. Forces a fresh `G₀` before every valid command until a new subscription's full snapshot arrives. |
| `replayTargets` / `replayOverflow` | Target certainty | Until reconnect | Bounded set (max 64 canonical targets + overflow flag) of targets previously sent or uncertain on this `subGen`. Blocks WS confirmation of potential delayed echoes in ambiguous mode. |
| `inFlight` (`activeWrite`) | Execution | Single action | Tracks the active POST's `gen`, `plan`, `target`, `mode`, `allowWS`, live WS status (`wsNone`/`wsMatched`/`wsConflicted`), `wsRevoked`, and wakeup channel `notify`. |
| `eligibilityRevoked` | Eligibility | Until full recovery / reconnect | `true` after `GET 404`, explicit `off`, lost support, dual-target, mode switch, or contradictory metadata. Cleared only by a strictly full valid `G₀`, full valid WS state, or reconnect. |
| `limits` | Limits | Config revision | Immutable household-approved `min`, `max`, `step` from compiled config. |
| `approved` | Limits | Persisted across restarts | Last valid effective `thermostat.Approval` (`Limits` + aligned `Range`). Tightens monotonically; preserved during outages and temporary `< 2`-point intersections. |
| `corruptApproval` | Limits | Until operator fix | `true` when restored persisted approval failed validation (blocks writes with `INTERNAL_ERROR` and never self-heals from a wide snapshot). |
| `verifiedGen` | Limits | Current WS session | The active generation verified as Celsius. Disconnect or an explicit unit mismatch clears it and blocks writes and limit updates. A failed configuration request preserves the last verification for the live session. |
| `unitRev` | Limits | Client lifetime | An explicit non-Celsius result invalidates pending plans and REST evidence even if Celsius returns before the request completes. Older checks cannot override newer successful checks. |
| `gridBlocked` | Limits | Until compatible grid | `true` when HA reports invalid bounds, an incompatible step, or `< 2` points in the intersection; clears automatically when a valid compatible intersection returns. |

#### Public Component Result (`homeassistant.ActionResult`)

| Field | Type | Meaning |
| --- | --- | --- |
| `Outcome` | `ActionOutcome` | Separates write certainty from error codes: `OutcomeDone`, `OutcomeNotSent` (0 POST), `OutcomeRejected` (POST 401/403/404), or `OutcomeUncertain` (sent to HA, final state unknown). |
| `Code` | string | Public Yandex error code (empty on `OutcomeDone`). |
| `Target` | `json.Number` | Confirmed canonical target temperature on `OutcomeDone`. |
| `Approval` | `thermostat.Approval` | Latest valid effective approval to persist and advertise in discovery (returned even on error). |
| `Err` | error | Sanitized internal error (never contains tokens, raw URLs, or upstream response dumps). |

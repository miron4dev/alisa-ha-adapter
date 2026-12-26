# Alisa Home Assistant Adapter v1

**Status** — Final specification for implementation, reviewed 15 December 2026.

**Repository** — [miron4dev/alisa-ha-adapter](https://github.com/miron4dev/alisa-ha-adapter) · **Release criteria** — [Acceptance tests](acceptance.md)

## 1. Purpose and first release

Make Alisa a consistent voice interface to Home Assistant (HA) across manufacturers and device categories. The household should be able to replace a device, keep its familiar name and continue using the same commands. HA handles the hardware integrations. The adapter translates selected HA entities into Yandex devices, capabilities and properties. Exposure is always opt-in.

V1 delivers two reusable device types, a thermostat and a room climate sensor. A compatible HA installation can use either type independently. Changing brands within a supported type requires only configuration. Supporting a new kind of device requires a reviewed mapping and tests.

### First household

One family uses Russian voice commands on an Alisa speaker and the Home with Alisa app. One household links one private Yandex Smart Home skill to one HA installation. Anyone deploying this public code supplies their own skill and credentials. There is no shared service operated by the repository owner.

Use tado X for heating control and as the primary source for both measured temperature and humidity. Use SwitchBot as an independent fallback for each measurement and the sole CO₂ source. This ordering belongs in the household configuration. No code path may rely on a manufacturer name, integration name, specific entity ID or brand prefix.

The family can set the room to 21 °C, ask for two degrees more or less, and ask for measured temperature, relative humidity and CO₂. A change in HA should appear in the app within ten seconds without a manual refresh under normal conditions. Adding another room with supported devices takes a configuration change, validation and restart.

V1 excludes separate account links, multiple homes per instance, thermostat power and mode changes, other device types, speaker playback, announcements, Yandex scenarios as HA triggers, device pairing, an admin UI and Prometheus. State notifications to Yandex are required. Network provisioning and live deployment are separate work.

## 2. System boundary

The adapter supports two mutually exclusive configurations. Direct HA mode (`home_assistant:`) holds the HA credential and is restricted to private use. The diagram below describes that transport. Keep direct mode outside the public DMZ.

In [segmented mode](network.md), the DMZ adapter (`broker:`) has logical devices and an mTLS client key. Only the private `alisa-ha-broker` holds the HA token, entity mapping and thermostat policy. [ADR-0007](adr/0007-ha-broker-protocol-and-handoff.md) defines the implemented protocol, [binding checks](#authorization-across-configuration-changes), final HA handoff, durable limits, deduplication and independent client revocation. Never fall back to direct access. Public rollout requires [segmented deployment evidence](acceptance.md#segmented-deployment-review) and permit lifetime calibration on the target VMs.

```mermaid
flowchart TD
    User[Family speaker or app] --> Y[Yandex Smart Home]
    Y -->|HTTPS device requests and token exchange| A
    Browser[Linking browser] -->|HTTPS authorization| A
    subgraph VM[Dedicated Proxmox QEMU VM]
        A[Go adapter in Docker] --- State[(Private state volume)]
        A --- Record[Separate installation record]
        CLI[Operator CLI] -->|Unix socket| A
    end
    A -->|HTTPS reads and actions| HA[Home Assistant]
    HA -->|WebSocket state stream| A
    HA --- Devices[Configured HA entities]
    A -->|HTTPS state and discovery callbacks| Y
```

Only the adapter's public HTTPS routes are intended for internet access. HA remains private. The browser used for account linking must also reach the authorization page. In direct mode the adapter talks directly to HA and Yandex. It has no vendor-specific cloud client, third-party relay, external database, cache service or message broker. The design makes no claim that the speaker, HA integrations or devices themselves work offline.

### Timing contract

| Measurement | Requirement |
| --- | --- |
| Yandex request from connection setup to receipt of reply | [Three seconds total, including transit](https://yandex.ru/dev/dialogs/smart-home/doc/ru/start). |
| Adapter processing from request receipt | Project budget of two seconds for the entire batch. Share a maximum of 1.5 seconds across all HA work, including any readback. Cancel earlier if the client leaves. |
| HA change to callback | [Send within five seconds](https://yandex.ru/dev/dialogs/smart-home/doc/ru/concepts/notifications-requirements). Dispatch promptly and measure receipt at the test server. Track late delivery separately during outages. |
| Family experience in a healthy home | Verify the HA target changes within two seconds of adapter receipt and the app reflects HA changes within ten seconds of the HA event. Measure these separately from voice recognition and sensor sampling. |
| HA recovery | Reconnect and obtain a fresh snapshot within 30 seconds of HA becoming reachable with valid credentials in the recovery test. |

The two-second processing budget, retry limits, rounding, fallback and storage policies below are project decisions. Provider requirements are linked at the point of use.

### Adding devices and device types

Build a registry keyed by the configured logical type. At startup, compile each entry into its public descriptor, exact HA read dependencies and permitted writes. Index dependencies by HA entity ID so a single update can refresh multiple devices. Keep the stable Yandex ID independent of the source entities.

| Responsibility | Shared across all device types | Defined by each mapping |
| --- | --- | --- |
| Configuration | Identity, room, explicit exposure, source priority and lookup | Permitted HA domains, attributes, units, required features and constraints |
| Discovery | User, IDs, response envelope and descriptor change detection | Yandex type, supported capabilities, properties and parameters |
| State | Snapshot lifecycle, source selection, change detection and callback delivery | Reading extraction, normalization and device availability |
| Control | Authentication, deduplication, deadlines, request dispatch and response envelopes | Accepted capability and instance, value checks, permitted HA operation and confirmation criteria |

Mappings consume validated configuration and an immutable snapshot. They return descriptors, normalized state or a typed action plan. Only the HA transport executes approved plans. No raw service name, template or arbitrary payload may come from the caller or configuration. Read-only mappings produce no actions.

For a new device category, register its mapping, declare any new operation explicitly, and add discovery, state, action, error and notification fixtures. Reuse the OAuth, HA connection, storage and callback machinery. V1 needs no runtime plugin loader. Prove reuse with two different installations in the [black-box suite](acceptance.md#black-box-scenarios).

## 3. Configuration and device identity

Use one strict UTF-8 YAML file. These names and addresses are examples. Device and room names are operator data and may use the household's spoken language. Repository text, code, diagnostics and examples use English.

```yaml
listen: ":8443"
tls:
  cert_file: /run/tls/fullchain.pem
  key_file: /run/tls/privkey.pem
state_dir: /var/lib/alisa-ha-adapter
installation_dir: /var/lib/alisa-ha-installation
home_assistant:
  url: https://ha.example.org
  token_file: /run/secrets/ha_token
yandex:
  skill_id: example-skill
  notify_token_file: /run/secrets/notify_token
  oauth_client_id: alisa-ha-adapter
  oauth_client_secret_file: /run/secrets/oauth_client_secret
devices:
  - id: living-heat
    type: thermostat
    name: Heating
    room: Living room
    entity: climate.living_room
    min: 16
    max: 24
  - id: living-air
    type: sensor.climate
    name: Room climate
    room: Living room
    properties:
      temperature:
        primary: {entity: climate.living_room, attribute: current_temperature}
        fallback: {entity: sensor.switchbot_temperature}
      humidity:
        primary: {entity: sensor.tado_humidity}
        fallback: {entity: sensor.switchbot_humidity}
      co2_level:
        primary: {entity: sensor.switchbot_co2}
```

- Device IDs are stable and unique within the skill. Never reuse an ID for a different device or change its type in place. HA areas and friendly names do not override the file. Only configured IDs, sources and operations are allowed. Multiple readings can share a single HA entity.
- A thermostat binds exactly one `climate.*` entity with a single target. Each HA entity ID may have only one writable binding across the configuration. Both `check` and `serve` reject a second writer during local validation, even with identical bounds. Identify both logical device IDs and the conflicting entity. Read-only selectors may share that entity and each other.
- A room sensor declares one or more of the three properties shown. For the initial room, configure all three with the source order shown. Additional rooms may omit unavailable properties or backups. The device registry is closed to other types and arbitrary field selectors.
- A reading uses a `sensor.*` state or the matching `current_temperature` or `current_humidity` attribute of a `climate.*` entity. CO₂ uses only a sensor state. Bind the actual HA entities during installation. [tado X devices measure temperature and humidity](https://help.tado.com/en/articles/8925897-what-are-the-individual-tado-x-devices-used-for). [HA documents Matter for tado X](https://www.home-assistant.io/integrations/tado/). Actual attribute and sensor availability depends on the installation.
- Reject duplicate YAML keys, unknown fields, missing identifiers or names, empty lists, invalid URLs, mismatched domains, identical primary and fallback selectors, invalid ranges, unreadable secrets and invalid TLS material. Never subscribe with an empty filter. Enforce the [discovery limit of 301 devices](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference/get-devices) and validate response size before accepting a configuration.
- `check --config <file>` is read-only. Validate the file and inspect each configured entity through HA. Report the exact device, source and reason for missing entities, incompatible metadata or permissions. Return nonzero on errors, including inability to complete live validation. An existing, temporarily unavailable source with known compatible metadata is a warning. Flag unavailable or unverified fallbacks explicitly.
- `serve --config <file>` rejects invalid local configuration before listening. Temporary HA outages and missing live readings degrade the affected functions. A missing primary must never prevent a healthy fallback from working. When metadata is incompatible, quarantine that source, report the reason and never issue an unsafe write. Require a successful live check before promotion.

### Authorization across configuration changes

The operator approves exposure by deploying a validated local configuration. Yandex requests cannot edit it. Apply changes as a single revision at restart. Before accepting requests, starting subscriptions or resuming durable work, verify the [installation record](#installation-record-and-startup), then compare the following identities.

| What changed | Required behavior |
| --- | --- |
| Installation ID, HA origin, Yandex skill ID or OAuth client ID | Bind each grant, pending authorization and item of work to this tuple and a unique link generation. A different tuple cannot reuse any authorization. Invalidate the old link and work durably before serving the new identity. Require fresh linking even if the configuration is later reverted. A mismatched installation record requires offline recovery. |
| Approved additions, same-type replacements, room, name, limits or reading selectors within the same installation | Keep the link. Rebuild the allowlist and subscriptions. Recompute discovery from the current descriptors. Discard obsolete pending writes. Never replay a previous action against a replacement entity. |
| Device, operation or reading removed | Immediately deny access under the new revision. Delete affected pending work, cached values and delivery history before sending anything. Keep only a non-sensitive request digest and outcome marker for the remaining deduplication window. Never return previously exposed data from a cached response. |
| Routine credential or certificate rotation for the same identities | Revalidate credentials and trust settings. Keep the link unless compromise is suspected, in which case revoke it. |

Use the normalized HTTPS scheme, lowercase hostname and effective port for the HA origin. Accept only a bare origin with an optional trailing slash. Reject user information, query strings, fragments and ambiguous hosts. Provision a new installation ID when replacing the HA installation behind the same URL. This is an operator responsibility because an origin alone cannot identify such a replacement.

Store a fingerprint of each device's type, selectors, units, operations and approved limits with its pending work. Revalidate each entry against the active link and mapping before first delivery and every retry. Drop changed or removed entries, including changed sources behind unchanged IDs. Rebuild partial batches from eligible entries, skip empty batches and reconcile changed mappings from fresh HA state. Recreate obsolete discovery work from the current descriptors. Never restore an old serialized request directly to the network.

### Mapping

| Yandex device | Exposed state | HA source and units |
| --- | --- | --- |
| `devices.types.thermostat` | `devices.capabilities.range`, instance `temperature`, `random_access: true`, `unit.temperature.celsius` | `attributes.temperature` in °C, the **target**. Only this device accepts writes. |
| `devices.types.sensor.climate` | `devices.properties.float`, instance `temperature`, `unit.temperature.celsius` | Measured °C from a sensor state or climate attribute. |
| Same room sensor | `devices.properties.float`, instance `humidity`, `unit.percent` | Relative humidity from 0 through 100 inclusive from a sensor state or climate attribute. |
| Same room sensor | `devices.properties.float`, instance `co2_level`, `unit.ppm` | CO₂ greater than zero in ppm from a sensor state. |

Use the [thermostat](https://yandex.ru/dev/dialogs/smart-home/doc/ru/concepts/device-type-thermostat), [climate sensor](https://yandex.ru/dev/dialogs/smart-home/doc/ru/concepts/device-type-sensor-climate), [range parameters](https://yandex.ru/dev/dialogs/smart-home/doc/ru/concepts/range-instance) and [float units and limits](https://yandex.ru/dev/dialogs/smart-home/doc/ru/concepts/float-instance) defined by Yandex. Advertise `status_info.reportable: true` for each device and `retrievable: true`, `reportable: true` for each capability and property. Publish each measurement once, on the room sensor. The thermostat's [HA attributes](https://www.home-assistant.io/integrations/climate/) named `temperature` and `humidity` are targets and must never answer a room measurement question.

### Reading selection

1. Evaluate the selectors independently on every relevant change and use the same result for queries and notifications. Require a current snapshot, available entity, present field and finite numeric value. For `sensor.*` entities, reject missing, `unknown`, `unavailable`, null, malformed and out-of-domain states; for `climate.*` measured attributes (`current_temperature`, `current_humidity`), reject `unavailable` entities and missing/null/malformed/out-of-domain attributes (an `unknown` HVAC mode state still allows valid numeric room measurements). Require matching HA sensor units (`°C`, `%`, `ppm`) and compatible device classes when supplied. For climate temperature use its temperature unit, verified against HA's configured unit. Climate current humidity is a percentage. V1 performs no unit conversion.
2. Select the first valid reading in configured order. Return to the primary immediately on recovery. A steady value alone does not make a reading stale. Never use a previous connection's snapshot as live evidence. Record which source won locally. Never send source identifiers to Yandex.
3. Validate before rounding. Report temperature to 0.1 °C and humidity and CO₂ to whole units, nearest with ties away from zero. Reject a result that violates the Yandex limits after rounding. Suppress changes that leave the published value and availability unchanged.
4. Keep a room sensor online while any property is valid. Omit an unavailable property from queries and updates, never invent a zero or reuse its old value. Report recovery even if the recovered number equals the last good value. With no valid measurements, mark the sensor offline. A thermostat's availability is independent of the sensor. Verify how the app handles a previously cached, omitted property during [live acceptance](acceptance.md#household-acceptance).

For example, if tado X supplies 20.4 °C and invalid humidity, and SwitchBot supplies 19.8 °C, 46% and 735 ppm, the answer is **20.4 °C, 46%, 735 ppm**. A thermostat target of 21 °C remains a separate value.

## 4. Yandex requests

Implement the [REST interface](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference/resources) at the skill's HTTPS endpoint. The overview and [probe example](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference/check) differ on the trailing slash. Handle both directly.

| Method and path | Contract |
| --- | --- |
| `HEAD /v1.0` and `HEAD /v1.0/` | Unauthenticated 200, no body, no redirect, no internal health information. |
| [POST /v1.0/user/unlink](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference/unlink) | Require an empty body and no query string, including a bare `?`. Revoke the link durably, cancel its queued work and return only `request_id`. |
| [GET /v1.0/user/devices](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference/get-devices) | Return `payload.user_id` equal to `owner` and `payload.devices[]` with stable ID, name, room, type, status information and the mapped descriptors. |
| [POST /v1.0/user/devices/query](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference/post-devices-query) | Read top-level `devices[].id`. Return `payload.devices[]` with IDs and typed capability or property states containing `instance` and numeric `value`, or a device error. |
| [POST /v1.0/user/devices/action](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference/post-action) | Read `payload.devices[].capabilities[]`. Return `payload.devices[]` with each capability's `type`, `state.instance` and `state.action_result`. For a whole-device failure use `devices[].action_result` instead. |

All four user routes require `Authorization: Bearer <access_token>` and `X-Request-Id`. Authenticate before touching HA. Reject missing, expired, revoked or invalid credentials with 401 and a Bearer challenge. Reject repeated Authorization fields, duplicate decoded query names and query credentials named `access_token` in any letter case with 400. Require a single nonempty request ID, log it safely and echo it in successful HTTP 200 JSON responses, including mixed device outcomes. Keep request order. Ignore optional `custom_data` for routing and authorization.

Accept JSON for query and action. Limit public request bodies to 64 KiB. Reject malformed, oversized, empty or structurally ambiguous requests before side effects, including duplicate object keys and repeated action targets in one batch. Use 400 for invalid input, 404 for unknown paths and 405 for unsupported methods. Bound Yandex JSON responses to 5,000 characters as a conservative application of the [console limits](https://yandex.ru/dev/dialogs/smart-home/doc/ru/start). Include the request ID in size checks and reject oversized batches before writes. Do not truncate valid JSON.

### Resource limits

These are v1 limits for a single household. Configure the [Go HTTP server](https://pkg.go.dev/net/http#Server) explicitly and enforce application limits across connections. Reject excess work before allocating persistent state or scheduling HA operations.

| Resource | Bound and behavior |
| --- | --- |
| Public HTTP | 64 open connections including TLS handshakes, 8 per peer IP. Close excess connections. Limit active requests to 32 globally and 8 per peer across all streams. Return 429 for peer overload and 503 for global saturation when a response is possible. Keep local control independent. |
| Timeouts | `ReadHeaderTimeout` 2 s, `ReadTimeout` 3 s, `WriteTimeout` 3 s and `IdleTimeout` 15 s. Enforce the shorter device handler and HA budgets separately. Slow reads or writes terminate without unbounded draining. |
| Request metadata | `MaxHeaderBytes` 16 KiB plus a check on decoded headers and request target, 64 header fields, 128 bytes per request ID. Reject control characters, empty, repeated or comma-joined IDs. Reject multiple or combined Authorization credentials before parsing. |
| Linking | One open window, at most eight live browser transactions (two per IPv4 `/32` or IPv6 `/64`) and one unredeemed code. Expire each transaction with its window. A valid GET with the current browser cookie replaces that form, subject to the requesting peer’s limit. Allow 20 authorization and 20 token requests per minute per peer, at most 60 of each globally. Keep at most 256 peer counters for one minute and deny new entries at capacity. Excess requests return 429. Use the actual peer address. |
| Writes and callbacks | Up to eight HA actions concurrently, one per thermostat, and four callback sends concurrently with per-device ordering. Bounded waits consume the original deadline. At most 1,024 queued callback entries or 4 MiB, whichever comes first. Apply the overflow policy in §6. |
| Persistent request records | At most 1,024 action records or 8 MiB per installation, including pending records. Reserve space for the result before dispatch. Keep unexpired records for ten minutes. If full, reject new actions with 503 while still recognizing repeats. Never evict an active record to admit another write. |

### Thermostat writes

Require explicit household-approved `min` and `max` for every writable thermostat. The example values are synthetic. Compute the advertised [range](https://yandex.ru/dev/dialogs/smart-home/doc/ru/concepts/range) and permitted writes from the intersection with HA's `min_temp` and `max_temp`. Round endpoints inward to the HA grid. Use `target_temp_step` or an explicit device-verified `step` if missing. A configured step may coarsen the HA grid by an integer multiple. Require finite limits, a positive step and at least two valid setpoints. Missing household bounds fail configuration validation. Missing hardware bounds or incompatible metadata block writes.

Persist the last approved effective range per logical thermostat. Enforce narrower HA limits immediately. An HA update, replacement or restart must never widen the range or refine the step silently. Keep the prior restrictions until the operator explicitly approves the new range by deploying revised bounds or step after `check`. Block writes on an incompatible grid. Refresh discovery on effective changes. Preserve the last validated descriptor for discovery during outages. If no valid descriptor exists yet, fail discovery with 500 and report the reason locally.

1. Resolve the configured device, capability and instance before any HA call. Accept only finite JSON numbers and an optional boolean `relative` (default false). Serialize writes per thermostat. Deduplicate action requests by link, request ID and payload digest for ten minutes. Replay completed results only for an unchanged, authorized mapping. Reject ID reuse with a different payload or changed mapping and never submit a duplicate concurrent write. Persist a pending record before sending. If the result is uncertain after a restart, report an error and reconcile from HA.
2. For a relative command, add the delta to the latest confirmed target. For an absolute command, use the requested value. Never use a room reading as a target. Clamp to the effective limits, round to the nearest step from the minimum with ties upward, and bound again. Use decimal-safe arithmetic. An already satisfied target succeeds without a write.
3. Call [HA's REST action endpoint](https://contributors.home-assistant.io/core/internals/rest-api/) at `POST /api/services/climate/set_temperature` with only the configured `entity_id` and numeric `temperature`. Omit `hvac_mode` to [preserve the mode](https://www.home-assistant.io/actions/climate.set_temperature/). Never write HA state directly. Reject off or dual-target operation in v1.
4. Return `DONE` after HA accepts the call and the requested target is confirmed by its returned state, a matching live update or one bounded `GET /api/states/{entity_id}` readback. An empty change list alone proves nothing about the target. On timeout, cancel and never retry the write automatically. Reconcile any late change through notifications. Block further relative writes on uncertain state until a fresh target is available.

Use [Yandex error codes](https://yandex.ru/dev/dialogs/smart-home/doc/ru/concepts/response-codes). Queries put `error_code` on the device and omit its state when the whole device fails. Actions put `status: ERROR` and `error_code` in the relevant result. Never expose raw upstream errors.

| Condition | Code |
| --- | --- |
| Unknown or removed ID | `DEVICE_NOT_FOUND` |
| Unsupported capability, instance, mode combination or sensor write | `INVALID_ACTION` |
| Invalid action value or non-boolean relative flag | `INVALID_VALUE` |
| Thermostat explicitly off when asked to heat | `DEVICE_OFF` |
| Another write still in progress beyond the available budget | `DEVICE_BUSY` |
| Unavailable device, lost HA connection, timeout or unconfirmed write | `DEVICE_UNREACHABLE` |
| Unexpected HA response, upstream permission failure or internal fault | `INTERNAL_ERROR` |

### Worked command

The thermostat target is 21 °C and the room measures 20.4 °C. With request ID `example-42`, Yandex sends this action to raise the target by two degrees.

```json
{
  "payload": {
    "devices": [{
      "id": "living-heat",
      "capabilities": [{
        "type": "devices.capabilities.range",
        "state": {"instance": "temperature", "relative": true, "value": 2}
      }]
    }]
  }
}
```

With 23 °C in range and on the step grid, the only HA action body is

```json
{"entity_id": "climate.living_room", "temperature": 23}
```

After confirming the target, return the following result. The room reading remains 20.4 °C.

```json
{
  "request_id": "example-42",
  "payload": {
    "devices": [{
      "id": "living-heat",
      "capabilities": [{
        "type": "devices.capabilities.range",
        "state": {"instance": "temperature", "action_result": {"status": "DONE"}}
      }]
    }]
  }
}
```

## 5. Private skill and account linking

Create a private, unofficial Smart Home skill in Yandex Dialogs. Configure the public HTTPS base URL, registered client ID and secret, `/oauth/authorize` for authorization and `/oauth/token` for both token operations. Follow [private access](https://yandex.ru/dev/dialogs/smart-home/doc/ru/access) and [account linking settings](https://yandex.ru/dev/dialogs/smart-home/doc/ru/auth/add-skill-to-console). Allow for automatic moderation. Verify the family's speaker and app access with the single link.

Keep three credentials separate.

| Credential | Issuer and purpose |
| --- | --- |
| HA long-lived access token | Dedicated non-admin HA account. Used only for HA REST and WebSocket authentication. |
| Adapter access and refresh tokens | Issued to the registered Yandex OAuth client. The access token authenticates incoming device requests. |
| Dialogs notification token | Obtained by the skill creator through the [current official instructions](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference-alerts/resources-alerts). Used only for outbound callbacks. |

### Authorization code flow

Follow [Yandex's authorization server contract](https://yandex.ru/dev/dialogs/smart-home/doc/ru/auth/create-server), [OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749.html), [Bearer usage](https://www.rfc-editor.org/rfc/rfc6750.html) and [OAuth security best practices](https://www.rfc-editor.org/rfc/rfc9700.html).

1. The operator runs `alisa-ha-adapter link` inside the running container. Require a terminal on stdout before contacting the private Unix socket. Refuse redirected output without opening or replacing a window. On success, open one ten-minute window, replacing any earlier window. Print a cryptographically random eight-digit code once to the invoking terminal only. Keep the challenge in memory and close it after five failed attempts, success, expiration or restart. Rate-limit public attempts. Never expose a public route to start linking.
2. `GET /oauth/authorize` requires an open window, the registered client, `response_type=code` and an exact redirect URI of `https://social.yandex.net/broker/redirect`. Reject duplicates and prefix matches. Never redirect an invalid client or URI. Preserve any supplied `state` exactly. Support S256 PKCE, bind any challenge to the transaction and reject downgrade attempts. Do not assume the provider always sends a challenge.
3. Render a minimal no-store form. Bind the form POST to the validated transaction with a short-lived Secure, HttpOnly, SameSite cookie and CSRF token. Show which household access is being granted. Consume the window atomically on correct code submission and return HTTP 303 See Other to the validated redirect with a one-use, 60-second authorization code and the original state when supplied. Never forward the form POST to Yandex. Exclude codes from page resources, referrers and logs.
4. `POST /oauth/token` accepts form-encoded requests. Authenticate the confidential client through HTTP Basic or form credentials, rejecting conflicting methods. For `authorization_code`, verify the client, code, redirect and any required PKCE verifier before issuing a new link. For `refresh_token`, authenticate the same client and rotate the refresh token atomically. Reject replay. Revoke the affected token family on detected reuse of a consumed code or rotated refresh token. A new successful link replaces the prior link.
5. Return JSON with `access_token`, `token_type: Bearer`, integer `expires_in: 86400` and `refresh_token`. Refresh tokens expire 180 days after issue. Generate opaque codes and tokens from 32 random bytes, base64url encoded, except for the human code. Store only SHA-256 digests of high-entropy credentials and compare in constant time. Use no-store responses. Respect Yandex's 2,048-character token and 5,000-character response limits. Use standard OAuth errors including `invalid_client`, `invalid_grant` and `unsupported_grant_type`.
6. On unlink or grant expiry, apply the revocation procedure below. Access token expiry alone still permits a valid refresh grant to be used.

Token responses include `Cache-Control: no-store` and `Pragma: no-cache`. Return HTTP 400 with a JSON OAuth error for invalid form requests. Failed HTTP Basic authentication returns 401 with a Basic challenge. A failed storage commit releases no credentials. See [ADR-0005](adr/0005-oauth-token-families.md).

### OAuth replay retention

One link generation forms one token family. Following the [refresh rotation model in RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2), keep the relationship between spent tokens and the active grant. The storage limit below is a project decision.

- Persist one consumed authorization-code digest and at most 4,096 spent refresh-token digests per family. At 32 bytes per SHA-256 digest this bounds the replay data to 131,104 bytes plus fixed family metadata. Store the current credential digests separately. Commit each spent digest with its replacement before returning tokens.
- After client authentication, check spent digests before treating a credential as expired or unknown. A match returns `invalid_grant` and revokes that family. Unknown credentials never allocate records or revoke an unrelated link.
- Retain every digest while the family remains active, including across restarts and beyond the original code or token expiry. Each successful rotation extends the family through the new refresh token's 180-day lifetime. The ten-minute action cache and its eviction policy never apply to OAuth.
- At capacity, keep detecting replay. If another valid rotation would exceed the limit, revoke the family durably, return `invalid_grant` and require fresh linking. Never evict an older digest to make room. Apply the same persistence-failure rules as for any revocation.
- Purge the family's complete replay set in the same commit that ends it through expiry, revocation or replacement. Process overdue expiry before accepting traffic on startup. A new link starts with its own consumed code and no spent refresh tokens. Old credentials cannot invalidate the new family.

### Browser and token protections

Apply these headers to every authorization page, error and redirect. The form uses no third-party content. Follow [RFC 9700 on clickjacking](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.16) and [POST redirects](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.12).

```http
Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cache-Control: no-store
```

[Private pairing](adr/0004-private-pairing.md) uses `POST /link` over the private control socket. Process any overdue grant expiry durably before opening the window. A new window also discards any unredeemed authorization code. Only a submission bound to a live browser transaction counts toward the five incorrect entries. The browser cookie uses `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/` and the `__Host-` prefix. Its lifetime is bounded by the remaining window.

Parse authorization GET parameters only from the query. Accept the pairing POST fields `csrf` and `code` only from its form body and use the previously bound transaction. Require `application/x-www-form-urlencoded` at the [token endpoint](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.2). Reject query parameters on either POST, duplicate decoded parameter names even with identical values, repeated Authorization fields and any Basic plus form client credentials. Validate before choosing a value or consuming a grant. For [PKCE](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.8.2), require the S256 method and challenge together, then require exactly one matching verifier. Reject a verifier without a bound challenge, including on refresh.

Confirm the actual browser and token exchange against the private skill before release. Missing compatibility details are acceptance items. Never log query strings or form bodies to diagnose them, or weaken redirect checks.

### Revocation and dispatch

[Yandex unlink](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference/unlink) can take effect even if local processing fails. If delivery is uncertain or credentials may be exposed, run `alisa-ha-adapter revoke` in the running container. This idempotent command uses the private Unix socket, requires no Yandex or HA connectivity and has no public HTTP equivalent. Rotate compromised HA, Dialogs or OAuth client secrets separately at their issuers.

- Use the same durable invalidation for local revoke, authenticated unlink, grant expiry, confirmed current-link `UNKNOWN_USER` and grant-family replay. Revoke the old generation on replacement. Reject every old access token, refresh token and unredeemed code. Close pairing windows, clear browser transactions, pending actions, delivery queues, projections and deduplication records for the revoked link. A local revoke also cancels pairing when no link exists.
- Serialize invalidation, grant issuance, refresh and final dispatch authorization. At revocation start, close admission for the affected generation and cancel outstanding contexts. Commit invalidation and update the installation record before reporting success.
- Use a two-phase revocation protocol ([ADR-0003](adr/0003-storage-revoking-marker-and-ha-transport.md)): before mutating state, durably write and flush `marker: "revoking"` to `installation.json`, then clear the grant and link-scoped work and atomically flush both `state.json` and `installation.json` (`marker: "clean"`). If any revocation write, cancellation or flush fails, enter a terminal failure state for this run: reject all grants, stop public traffic and outbound work, report failure to the caller when possible and exit nonzero. Never transition back to `clean` after a revocation failure, even if storage recovers or a termination signal arrives. Any persisted `revoking` marker or torn commit blocks every subsequent start until offline recovery and fresh linking.
- Immediately before handing each write or callback to the transport, including after waiting for a lock and on each retry, verify the current generation, identity, authorization, approved operation and exposure under the same synchronization as revocation. For thermostat actions, recheck the original bearer before dialing and again at the first HTTP write after TLS for the preliminary GET, service POST and confirming GET. Check the current limits for a write. Recheck before replaying a cached result. Never resume revoked work. A request already handed off may still complete. Ignore late completions for superseded generations.
- A confirmed `UNKNOWN_USER` is an HTTPS 400 from the expected, verified callback endpoint with a valid error body containing `status: error` and `error_code: UNKNOWN_USER` for the current link. Yandex [requires notification suspension](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference-alerts/post-skill_id-callback-state). This project also revokes the local link and requires fresh pairing. A malformed body, transport failure, notification credential fault or delayed response for an old link cannot revoke a newer grant.

## 6. State synchronization

### Home Assistant

Use the [HA authentication API](https://contributors.home-assistant.io/core/internals/auth-api/) and [WebSocket API](https://contributors.home-assistant.io/core/internals/websocket-api/). Use TLS with normal certificate and hostname verification for HA and Yandex. Send the HA token as a Bearer credential over REST and only in the WebSocket authentication message.

Use separate transports for HA and Yandex. Disable automatic redirects on HA REST (including `check`), the [WebSocket handshake](https://pkg.go.dev/github.com/coder/websocket#DialOptions) and both callback operations. Set [Go's CheckRedirect](https://pkg.go.dev/net/http#Client) to return `http.ErrUseLastResponse` and treat every 3xx as failure, including same-origin and subdomain redirects. Never retry a supplied Location. Scope an optional `home_assistant.ca_file` to a separate [TLS root pool](https://pkg.go.dev/crypto/tls#Config) for the configured HA origin only. Yandex uses unmodified public system trust. Never add HA roots to process-wide or OS trust.

1. Open one connection to `/api/websocket`. Wait for `auth_required`, send `auth` with `access_token` and await `auth_ok`. On `auth_invalid`, report a credential fault and avoid a tight retry loop.
2. Send `subscribe_entities` with a unique integer ID and the nonempty, deduplicated list of configured entities. Require the matching successful result and initial event before declaring the cache current. The [HA implementation](https://github.com/home-assistant/core/blob/dev/homeassistant/components/websocket_api/commands.py) treats an empty list as unfiltered.
3. Decode the compact event format. Replace the old snapshot on initial `a` data. For later additions, changes and removals, apply `a`, `c` and `r` by entity. Merge only changed fields under `+`, delete removed attributes under `-`, and retain unchanged values. State and attributes use `s` and `a`. Apply each message atomically before remapping every affected device. Discard unconfigured data.
4. Answer queries from the synchronized snapshot. On loss of connection, heartbeat timeout, invalid delta or subscription failure, invalidate stale data and reconnect. Recompute availability, send transitions once and serve device errors until state is current. Use exponential backoff from one second with jitter capped at ten seconds. Restore the subscription and compare a new full snapshot with the last published values. Never merge across connection generations. No periodic ten-second polling fallback.
5. Use per-entity REST reads for validation and targeted readback only. A missing configured entity (HA 404) is unavailable. An unexpected status on an action endpoint is an upstream fault. A stale REST response must never overwrite a newer live change. Never request all states, accept arbitrary service names or send an HA token to a redirected origin.

### Yandex callbacks

[Private publication at least once](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference-alerts/resources-alerts) is required for notifications. After linking, initial discovery establishes the baseline. Use HTTPS POST with `Authorization: OAuth <notification token>` and JSON to `https://dialogs.yandex.net/api/v1/skills/{skill_id}/callback/` plus the operation below.

| Operation | Trigger and payload |
| --- | --- |
| [state](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference-alerts/post-skill_id-callback-state) | Relevant value or availability changes. Send `ts`, `payload.user_id` and nonempty `payload.devices[]`. Each device carries its `id` and at least one of `status`, changed `capabilities` or changed `properties`. Use the same typed states as query. |
| [discovery](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference-alerts/post-skill_id-callback-discovery) | Visible device list, descriptors or range changed. Send `ts` and `payload.user_id` only. Persist a descriptor fingerprint to detect changes across restarts. Do not assume that omitting an ID deletes the user's device in Yandex. |

Use the same `owner` user ID as discovery. Use fractional Unix seconds at event time for `ts`, nondecreasing per device. Keep it unchanged on retries. Synchronize the VM clock. Follow the [notification requirements](https://yandex.ru/dev/dialogs/smart-home/doc/ru/concepts/notifications-requirements).

- Send every `offline` and `online` transition in order. Include recovered values on return. No empty arrays, periodic replays of unchanged state or notifications for changes only to an unused backup. Publish confirmed HA changes even after an action response. Acknowledging a command alone must never create a sensor event.
- Group changes from the same event, at most five devices per request. Preserve distinct transitions, event times and per-device ordering. Dispatch without a trailing debounce timer. Keep a bounded, durable queue per link. Retain the last accepted projection. On restart or reconnect, reconcile actual differences. On overflow or exhausted retries, mark delivery degraded, record lost events and reconcile the latest state on recovery. Never claim lossless delivery during outages.
- A callback succeeds on HTTP 202 with `status: ok`. Acceptance confirms processing has been requested. Verify app display separately. Never advance the accepted projection on failure.

| Response | Action |
| --- | --- |
| 400 `BAD_REQUEST` | Record a contract fault and stop retrying that payload. |
| 400 `UNKNOWN_USER` | On confirmation, [revoke the current link](#revocation-and-dispatch). Do not retry. |
| 401 | Mark the notification credential rejected. Resume after replacement and restart. |
| 403 or 404 | Stop retries. Check skill ownership or skill ID respectively. |
| 429 | Honor `Retry-After`. Retry transient overload with backoff. Stop for a policy restriction and surface the need for operator review. Suspend on persistent or unclear restrictions. |
| Timeout, network error or 5xx | Three retries after approximately 1, 2 and 4 seconds with jitter. Preserve the event timestamp. Never retry a superseded value after a newer one has been delivered. |
| Other response, unexpected redirect or malformed success | Record a protocol fault. Do not forward credentials or retry blindly. |

## 7. Implementation and operations

### Build

Use the latest stable Go release. [Go release history](https://go.dev/doc/devel/release) and [downloads](https://go.dev/dl/) listed **Go 1.27.5** at review. Check again at implementation and each toolchain update. Pin the selected patch consistently in the module, CI and Docker builder. Commit `go.mod` and `go.sum`. The [module reference](https://go.dev/ref/mod) distinguishes version requirements from integrity hashes.

Use one module, `github.com/miron4dev/alisa-ha-adapter`, and build separate `alisa-ha-adapter` and `alisa-ha-broker` binaries. Keep device mapping deterministic and independent of I/O. Separate configuration, OAuth, Yandex HTTP, HA transport, mapping, notifications and local persistence behind narrow interfaces. Prefer the standard library, [coder/websocket](https://pkg.go.dev/github.com/coder/websocket) and [Go YAML](https://pkg.go.dev/go.yaml.in/yaml/v3). Review new dependencies, device operations, grant changes and incompatible state migrations before introducing them. Use bounded inputs, context deadlines and cancellation for all network work.

### Runtime contract

- Target Linux amd64 in a dedicated [Proxmox QEMU VM](https://github.com/proxmox/pve-docs/blob/master/pct.adoc). Run the exact [multi-stage Dockerfile](https://docs.docker.com/build/building/multi-stage/) image that passed CI. Ship the binary and required CA roots. Keep source, build tools, secrets and test fixtures out of the runtime image. Use a restrictive build context.
- Run a [non-root container with capabilities dropped](https://docs.docker.com/engine/containers/run/), no new privileges, a read-only root filesystem, a private runtime directory, a [persistent state volume](https://docs.docker.com/engine/storage/volumes/) and a separate writable installation directory excluded from state backups. Mount configuration, secrets and TLS directories [read-only](https://docs.docker.com/engine/storage/bind-mounts/). No privileged mode, host namespace sharing, Docker socket, Proxmox credentials or DNS provider credentials.
- Serve HTTPS inside the container on 8443, minimum TLS 1.2. External HTTPS on 443 and certificate issuance are operator prerequisites. Supply the trusted full chain and matching key. Reload valid replacements without downtime, keep the last valid pair on failed reload and report expiry or mismatch. Never disable verification. Keep the authorization form available to the linking browser.
- Keep the HA account non-admin and local-only where compatible. The [built-in HA Users group](https://contributors.home-assistant.io/core/internals/permissions/) can control the same entities as administrators. The adapter's allowlist constrains normal requests. A stolen HA credential could grant wider access. Protect and rotate each credential separately. Never commit local configuration, private keys, live tokens, household identifiers or raw traffic.
- Store versioned state with restrictive permissions, single-writer locking, atomic replacement and durable flushes. Persist grant digests, expiry and replay information, descriptors and callback progress. Do not store raw HA snapshots. Keep pairing codes transient.
- Provide private `GET /healthz` over the Unix socket, reachable through `alisa-ha-adapter health` inside the container. Return JSON with HA connection and snapshot status, source selection, link state, certificate expiry, callback backlog, last success, last fault and credential status (unknown, accepted or rejected based on observed responses). Report degraded service with 503 and nonzero CLI exit. An intentionally unlinked, otherwise healthy instance can start normally. Keep readiness separate from process liveness.
- Emit structured JSON logs to stdout using `log/slog`. Include request ID, route, configured device IDs, outcome and duration. Log normalized fault codes and availability transitions. Omit headers, query strings, cookies, user-entered codes, raw messages, tokens and untrusted error bodies. Gracefully stop accepting requests on termination, drain within a deadline and persist pending work.
- Validate a replacement configuration with `check`, back up protected state and deploy the tested image by immutable identity. Allow time for a clean shutdown before replacing the container. Disable automatic restart on failure and never automate `recover`. Verify health, subscription and link persistence after a clean restart. Retain the previous image and matching configuration for rollback. Check state compatibility before rollback. No automatic deployment from public CI to the home.

### Installation record and startup

For a new deployment, run the offline command `alisa-ha-adapter init --config <file>` once with two empty, distinct persistent directories. Refuse to overwrite existing data. Create a random 256-bit installation ID and an initial unlinked state. Store a separate record in `installation_dir` containing the ID, a revision counter, a SHA-256 digest of the committed state and a lifecycle marker initially set to `clean`. Keep this directory outside `state_dir` and its backup set. Protect both directories with owner-only access.

1. **Startup.** Acquire the exclusive writer lock (`flock`) on both `0700` directories for the process lifetime. Before any network activity, `serve` requires a supported schema, valid storage permissions, no leftover staging files, matching IDs, revision and SHA-256 digest, and `marker: "clean"`. Missing, invalid, torn or mismatched records and any non-`clean` marker (including `revoking`) block startup with a nonzero exit and an offline recovery diagnostic. Leave both files untouched on rejection. Once verified, cache the validated snapshot in memory without mutating disk.
2. **While running.** Verify directory protection, `installation.json` bytes, and `state.json` metadata before serving reads or mutations. For every durable change—including token rotation, configuration reconciliation, approval narrowing and queue updates—advance the revision in state, atomically replace and flush `state.json` and its directory, then replace and flush `installation.json` (`marker: "clean"`) and its directory. Acknowledge the change or release dependent work only after both commits succeed. Any failed commit permanently latches terminal failure for this run.
3. **Two-phase revocation.** Before removing a grant, durably flush `marker: "revoking"` in `installation.json`, then advance `state.json` (clearing grant, requests, and notifications) and `installation.json` back to `marker: "clean"`. Any crash, cancellation, or I/O error between phases leaves `revoking` (and/or a mismatched digest) on disk and blocks all future starts until offline recovery.
4. **Graceful shutdown and ordinary crashes.** On `SIGTERM`, stop admission, cancel tracked work, wait for active writers (including revocation) within the drain deadline, verify the final on-disk pair, and release locks. Because ordinary operation keeps `marker: "clean"` across atomic commits, an idle process crash (`SIGKILL`) or VM power cut between commits restarts cleanly from the last committed pair without losing the household link or narrowed approvals. A torn mid-commit crash, leftover `.tmp` file, interrupted revocation (`revoking`), or state-only backup rollback still fails closed and requires [offline recovery](#offline-recovery).

**Restore limitations.** Startup rejects restored state whose installation ID, revision, or SHA-256 digest differs from the independent installation record. Restoring both stores together (for example from a full VM snapshot) can reproduce a matching `clean` pair; the installation record cannot detect a simultaneous dual-store restore or protect against an attacker controlling both volumes. Keep every restore offline until the [offline recovery](#offline-recovery) procedure is complete. See [ADR-0003](adr/0003-storage-revoking-marker-and-ha-transport.md) for the complete rationale.

### Offline recovery

1. Stop the adapter and disable automatic startup before restoring any volume or VM. Keep a restored VM disconnected and prevent the old instance from running concurrently. Never boot a restored workload onto the live network to inspect it.
2. Restore the configuration and any needed state into isolated storage. Keep the installation record out of the restore. Check the intended HA origin, skill, client, approved limits and exposure. Replace stale or potentially exposed issuer credentials.
3. Run `alisa-ha-adapter recover --config <file>` offline with exclusive access to both directories. Require explicit operator confirmation of the reset. This command makes no network calls. Under both locks, refuse conflicting storage roles before changing either directory, including opposite-role staging files. After this check, the command invalidates the old record first, initializes a fresh installation ID and empty unlinked state, and discards all prior adapter grants, transactions, work, replay records, descriptors and projections. Never replay a recovered queue. Only write a new `clean` marker after the reset is durable and verified. Never clear a marker in place to reuse a grant.
4. Verify the fresh record and empty link offline. Restore connectivity, run `check`, start the adapter and verify private health reports no link or pending callbacks. Link anew and verify the approved devices. Use the same procedure after a full VM rollback even when both files match.

### Retention and repository safety

| Data | Household default and deletion rule |
| --- | --- |
| Operational logs | Rotate at 10 MiB, keep at most three files per container and delete records older than seven days. Configure both [size rotation](https://docs.docker.com/engine/logging/drivers/local/) and an age-based purge at the log destination. |
| Notifications | Delete accepted payloads immediately. Keep only the current projection, descriptor fingerprint and latest delivery metadata per active device. Expire undelivered entries after 24 hours, report the gap and reconcile from fresh state. Purge revoked and removed data immediately. |
| OAuth replay records | Keep the [bounded digest set](#oauth-replay-retention) for the active grant's full lifetime. Purge it when that family ends. |
| Backups | Encrypt and restrict access. Keep at most seven daily copies, expire each after seven days and delete temporary restore copies after verification. Exclude the installation record. Apply the same retention to snapshots containing household data. |
| Repository and CI | Keep household files outside the checkout. [Git ignore rules](https://git-scm.com/docs/gitignore) protect untracked paths only. Review staged changes and run the [secret scan](acceptance.md#github-actions) on every PR and main push. Revoke exposed credentials immediately, even after deleting a file. |

### Review of the research drafts

This specification supersedes both research drafts. The operating model and security claims below affect implementation and acceptance.

| Draft assumption | Review outcome |
| --- | --- |
| Native binary, systemd and an LXC installation guide | Docker in a dedicated VM replaces the LXC design. Container creation commands, systemd sandbox flags, binary copying, LXC backups and sample resource sizes are retired. |
| A static Yandex IP list identifies all callers and isolation guarantees containment | [Yandex publishes general address ranges](https://yandex.com/ips). Those ranges establish neither caller identity nor browser reachability. Authentication, host isolation and HA permissions address separate risks. |
| The sample firewall, router, DNS and renewal commands are ready to apply | No site settings have been verified. A temporary allow-all rule admits other callers, TCP 443 alone does not enforce HTTPS, and IPv4 rules alone cannot establish IPv6 isolation. [Let's Encrypt validation addresses can change](https://letsencrypt.org/docs/faq/). [DNS-01](https://letsencrypt.org/docs/challenge-types/) is an operator option. No network or provider configuration is prescribed here. |
| SwitchBot supplies every room reading | tado X is authoritative per measurement. Independent fallback and SwitchBot-only CO₂ replace the original mapping. |
| Wait three seconds for HA, periodically poll if needed, merge changes for two seconds | The platform's end-to-end deadline and mandatory change notifications require a shorter shared request budget and ordered event delivery. |
| Redirect prefix matching, initial parameter logging and a permanent hard-coded notification token URL | Exact registered redirect, protected form transaction, redacted diagnostics and current issuer instructions. Neither instant private publication nor permanent token validity is assumed. |
| A successful mock run proves household behavior | [Automated verification and household acceptance](acceptance.md) are separate gates. Device metadata, permissions, account access, actual voice interpretation and app timing need direct evidence. |

## 8. Future Home Assistant integration

Keep configuration, mapping and the external service contract documented so a future [Home Assistant integration](https://contributors.home-assistant.io/core/integrations/create/) can be evaluated independently. A native integration would need HA-side Python code, a supported setup and lifecycle, tests and review against the [integration quality scale](https://contributors.home-assistant.io/core/quality-scale/). Publishing a Docker image alone does not deliver that integration. No publication or acceptance by HA is assumed.

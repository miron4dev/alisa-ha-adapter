# V1 acceptance tests

These are required tests for the [Alisa Home Assistant Adapter specification](specification.md). They describe work to implement. No test result or successful deployment is claimed.

A release needs a passing GitHub Actions run for the exact Docker image and a recorded household acceptance run. Keep household evidence private. Record the revision, image identity, HA version, UTC run time, outcomes and sanitized timings.

## Test environment

Run the full suite locally and in CI with Docker Compose, even when the adapter is the only production service. Build the production Dockerfile once and start that image with the production entrypoint, non-root user, read-only mounts, local state volume and TLS. No source overlays, test-only binary, in-process substitutes, privileged test container or access to the real home.

| Component | Role |
| --- | --- |
| External runner | Acts as Yandex, the linking browser and the operator. Uses HTTPS, the documented CLI via Compose, exit codes, container lifecycle and sanitized logs. Does not import adapter packages or inspect in-memory state. |
| HA simulator | A scripted WebSocket server implements `/api/websocket` and forwards other HA paths to stable WireMock. It exposes one HA origin to the adapter. Script authentication, snapshots, deltas, connection loss, rejection, delays and recovery. |
| HA WireMock | Stub per-entity reads and climate actions. Verify method, path, headers, body, count, timing and absence of unexpected calls using the [request journal](https://wiremock.org/docs/verifying/). |
| Dialogs WireMock | Accept and verify HTTPS state and discovery callbacks. Script response sequences, [faults and delays](https://wiremock.org/docs/simulating-faults/) independently of HA. |
| Test infrastructure | Run any future database, cache or queue as a real disposable Compose dependency, with readiness checks, restart and outage cases. V1 uses separate disposable state and installation mounts. Run the offline `init` command for fresh installations. |

Use the [official WireMock image](https://wiremock.org/docs/standalone/docker/) at a pinned stable version. [Native WebSocket mocking](https://wiremock.org/docs/websockets/) was listed as 4.x beta at review. The separate WebSocket test server keeps all REST interactions in stable WireMock. Its control interface and WireMock admin APIs are private to the test environment.

Use an isolated Compose network, synthetic credentials and distinct per-run test roots. Trust the mock callback root through the test container's system trust settings. Supply the HA-only root exclusively through `home_assistant.ca_file`. Map the real callback hostname to the test service inside that network. Verify certificate names and chains. Block real outbound traffic. Never follow the OAuth redirect to Yandex in tests. Capture its location and emulate the token exchange locally.

Wait for [dependency health](https://docs.docker.com/compose/how-tos/startup-order/) and the adapter's documented readiness signal. Use bounded waits for observable events and record actual receipt times. Reset stubs and journals between scenarios. Use fresh volumes except where the test explicitly exercises restart or recovery. Exercise expired credentials using previously issued expired test grants in a disposable volume or an isolated clock-controlled environment. Never add a public clock, authentication bypass or debug API.

Provide one repository command, `make integration`, to orchestrate setup, tests, failure diagnostics and teardown. It must build from the Dockerfile by default and accept an already-built immutable image from CI without rebuilding. Propagate assertion failures, missing scenarios, startup failures, crashes and timeouts as a nonzero exit. Always remove test resources, including disposable volumes, on success or failure.

## Black-box scenarios

Each numbered row is a required test family. Implement every listed variant, checking both the response and side effects. Include a negative assertion for every denied action. No unmapped HA call or unexpected callback is acceptable. A new behavior requires matching happy, failure and boundary cases before merge.

| ID | Input or fault | Observable result |
| --- | --- | --- |
| B01 | Run the household example with synthetic entities. Repeat with the independent configuration below using the same image. | Correct device types, names, rooms, states, subscriptions and target writes for both. No dependency on brand strings or fixed IDs. |
| B02 | Add another room, replace an entity behind the same ID, change the name or range, restart unchanged, then remove a device. | New bindings take effect after validation and restart. Stable IDs and the existing link survive approved same-installation edits. Only visible changes trigger discovery. Removed IDs stop working immediately. |
| B03 | Duplicate key or ID, unknown type, missing field, empty list, disallowed domain or attribute, identical backup, invalid URL, missing secret, invalid range, too many devices or oversized discovery. Bind two thermostat IDs to the same HA entity with equal and different bounds. Then use one writer and several read-only selectors on that entity. | Invalid local configuration fails both `check` and `serve` before listening or contacting HA. Duplicate-writer errors identify both device IDs and the entity. Shared readers succeed, with a single subscription entry and one writable target. |
| B04 | Run `check` with present, missing, unauthorized, incompatible and temporarily unavailable sources. Start with HA down, then bring it back. | Correct exit and warnings. No writes or account changes. Runtime recovers without restart or manual refresh. Healthy backups remain usable. |
| B05 | Probe both HEAD paths, wrong method and unknown path. Send user requests with missing, malformed, expired or revoked credentials and missing or duplicate request IDs. | Probe 200 with no body or redirect. Verify 400, 401 with challenge, 404 and 405 as specified. No disclosure of internal health or HA data. |
| B06 | Wrong media type, malformed or trailing JSON, duplicate keys, empty or wrong envelope, repeated action target, exactly 64 KiB and one byte over, oversized response projection. | Structurally valid requests at the limit work. Reject invalid or oversized input before the first write. No truncated JSON. |
| B07 | Link with valid browser transaction, encoded state, Basic and form client authentication in separate runs, with and without S256 PKCE. | Correct redirect and exact state round-trip, one-use code, no-store response, token lengths and numeric expiry. Discovery works after a restart. |
| B08 | Run `link` with and without a terminal. Exercise a closed, replaced, expired or restarted pairing window, five wrong entries, concurrent correct entries, missing CSRF binding, invalid client, lookalike or extended redirect. | Redirected stdout receives no PIN and leaves the window unchanged. No open redirect, leaked code or unauthorized grant. Exactly one successful submission per window. |
| B09 | Expired or reused authorization code, mismatched redirect or verifier, missing verifier, conflicting client credentials, invalid grant type, bad secret, rotated or expired refresh token, concurrent refresh. Include the [replay retention cases](#b09-replay-retention). | Standard OAuth errors. At most one successful exchange per code or refresh token. Replay invalidates only the affected family. Renewed credentials survive clean container recreation. |
| B10 | Unlink with outstanding delivery, restart, query and refresh with old credentials, then relink. | Echo the request ID. Old credentials fail. No queued event crosses link boundaries. Only the new link works. |
| B11 | Discovery and mixed query with thermostat, sensor, unknown ID, unavailable device and misleading `custom_data`. | Exact Yandex envelopes, numeric values, flags, units and ordered per-device results. Only configured entities are read. No HA metadata leaks. |
| B12 | Start with primary 20.4 °C and 45%, fallback 19.8 °C and 46%, CO₂ 735 ppm, target 21 °C. Fail each primary separately, both together, then restore in reverse order. | Initially 20.4, 45, 735. Temperature loss changes only temperature to 19.8. Humidity loss changes only humidity to 46. Primary recovery wins immediately. Target always remains 21. |
| B13 | Missing attribute, removed entity, null, non-numeric, nonfinite, incompatible unit, `unknown`, `unavailable`, unchanged primary and changing unused backup. | Choose only valid sources. No age-only failover or notification for an unused source. No target or stale reading substitutes for a measurement. |
| B14 | Humidity −1, 0, 100, 101. CO₂ negative, zero and positive. Temperature below zero. Test rounding ties, same rounded value, equal-valued source change, partial and total loss, recovery to the same value. | Enforce numeric boundaries and rounding. Suppress noise. Omit only unavailable readings. Offline once when all readings fail, online once on recovery. |
| B15 | Absolute 21, relative +2 and −2, omitted relative flag, unchanged target, out-of-bounds inputs and ties. Test HA 5–25 °C at step 0.5 with household approval 16–24. Remove each approved bound, tighten HA to 17–23, widen again and restart. | Example sequence 21 → 23 → 21. Clamp to 16 or 24, round 20.25 to 20.5. No redundant calls or mode changes. Missing limits fail validation. Discovery and writes narrow together and stay at 17–23 until explicit approval. |
| B16 | Invalid value types, sensor writes, unsupported capability, off or dual-target thermostat, missing step with and without override, mixed batch and unknown IDs. | Correct error scope and codes. Independent valid actions still succeed in a structurally valid batch. No unauthorized call. |
| B17 | Duplicate relative actions, same ID with different payload, concurrent commands on one thermostat, concurrent rooms, clean shutdown after dispatch before confirmation. | One write per accepted request within the deduplication window. Serialize per thermostat, preserve independent rooms and never double-apply an uncertain delta after restart. |
| B18 | HA returns changed state, empty list plus matching readback, mismatched readback, malformed JSON, 401, 403, 404, 5xx, reset, delay or late confirmation. | Only confirmed changes succeed. Entire batch fits the adapter deadline. No automatic write retry. A late state change still reaches Yandex. |
| B19 | HA authentication, subscription refusal, missing snapshot, bad event ID, malformed patch, compact additions, updates, deleted attributes, removals and unrelated entities. | Verify exact nonempty subscription, atomic partial merges and deletions. Ignore unrelated data. Never present an incomplete snapshot as current. |
| B20 | Drop the socket during an update, stall heartbeats, restart HA and change values while disconnected. | No stale query or relative write. Observe ordered availability transitions. Recover within 30 seconds after HA is ready and reconcile the fresh snapshot. |
| B21 | Physical HA change, external automation, confirmed action, rapid offline/online pair, simultaneous updates for more than five devices, repeated unchanged state. | Verify callback URL, OAuth header, JSON, original event time, nondecreasing per-device order and batches of at most five. Healthy callbacks arrive within five seconds. No empty or unchanged updates. |
| B22 | State and discovery return 202 with `ok`, unexpected 200, malformed response, redirect, 400 `BAD_REQUEST` or `UNKNOWN_USER`, 401, 403 or 404. | Only valid acceptance advances state. Verify retry suppression, degraded health and no forwarded secrets. Confirmed current-link `UNKNOWN_USER` revokes local authorization. Other callback faults leave the link intact. |
| B23 | 429 with and without `Retry-After`, persistent restriction, timeouts, resets, 5xx then success, retry exhaustion, queue saturation and clean restart with pending work. | Backoff and retry limits hold. Preserve timestamps and order. Report loss, recover the newest state and never replay stale data after newer delivery. |
| B24 | Rotate TLS files with valid, mismatched and expired pairs. Use wrong host and untrusted upstream certificates. Probe local controls on the public listener. | Reload valid replacements without downtime. Retain the last valid pair on failure, surface errors and reject untrusted peers. Local operations stay private. |
| B25 | Missing or corrupt state, read-only storage, second writer, clean shutdown, idle `SIGKILL`, interrupted revocation (`revoking`), incompatible state-only rollback and recovery from backup. | A clean restart or ordinary idle `SIGKILL` preserves valid grants and narrowed approvals. Interrupted revocation (`revoking`), torn commits, leftover staging files, corrupt files and state-only rollbacks fail before network activity until offline recovery and relinking. HA outages alone still recover as in B20. |
| B26 | Inspect runtime settings, logs, health responses and collected artifacts after every scenario, including injected upstream errors containing synthetic secrets. | Non-root, no elevated capabilities, read-only root, no Docker socket. Request IDs and safe outcomes are present. No raw tokens, codes, cookies, secret-bearing URLs or private keys escape. |
| B27 | Take clean snapshots of linked state with pending work before unlink and separately before refresh rotation. Restore only old state. Repeat with both stores restored offline. Interrupt recovery and retry it. | A clean restart preserves the current grant. Old state alone fails before network activity. For the simultaneous restore, enforce offline recovery before startup. Verify old access, refresh and code rejection, no pending writes or callbacks, and successful fresh linking. |
| B28 | Change the installation ID, HA origin including port, skill ID and OAuth client ID separately. Revert each. Try an equivalent normalized origin and routine secret rotation. | Mismatched records fail closed. Changed identities require a new link. Old requests, refreshes and pending work never cross identities or revive on revert. Equivalent origins and same-identity credential rotation preserve the link. |
| B29 | Queue a mixed batch during callback failure. Remove a device, remove a property and replace a source under the same ID in separate runs. Restart, retry and request discovery. | No removed reading, stale source value or obsolete write is sent. Unchanged entries remain eligible. Empty batches disappear. Updated discovery and fresh readings reflect only the active configuration. |
| B30 | Delay a write, queue a second write and callback retry, then invoke local `revoke` twice while Yandex is unreachable. Race refresh, browser approval and shutdown. Repeat with a verified `UNKNOWN_USER` and a delayed response for an old link. Include [storage failure during revocation followed by forced restart](#b30-revocation-storage-failure). | No new dispatch under the revoked grant after revocation. Already dispatched work may finish. Old credentials, pending codes and retries fail across restart. A late response cannot revoke a replacement link. Public requests cannot invoke local controls. A failed revocation commit blocks automatic recovery. |
| B31 | Check browser success and error headers and the POST redirect. Send repeated or mixed-location credentials, duplicate encoded names, duplicate Authorization fields, a verifier without a challenge and a challenge without a valid verifier. | CSP denies framing, X-Frame-Options is DENY, referrers and caching are disabled, and only 303 redirects a successful form POST. Invalid transactions issue no credentials or redirects. |
| B32 | Exercise each [resource limit](specification.md#resource-limits) at its boundary and one over. Stall TLS, headers, body and response reads. Saturate one peer, transactions, workers, queue and durable action records. Refresh the same browser at capacity, then initiate consent from another peer under per-peer pressure. | Timeouts close stalled connections. Excess work fails within bounds without writes or eviction of live deduplication records. Verify legitimate service from another peer under per-peer pressure, local revoke during saturation and normal service after pressure clears. |
| B33 | Return 301, 302, 303, 307 and 308 to the same host, a subdomain and a different origin from HA reads, writes, WebSocket upgrade and both callbacks. Give the callback server a matching hostname signed only by the HA CA. | No redirect destination receives any request, credential or WebSocket authentication. HA accepts its private CA. The callback TLS handshake fails before transmitting credentials. Valid independent trust roots still work. |

### B09 replay retention

Use separate synthetic grants for destructive cases. For boundary tests the runner may start with a matched, clean pair of disposable stores prepared near the limit. Keep the production limits and token endpoint intact.

1. Rotate a refresh token while it is valid. Restart cleanly. Advance the test clock past the original token's expiry while the successor remains valid. Replay the first token and verify `invalid_grant`, then confirm the successor and access token also fail. Repeat with the consumed authorization code after its 60-second lifetime.
2. With 4,095 spent refresh tokens, verify one more valid rotation succeeds. At 4,096, replay the oldest token and verify family revocation. In a separate run at capacity, attempt a valid rotation. Expect no new tokens, `invalid_grant` and a required relink.
3. Exercise unlink, expiry and link replacement. Confirm a fresh grant can rotate and obsolete credentials cannot revoke it. Supplement the external checks with storage tests for the digest count and byte bound, atomic cleanup and zero allocations of replay records for unknown tokens.

### B30 revocation storage failure

1. Link the running adapter, verify an authenticated query, and leave a callback awaiting retry. Preserve the same mounted stores throughout the restart test. Disable actual network access outside the test stack.
2. Exercise revocation failure at two boundaries: (a) deny writes to both disposable storage directories before invoking `revoke` and verify the live run immediately enters terminal failure without acknowledging revocation or dispatching further work, and (b) fail or interrupt revocation after Phase 1 (`marker: "revoking"`) or between the Phase 2 commits so `installation.json` carries `revoking` (and/or a mismatched digest). No test-only adapter endpoint is permitted.
3. For an interrupted Phase 1/Phase 2 revocation, restore permissions and force a container restart twice, including one recreation with the original mounts. Both attempts must exit nonzero with a recovery diagnostic, no public listener, no HA connection and no callback. A retry or a normal shutdown signal after failure must never mark the run clean.
4. Run offline `recover` and start the adapter. Verify unlinked health, no queued calls, 401 for the original bearer token and `invalid_grant` for the old refresh token. Verify that only a fresh link restores access. As a control, a clean stop and restart of a healthy linked instance preserves its authorization.

### Independent configuration

Replace the entire `devices` list, keeping the same binary and protocol. Use unrelated synthetic HA identifiers, a different step and bounds, no fallback devices, a standalone temperature sensor and climate humidity. The absence of CO₂ must remove that property from discovery. Also run the thermostat and sensor individually.

```yaml
devices:
  - id: studio-control
    type: thermostat
    name: Heating
    room: Studio
    entity: climate.zone_7
    min: 17
    max: 23
  - id: studio-air
    type: sensor.climate
    name: Air
    room: Studio
    properties:
      temperature:
        primary: {entity: sensor.wall_probe}
      humidity:
        primary: {entity: climate.zone_7, attribute: current_humidity}
```

## GitHub Actions

Run on [pull requests and pushes to main](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows). Use isolated GitHub-hosted Linux runners, [minimal read permissions and actions pinned by full commit SHA](https://docs.github.com/en/actions/reference/security/secure-use). Fork pull requests must work without real credentials, a home runner or privileged repository tokens. Never execute untrusted PR code in a privileged workflow.

1. **Go checks** ([CI](../.github/workflows/ci.yml)) — verify the pinned toolchain and module integrity, clean `gofmt` and `go mod tidy` results, `go vet ./...`, blocking `golangci-lint` (`.golangci.yml`), [Staticcheck](https://staticcheck.dev/docs/), [govulncheck](https://go.dev/doc/security/vuln/), [race-enabled tests](https://go.dev/doc/articles/race_detector) with per-package coverage gates (`scripts/check-coverage.sh`: 80%–90% floors across all packages), and bounded fuzzing (`make fuzz`). Supplement with experimental mutation testing (`make mutate`, diff-scoped on PRs and full on manual dispatch). Add deterministic tests for time boundaries, replay, decimal arithmetic, backoff, queue limits and compact state patches.
2. **Container checks** ([CI](../.github/workflows/ci.yml)) — validate the Compose configuration, build the Linux amd64 production image once (embedding `COMMIT`), record the image ID and run every black-box family against it. Independently validate the response fixtures against the linked provider contracts. Run the same command locally and in CI. A skipped family fails the job.
3. **Secret scanning** — require the [Gitleaks workflow](../.github/workflows/secret-scan.yml) to scan fetched history with pinned, checksum-verified tooling. Detect a synthetic finding in a disposable repository even after its removal in a later commit. Fail on scanner errors or findings, redact values and upload no raw reports. Verify local secrets and backups are ignored while examples and fixtures remain trackable.
4. **Code scanning** — run [CodeQL](../.github/workflows/codeql.yml) on pull requests targeting main, pushes to main and a weekly schedule. Always analyze GitHub Actions. Include Go automatically when tracked Go files exist, using the root module's toolchain. Publish separate results per language to GitHub code scanning. Only the analysis job requests `security-events: write`. Verify that the [merge protection rule](https://docs.github.com/en/code-security/concepts/code-scanning/merge-protection) receives CodeQL results and blocks errors and high or critical security alerts.
5. **Evidence and delivery** — retain sanitized results and timing summaries on failure as well as success. Exclude raw request journals, volumes and secrets. Require all four checks to pass for the same commit. On a trusted successful main build, [save the tested image](https://docs.docker.com/reference/cli/docker/image/save/) as a release candidate with its commit, image ID and archive checksum. Verify the checksum and [loaded identity](https://docs.docker.com/reference/cli/docker/image/load/) on the VM. Never rebuild between acceptance and deployment.

## Household acceptance

Use the real private skill after the network and HA prerequisites have been prepared separately. These checks cover behavior that simulators cannot prove.

- [ ] Inspect the actual HA source fields, units, thermostat range and step. Approve explicit household bounds for each thermostat. Confirm the dedicated account can read and subscribe to all configured entities and set only the intended test target through the adapter. Confirm the real CO₂ update cadence separately from callback latency.
- [ ] Verify endpoint validation, a trusted TLS chain, private publication, browser linking, token renewal, discovery of both devices in the correct room and use by family members through the intended speaker and app.
- [ ] Give spoken commands in Russian to set 21 °C, increase by two and decrease by two, using equivalent approved targets if necessary. Compare the HA target and timestamps. Restore the original target after testing.
- [ ] Ask for measured temperature, humidity and CO₂. Compare each answer with the selected HA reading. Confirm a different target temperature does not change the answer.
- [ ] Exercise each source outage and restoration independently. Verify the app and speaker do not present an unavailable reading as current. If the platform retains a stale value, record the behavior and resolve the device representation before release.
- [ ] Change the target in HA and observe a sensor change. Confirm the app updates within ten seconds of each HA event without manual refresh. Record callback timing separately.
- [ ] Restart HA and perform a clean adapter restart separately. Confirm recovery, retained linking and correct availability. Validate a configuration change and observe discovery. Confirm no secrets in logs.
- [ ] Unlink and verify access and refresh rejection and cessation of notifications. Verify a fresh link works. Record any platform-specific incompatibility before declaring release readiness.
- [ ] Verify rotation and age-based deletion for logs, expiry of old notifications and encrypted backup retention. Rehearse offline recovery using isolated copies. Confirm a fresh link is required before any household work can resume.

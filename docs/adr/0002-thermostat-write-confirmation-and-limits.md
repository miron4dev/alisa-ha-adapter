# 2. Confirm thermostat writes with orthogonal state and monotonic limits

**Status** — Accepted, 16 December 2026 · **Context** — [MIR-34](https://linear.app/miron4dev/issue/MIR-34), [PR #16](https://github.com/miron4dev/alisa-ha-adapter/pull/16)

## Context

The [thermostat write contract](../specification.md#thermostat-writes) and [Home Assistant synchronization contract](../specification.md#home-assistant) require confirming every accepted temperature write within a shared 1.5-second Home Assistant (HA) budget, never retrying an uncertain write automatically, and never silently widening approved temperature bounds or refining the step grid.

In Home Assistant, `POST /api/services/climate/set_temperature` returns no write identifier — only a list of changed states (which may be empty, partial, or still show the old target while the device applies the change asynchronously). WebSocket updates on `/api/websocket` can arrive before the HTTP response, after a readback `GET`, or out of order with earlier uncertain writes. Relying on HA timestamps or a growing in-memory ledger of past writes is fragile and unbounded.

Before implementing thermostat write execution, we resolved the behavior at every intersection between REST responses, the WebSocket stream, error classification, limits narrowing, and pre-dispatch checks.

## Decision

Track per-thermostat runtime state as five independent, bounded orthogonal layers inside `internal/homeassistant` (with pure decimal grid rules in `internal/device/thermostat`):

1. **Confirmation and evidence**
   - While the WebSocket subscription is current, a partial REST response (`POST` or confirming `GET`) with the matching `entity_id`, the same active mode (`heat` or `cool`), and an exact numeric `attributes.temperature` equal to the requested target is sufficient to return `DONE`. Missing optional metadata may be filled from the live compatible snapshot of the same subscription, but explicitly invalid or conflicting fields are never replaced and always block `DONE`.
   - An accepted HTTP `200` `POST` with an empty list or differing target does not fail immediately; it allows confirmation by a qualifying WebSocket event after handoff or by at most one bounded `GET /api/states/{entity_id}`.
   - If the single confirming `GET` returns a valid differing target without forbidding the write, wait for a qualifying WebSocket match until the original 1.5-second HA deadline. If a matching WebSocket event arrives while `GET` is still in flight, cancel `GET` and still honor any contradiction already received.
   - Ordered WebSocket events on the active subscription override stale REST responses before an action finishes. Once an action returns, its response is never revised.

2. **Ambiguity, replay protection, and strict eligibility recovery**
   - Separate a single REST-confirmed write ahead of WebSocket (`restAhead`) from target ambiguity (`targetAmbiguous`). If the expected WebSocket match arrives first, the stream syncs cleanly. If an uncertain write occurs, a different WebSocket target arrives before catch-up, or a second write runs before catch-up, mark the thermostat `targetAmbiguous` until a new WebSocket subscription delivers a fresh full snapshot.
   - While `targetAmbiguous` is set, run one targeted pre-read `GET /api/states/{entity_id}` (`G0`) before every valid command for that thermostat — both relative and absolute — with no background polling.
   - Keep a fixed-capacity replay-echo marker (64 canonical targets plus an overflow flag) per subscription. In `targetAmbiguous` mode, a WebSocket event whose value could be a delayed echo of an earlier sent or uncertain target on the same subscription cannot confirm a new write; REST (`POST` or `GET`) confirmation is required instead.
   - On `GET 404`, explicit `off`, lost `TARGET_TEMPERATURE` support, dual-target mode, active mode switch (`heat <-> cool`), or incompatible unit/metadata, set `eligibilityRevoked`. A partial temperature-only patch cannot clear it; only a strictly full valid `G0` on a live subscription, a full valid WebSocket state after the conflict, or a new subscription clears it.

3. **Shared budget and separated error classification**
   - Allow at most one `G0`, one `POST`, and one confirming `GET` per command (no automatic retries), all sharing the caller's single 1.5-second HA budget.
   - Separate internal write certainty (`OutcomeDone`, `OutcomeNotSent`, `OutcomeRejected`, `OutcomeUncertain`) from the public Yandex error code. Pre-wire failures are `OutcomeNotSent`; `POST 401/403/404` are definitive `OutcomeRejected` (`INTERNAL_ERROR`) without poisoning the confirmed base; `3xx`, `5xx`, `204`, resets, timeouts, malformed JSON, and unconfirmed reads after handoff are `OutcomeUncertain`. Publicly, timeouts, disconnects, `GET 404`, lost subscription, and unconfirmed targets map to `DEVICE_UNREACHABLE`; malformed payloads, redirects, auth failures, and unexpected service statuses map to `INTERNAL_ERROR`.

4. **Monotonic safety limits and grid handling**
   - Restore persisted approvals at startup before processing live HA data. Verify the HA temperature unit (`°C`) via `GET /api/config` for each new subscription generation and evaluate the first valid snapshot immediately before any command arrives. Ignore bounds from unverified or non-`°C` subscriptions.
   - Once an approval exists, narrow it immediately from every valid Celsius observation across WebSocket, `POST`, `G0`, and `G` — even during `off`, lost support, dual-target mode, or command failures. Partial REST responses with one valid bound pair with the verified companion bound from the same subscription.
   - When HA reports an incompatible step, intersect the valid Celsius bounds onto the last allowed grid (if at least two points remain) and block writes until a compatible step returns. Never invent a synthetic common step automatically.
   - When a valid intersection leaves fewer than two setpoints, preserve the last valid descriptor for discovery and block writes; resume automatically once a valid intersection of at least two points returns, without widening past the last confirmed range. Malformed or inverted bounds are rejected without corrupting saved limits.

5. **Pre-wire control revision check**
   - Track a monotonic per-entity control revision (`controlRev`) incremented on changes to `state`, target, limits, step, features, modes, unit, entity removal, or subscription change — and unchanged when only room measurements (`current_temperature` or `current_humidity`) update.
   - Check `(subGen, controlRev)` and current limits under `stream.dispatch.RLock()` right before the first HTTP bytes leave the TLS socket (inside `serviceConn.Write`, releasing `stream.dispatch.RLock()` prior to socket I/O and recording handoff at that exact write boundary; see [ADR-0003](0003-storage-revoking-marker-and-ha-transport.md)), rejecting stale plans and ABA returns (`19 -> 22 -> 19` or `heat -> off -> heat`) while allowing harmless room-sensor updates.

6. **Query and callback visibility (provisional)**
   - Keep query and callbacks tied strictly to the live WebSocket snapshot. REST confirmations may act as the base for the next thermostat command, but do not overwrite the live WebSocket snapshot or invent synthetic state callbacks.

7. **Verification strategy**
   - Verify all scenarios first on the minimal public Go component boundary (`RestoreApprovals`, `VerifySubscriptionUnit`, `ExecuteThermostatAction`, `ThermostatApproval`) over real TLS, HTTP, and WebSocket against a controlled private HA simulator, including both orderings of critical pairs and fixed-seed deterministic invariant exploration. Replace the component run with strict external black-box runs against the production Docker image once storage, OAuth, and public HTTP action routing are implemented.

## Reasons

- **No HA timestamps, no unbounded memory.** A target value cannot identify which command produced it, and HA timestamps are not trustworthy across clocks or integrations. Orthogonal boolean/generation flags plus a fixed-size echo set keep memory bounded (`O(1)` per thermostat) while ruling out delayed-echo false positives.
- **Safety limits must never depend on command success.** Narrowing hardware bounds often appear right before or during a failed command or mode switch. Applying valid bounds continuously across all verified sources prevents a later wide frame from reopening unsafe temperatures.
- **Pre-wire `controlRev` avoids both ABA bugs and spurious failures.** Comparing only values misses ABA transitions (`19 -> 22 -> 19`), while rejecting any snapshot change cancels valid heating commands whenever room temperature fluctuates by `0.1 °C`.
- **Mandatory `G0` for all commands under ambiguity stays simple and safe.** Checking `G0` for absolute commands as well avoids tracking an unbounded set of possible in-flight targets and prevents redundant writes when the target was already reached.
- **No synthetic callbacks keeps Yandex notifications honest.** Publishing only real HA stream changes avoids duplicate or fabricated notifications if a REST call and stream disagree.

## Specification Clarifications and Deviations

Relative to [specification.md](../specification.md) §4 and §6, this decision records four explicit clarifications:

1. **Degenerate range intersections (`< 2` points):** Block writes and retain the last valid discovery descriptor, but do not persist a permanent operator-only lock; writes recover automatically when a valid intersection of at least two points returns (still capped by the last confirmed range).
2. **Pre-dispatch freshness check:** Room-only measurement updates (`current_temperature`, `current_humidity`) on the thermostat entity no longer cancel an in-flight plan; freshness is checked via `controlRev`.
3. **Recovery from target ambiguity:** Instead of blocking relative commands indefinitely until a matching event or reconnect, perform one targeted `G0` before every valid command (relative or absolute) until a fresh full snapshot arrives on a new subscription.
4. **Phased black-box verification:** Run the full behavioral suite on the public Go component boundary with real TLS/HTTP/WS now, and reproduce it through the external Docker Compose black-box runner against the production image after the remaining public HTTP/OAuth/storage layers land.

## Consequences

- `internal/homeassistant` exposes a narrow four-method public boundary for thermostat actions (`RestoreApprovals`, `VerifySubscriptionUnit`, `ExecuteThermostatAction`, `ThermostatApproval`) with no test-only hooks or exported internals.
- Under target ambiguity, each valid command costs one extra `GET /api/states/{entity_id}` within the same 1.5-second HA budget until reconnect.
- Immediately after a fast REST confirmation, a Yandex `query` can briefly show the previous WebSocket target until HA emits the corresponding WebSocket event, while the next relative action already calculates from the confirmed target.
- `tests/simulator` provides interactive live WebSocket control and held REST gates for deterministic interleaving tests, with Go-only fields excluded from JSON serialization (`json:"-"`) so the Compose runner stays unaffected.

## Revisit when

- Real household testing shows that the brief mismatch between a REST-confirmed `DONE` and a slightly lagging WebSocket `query` confuses users in the Alisa app, requiring a unified REST+WS projection and deduplicated callback contract in §6.
- Storage, OAuth, public `/v1.0/user/devices/action`, and callbacks are implemented and the external Docker black-box runner replaces the component-level scenario run.

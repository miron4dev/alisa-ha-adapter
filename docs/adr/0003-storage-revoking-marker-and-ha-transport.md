# 3. Two-phase revoking storage marker, non-blocking pre-write guard, and REST connection isolation

**Status** — Accepted, 18 December 2026 · **Context** — Pre-milestone hardening pass ([PR #21](https://github.com/miron4dev/alisa-ha-adapter/pull/21), [PR #22](https://github.com/miron4dev/alisa-ha-adapter/pull/22), [PR #24](https://github.com/miron4dev/alisa-ha-adapter/pull/24))

## Context

Before starting the OAuth, public device handler, and callback milestone, a full engineering and security review evaluated the codebase for operational resilience on a home Proxmox VM, concurrency safety, Go idioms, and maintainability. Five areas showed excessive complexity or subtle bugs:

1. **Storage crash-bricking and read performance (`internal/storage`):**
   - Marking `installation.json` as `"running"` on every startup meant any ordinary process crash, container kill, or home power cut permanently bricked the household link and forced destructive offline `recover` + manual re-linking, even when no revocation was in progress.
   - To make the `"running" -> "clean"` shutdown transition atomic across directory syncs, `files.go` introduced a complex 1-byte `}` `O_SYNC|O_APPEND` `publishClean` protocol and a multi-fallback `quarantine` hardlink mechanism.
   - `Store.Read()` re-read and re-marshaled up to 16 MiB of `state.json` from disk on every call (including `/healthz`), relied on byte-for-byte `json.Marshal` round-trip equality (`canonical()`), and embedded a `context.Context` inside `Store`.
2. **Lock held across TLS socket I/O (`internal/homeassistant`):**
   - `service.go` wrapped `tls.Conn` in `serviceConn` and acquired `stream.dispatch.RLock()` inside `serviceConn.Write()` across network socket writes. A stalled socket could block WebSocket snapshot publication and heartbeat processing.
3. **HA REST keep-alive trade-off (`internal/homeassistant`):**
   - We empirically tested enabling HTTP keep-alive for HA REST `GET` requests while keeping `POST` non-reusable.
4. **Platform-specific control socket anchoring (`internal/app/control.go`):**
   - Anchoring `control.sock` via `/proc/self/fd/%d` on Linux and deprecated `/.vol/%d/%d` (volfs) on macOS added OS-specific fragility.
5. **Strict compact WebSocket frame schema (`internal/homeassistant/compact.go`):**
   - Rejecting unknown keys inside `+` or absent keys in `-` risked breaking the live stream whenever a future Home Assistant release adds a compact metadata key (such as `lr`).

## Decisions

### 1. Replace `"running"` + `publishClean`/`quarantine` with a two-phase `"revoking"` marker
- Valid lifecycle markers are `"clean"` and `"revoking"`.
- `Open` acquires exclusive `flock` on both `0700` directories, verifies the full pair on disk (`marker == "clean"`, exact `installation_id`, `revision`, `sha256`, permissions, and schema), and caches the verified `Snapshot` in memory without mutating disk.
- Ordinary crashes (`SIGKILL`, VM power cut) between atomic commits leave a valid `"clean"` pair and restart cleanly without losing the household link or narrowed thermostat approvals.
- `Revoke` and grant-invalidating `Update` calls (unlink or link generation/binding replacement) share the same two-phase protocol:
  1. **Phase 1:** After validating the target snapshot and marshaled payload, atomically write and `fsync` `marker: "revoking"` to `installation.json` before modifying `state.json`.
  2. **Phase 2:** Clear `Grant` (or install the fresh replacement generation), `Requests`, and `Notifications`, advance `Revision`, and atomically write and `fsync` `state.json` followed by `installation.json` (`marker: "clean"`).
- Any crash, cancellation, or I/O failure during Phase 2—or any torn commit, leftover `.tmp` file, or state-only backup rollback—leaves an invalid/revoking pair that fails closed with `ErrInvalid` on every subsequent start until offline `recover` runs.
- `Store.Read`, `Update`, `PendingNotifications`, and `Revoke` take an explicit `context.Context` (removing `ctx` from `Store`), check directory protection, `installation.json` bytes (<=1 KiB), and `state.json` inode/mode/size/mtime in microseconds, and return deep-cloned snapshots from the in-memory cache.
- Strict decoding uses `encoding/json/v2` with `RejectUnknownMembers(true)` and deterministic marshaling instead of byte-equality `canonical()`, paired with zero-buffer `jsonv2.MarshalWrite` section sizing.

### 2. Release `stream.dispatch.RLock()` before socket writes inside `serviceConn.Write`
- Keep `serviceConn` wrapping the fresh TLS connection so `(subGen, controlRev)`, credential status, and `preWire` limits are checked *after* TCP dial and TLS negotiation, right before the first HTTP bytes enter `conn.Conn.Write(data)` (preserving [ADR-0002 §5](0002-thermostat-write-confirmation-and-limits.md) against WebSocket updates arriving during TLS handshake).
- Avoid `httptrace` (`WroteHeaders`/`WroteRequest`) for handoff tracking because `WroteHeaders` fires while bytes are still buffered in `net/http` and `WroteRequest` fires even on write errors. Instead, mark `guard.handedOff.Store(true)` inside `serviceConn.Write` right after the final `ctxErr()` check, immediately before `conn.Conn.Write(data)`.
- Store `ctxErr func() error` instead of embedding `context.Context` in `serviceConn`, and release `stream.dispatch.RLock()` right before invoking `conn.Conn.Write(data)` so a stalled socket write can never block WebSocket snapshot publication or heartbeat processing.
- Add a fast pre-dial check in `setTemperature` so already-stale or canceled requests abort before opening a TCP/TLS connection, and add `Store.Abort(ctx)` in `internal/storage` so terminal shutdown never hangs past the drain deadline when storage work is blocked.

### 3. Keep `DisableKeepAlives: true` on Home Assistant REST calls
- Empirical testing showed enabling keep-alive on HA `GET` broke two invariants:
  1. Go's `net/http` silently retried an idempotent confirming `GET` after a TCP reset, issuing 2 `GET` requests and violating the max-1-`GET` confirmation budget.
  2. Go's `net/http` logged unsolicited trailing bytes on idle connections to `log.Default()`, risking leaking private upstream data in callers or tests that do not discard stdlog.
- Therefore HA REST calls retain `DisableKeepAlives: true` (fresh TLS connection per call), and `cmd/alisa-ha-adapter/main.go` additionally sets `log.SetOutput(io.Discard)` as defense-in-depth.

### 4. Anchor the private Unix control socket with `os.Root`
- Replace `/proc/self/fd/%d` and macOS `/.vol/%d/%d` with Go's standard `os.OpenRoot(dir)` and `flock`.
- Disable Go's automatic path-based `UnixListener` unlink (`SetUnlinkOnClose(false)`) and unlink `control.sock` via `root.Remove("control.sock")` (`unlinkat` on the original directory fd) inside `controlListener.Close()`, guaranteeing a replaced directory path can never be unlinked.

### 5. Forward-compatible compact WebSocket patches
- Ignore unknown HA metadata keys (e.g., `lr` or future keys) inside compact `+` entity updates while continuing to strictly validate `s`, `a`, and top-level frame structure.
- Treat removals (`-`) of absent attributes as no-ops rather than stream faults.

## Consequences

- **Higher home reliability:** Power cuts and process kills no longer force manual household re-linking, while revocations, torn commits, and state-only rollbacks remain strictly fail-closed.
- **Lower latency and simpler code:** `/healthz` and steady-state reads no longer re-read or re-marshal 16 MiB `state.json`; `internal/storage` and `internal/app/control.go` shed ~250 lines of platform-specific and `O_SYNC` edge-case machinery.
- **Residual trade-off:** If both storage directories are already unwritable (`0500` or read-only filesystem) *before* `Revoke` is invoked, Phase 1 cannot write `"revoking"` to disk; the running process still immediately latches terminal failure (`s.Failed()`) and exits nonzero so no further work is authorized, and operators must investigate why storage became read-only before restarting. Full simultaneous restores of both volumes continue to require offline `recover` as documented in [docs/runbook.md](../runbook.md).
- **No deadlock risk on slow HA writes:** Releasing `stream.dispatch` before socket writes ensures WebSocket state publication and heartbeats cannot stall behind a slow TCP write.

## Motivation
<!--
Why this change is needed, in 2–4 plain sentences. Link the Linear issue (e.g. MIR-39)
or ADR instead of restating it.
If this is one of several PRs for the issue, name the acceptance criteria / B-scenarios
this PR delivers.
-->

## Proposed changes
<!--
Start with one or two sentences a reviewer can stop after. Then one bullet per change in
behaviour: what Yandex, Home Assistant, an operator, or a caller now sees — not what the
diff shows.

When a protocol flow, trust boundary, storage layout, or state transition changes, add a
mermaid `sequenceDiagram` / `stateDiagram-v2` of the real actors (Yandex, Adapter, HA
REST/WS, Disk/CLI — not files or functions) or a concise BEFORE/AFTER block.

If this touches thermostat safety, storage durability, TLS/auth, or redaction invariants
(AGENTS.md §3 / ADRs), state which invariant is preserved or changed and link the ADR/doc update.

No file-by-file walkthroughs, line/file counts, tables, emoji headers, or closing summary.
-->

## Testing
<!--
AUTOMATED tests only (do not list CI gates enforced by branch rulesets unless a gate itself
changed). One short line per behaviour/acceptance claim this PR delivers: test name, level,
and black-box/Compose decision.

Levels (CONTRIBUTING.md#testing-levels): L0 static/security gates (enforced by ruleset) ·
L1 unit/-race/fuzz/mutate · L2 simulator TLS/HTTP/WS · L3 Compose black-box
(make integration, B01–B33) · L4 live household acceptance (manual, belongs in Verification).
Black-box (L3): "added/updated <scenario>", "not needed: <L1/L2 owns it>", or "stated gap: <reason>".
For a bug fix, explicitly state that the new regression test fails without the fix.
Any claim with no automated test must be listed here with the reason.

Also add one line each when applicable:
- Faults & concurrency: what L1/L2 cannot prove (crash/restart, slow/down HA or Yandex,
  parallel requests, container isolation) — name the test or state the gap.
- Agent reviews: how many rounds ran and which commits (if any) landed after the last review.
-->

## Verification (optional)
<!-- Checked by hand: local Docker run, `check`/`health`, real HA/Alisa test. Not automated coverage. Delete if none. -->

## Follow-ups (optional)
<!--
Work intentionally deferred from this PR, one line each: MIR-XX (scope).
A follow-up without a Linear issue key is not a follow-up. Delete if none.
-->

## Unrelated changes (optional)
<!-- Drive-by cleanups, extra tests, doc fixes. Delete if none. -->

## Dependencies (optional)
<!--
PRs or issues this depends on / unblocks, or operator rollout steps (config/secret/storage
migration, offline `recover` requirement). Delete if none.
-->

# 5. Commit each OAuth exchange before releasing credentials

**Status** — Proposed · [MIR-41](https://linear.app/miron4dev/issue/MIR-41)

## Context

The [browser flow](0004-private-pairing.md) hands the broker a short-lived code. The adapter needs to recognize reuse after a restart, after the original credential expires and while other exchanges are in flight. A second use of a credential from a replaced link must leave the current household link intact.

## Decision

Use the existing installation binding and the generation created by the private pairing window. Authenticate the client before looking up a code or refresh token. Decode the two Basic components as form values per [RFC 6749 §2.3.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.3.1). Reject mixed credentials and ambiguous fields. Enforce the exact redirect and the approved transaction's verifier requirements before issuing a grant.

Serialize bearer admission, exchange, expiry and generation-specific revocation in the OAuth service. Acquire the service mutex, the store writer lock and then, when needed, the pairing mutex. Release the pairing mutex before disk writes. No response or device handler runs under these locks. A client disconnect cannot interrupt a durable grant transition. The existing bounded server drain still applies.

Use the [paired store](0003-storage-revoking-marker-and-ha-transport.md) and its existing grant schema. Expose a private copy of the active credential fields and read-only access to the replay history during the transaction. An unknown credential leaves both the revision and the history unchanged. On rotation the store appends the previous refresh digest to the replacement in one commit. Keep the consumed code digest and all 4,096 possible spent refresh digests for the life of the generation. The 131,104-byte limit counts the binary digests. The JSON file encodes them as hexadecimal.

Follow [RFC 9700 §4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2) for rotation. On replay, refresh expiry or a request to rotate beyond capacity, cancel admitted requests, clear pending pairing and use two-phase revocation. A fresh code exchange replaces the old link and its work under the same two-phase protocol. On failure stop admission and fail the run. Only a successful commit can release a new pair of credentials.

## Consequences

Two concurrent uses of the same credential yield at most one successful exchange. The second use revokes the family, so the first response may already be unusable. A lost token response can require fresh linking. A timer handles idle expiry and checks the current deadline again after rotation. Startup reconciliation and request admission also check expiry.

The user handler receives the binding, generation, original access digest and a cancellable request context. MIR-42 will use these for final dispatch checks and unlink. No storage migration or new dependency is required.

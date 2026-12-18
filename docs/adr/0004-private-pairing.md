# 4. Authorize one browser through a private pairing window

**Status** — Proposed · [MIR-40](https://linear.app/miron4dev/issue/MIR-40)

## Context

The linking browser needs public HTTPS access. Only the local operator can start pairing. A browser must never receive the HA token, the OAuth client secret or another browser’s authorization. A restart during consent must require a fresh operator action.

## Decision

Require a successful terminal ioctl on stdout before `link` can contact the private Unix socket. This prevents accidental redirection to a file or pipe from exposing a challenge or replacing an existing window. An operator or wrapper controlling a pseudo-terminal can still capture its output.

Keep the challenge, failure counter, fresh generation and up to eight browser transactions together in the serving process. Bind the process to the installation, HA origin, skill and OAuth client verified at startup. The browser supplies the challenge on a POST with a matching cookie and CSRF token. Count wrong codes across all valid transactions. Invalid bindings cannot spend the household’s attempts.

Limit each peer to two outstanding transactions. This leaves room for a second browser behind the same NAT while reserving six slots for other peers. Use the same socket-derived IPv4 `/32` or IPv6 `/64` as the public rate limits. A valid GET with a matching cookie can replace its transaction even at capacity. Rotate the cookie and CSRF token together, check the destination peer’s capacity before moving a slot and preserve the original deadline and failure count.

Serialize all transitions under one mutex. Check the deadline under that lock even if timer cleanup runs late. Successful approval discards all forms and replaces the window with one 60-second authorization. A new `link` supersedes either state. Discard both on shutdown. The adapter records the route, status and timing in logs. Pairing credentials and query strings stay out of logs and persistent storage.

Keep only SHA-256 digests of the random cookie, CSRF token and authorization code. Require the registered redirect exactly and send a 303 with the code and original state. Bind S256 to the chosen transaction and reject an unsolicited verifier. See [RFC 7636 §4](https://www.rfc-editor.org/rfc/rfc7636.html#section-4) and [RFC 9700 §4.12](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.12).

## Consequences

The operator can replace a full or abandoned window. A lost redirect requires fresh pairing. The CLI has no public equivalent. Browser consent makes no storage commit and grants no device access. MIR-41 must authenticate the client, serialize the exchange with revocation and persist the consumed digest and new family before returning tokens.

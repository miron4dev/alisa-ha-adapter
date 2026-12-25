# 6. Isolate the public adapter from Home Assistant with a private HA Broker

**Status** — Proposed for independent review, 21 December 2026 (renamed `alisa-ha-broker`, 23 December 2026) · [MIR-48](https://linear.app/miron4dev/issue/MIR-48/checkpoint-b-demonstrate-authenticated-russian-voice-control) · [Network design and rollout](../network.md) · [Protocol ADR-0007](0007-ha-broker-protocol-and-handoff.md)

This proposal describes a reference deployment. The current [v1 contract](../specification.md#2-system-boundary) and the existing direct HA client remain unchanged. Adoption requires a separate protocol design, specification changes, implementation and evidence. This record grants no deployment approval.

## Context

The public process currently reads a long-lived HA token and authenticates REST and WebSocket requests itself. Its registry restricts normal requests. After process takeover, an attacker could use the token outside that registry. The built-in HA Users group can control the same entities as administrators under the [default entity policy](https://contributors.home-assistant.io/core/internals/permissions/). A firewall allowing an encrypted connection to HA cannot enforce a particular service, entity or temperature.

We want a compromised adapter VM to have no HA credential, no direct path to HA or management and no authority to expand the operations permitted by an independent service. Losing voice control must leave local HA and host administration usable. Assume the hypervisor, private HA Broker (`alisa-ha-broker`) and operator remain trustworthy for this threat model.

## Decision

1. **Separate networks.** Keep HOME, its router, access point, existing HA guest and management path. Run the adapter in a dedicated DMZ VM and the HA Broker in a separate BACKEND VM. Each new VM has one NIC on its own internal bridge. Use Proxmox filtering and host routing/NAT without OPNsense. The [flow policy](../network.md#connection-policy) applies to both address families. Do not route or publish before the controls and rollback have been tested.
2. **Keep the public boundary in the adapter.** Preserve [ADR-0001](0001-terminate-tls-in-adapter.md), real peer limits, public OAuth and [private pairing](0004-private-pairing.md). The adapter retains the public TLS key, OAuth client secret, [token family state](0005-oauth-token-families.md) and Dialogs credential. It owns Yandex discovery, queries, actions and future callbacks. No incoming Yandex request or linking browser reaches the HA Broker.
3. **Authenticate both ends internally.** Use a separate private CA for mTLS. The adapter verifies the expected Broker server identity. The Broker verifies the specific authorized adapter client identity. Check certificate chains, usage and validity in both directions. Keep distinct private keys on their respective guests and the CA signing key offline. Define renewal, rollover and immediate removal of trust, including active connections, before use.
4. **Keep HA access private.** Only the HA Broker holds the dedicated non-admin HA credential. It verifies the configured HA hostname and chain over HTTPS and WSS, with private roots scoped to that origin. Keep HA's server key on HA. Preserve the no-redirect rule and separate public trust. Do not send HA tokens to the adapter or Yandex credentials to the Broker.
5. **Authorize operations independently.** The Broker accepts only approved logical devices, the minimum state and metadata needed for discovery and confirmation, selected room measurements and bounded thermostat targets. It owns its mapping to HA entities and independently enforces exact limits, step, operation and write frequency. No arbitrary URLs, entity selectors, service payloads, wildcard subscriptions, mode changes or transparent forwarding. Deny missing or inconsistent policy. Loss of the Broker must never trigger direct HA access.
6. **Contain failures outside the guests.** Pair the [Proxmox policy](../network.md#mandatory-firewall-controls) with an independently loaded host nftables table. Preserve isolation during service loss, including existing flows. Both mechanisms rely on the same kernel. Require a trusted [quarantine and recovery path](../network.md#suspected-guest-compromise) that can disable a client and its active sessions without cooperation from the adapter. Bound guest CPU, memory, network and storage I/O outside each VM to preserve HA and management access.
7. **Preserve installation and device bindings.** Require the Broker to supply authenticated, opaque identities for the HA installation and individual mappings. Reject stale or unknown bindings. Keep the client certificate independent of these identities so routine renewal preserves the link.

## Binding across the HA Broker

The [authorization rules](../specification.md#authorization-across-configuration-changes) apply across both processes. Their encoding and synchronization mechanism are specified in [ADR-0007](0007-ha-broker-protocol-and-handoff.md).

- **Installation.** Derive an opaque installation identity from the normalized HA origin including effective port and an operator-provisioned installation identifier. Change that identifier when replacing HA behind an unchanged URL. Bind grants, pending authorizations and work to this identity alongside the adapter installation ID, skill ID, OAuth client ID and link generation where applicable. A confirmed change durably invalidates the old link and work before serving the new identity. Reverting configuration cannot revive them.
- **Device.** Bind each logical device to a fingerprint covering the actual entities, ordered selectors, units, type, operations and approved limits. A same-installation change keeps the link. Retire affected cached results, projections and pending work, retaining the deduplication marker for its full window. Preserve eligible operations for unchanged devices. Never apply an old request to a replacement or return its predecessor's success.
- **Freshness.** Verify bindings before admission, cache replay, dispatch and retry, including after reconnect or independent restart. The Broker must reject a stale mapping at the final HA handoff even if it changed after the adapter checked. When identity or freshness cannot be established, suspend affected processing until reconciliation. A transient outage alone does not establish a new installation.

## Alternatives considered

| Alternative | Reason for declining |
| --- | --- |
| Direct HA token in the DMZ with a non-admin account | A stolen credential can bypass application limits. |
| Filter both guests on HOME with a private second link | The public VM would share an Ethernet segment with management and HA. |
| Separate OPNsense VM | It would separate routing from host administration, but adds another OS, resource cost and recovery path. Reconsider if host-side enforcement cannot stay closed on failure. |
| Terminate public TLS at the HA Broker | It would expose the trusted service to external protocol processing and move peer limits and public keys across the boundary. |
| Private plaintext or server-only TLS | The Broker would lack independent cryptographic identification of the connecting workload. |

## Consequences and open safety questions

A stolen adapter client key can authorize allowed requests. mTLS proves workload identity, never user intent. Compromise of the Broker can expose the broader HA credential. Compromise of the shared hypervisor defeats both VM boundaries. The Broker adds latency, failure modes, state coordination, certificate rotation and another image to operate. Independent policy must survive restarts and must not be writable by the adapter.

The current implementation uses one process to coordinate OAuth, storage and the HA transport. A second process invalidates any assumption that the same locks still cover the last HA write. Review these obligations before accepting a wire protocol.

| Effect | Required guarantee | Evidence needed for the split |
| --- | --- | --- |
| Discovery, queries and stream | Only selected dependencies, independent fallback, fresh state and a separate target | Remove a mapping or interrupt the stream. Verify no unrelated state or stale reading escapes and confirm recovery. |
| Preliminary GET, service POST and confirming GET | Recheck the original authorization before dialing and at first HTTP write. Check stream generation, control revision and pre-wire state at POST handoff. | Exercise rotation, revoke, expiry, storage failure and mapping changes while queued and after TLS. Rotate or revoke after POST and before readback. Verify the confirming GET is denied. Count HA dials, reads and writes independently. |
| Command and confirmation | One service POST at most, exact grid, monotonic approval, bounded confirmation and truthful outcome | Drop the Broker response after handoff. Retry the public request, restart either side and verify no duplicate effect, false success or widening. |
| Cached results, unlink and recovery | Preserve current authorization, durable deduplication and closed recovery after interrupted revocation | Delay replies across revoke and restore each side independently. Verify rejection of stale work, error identity and safe restart. |
| Link and device identity | Keep installation changes distinct from mapping changes | Repeat [B28 and B29 through the Broker](../acceptance.md#segmented-deployment-review), including a changed HA origin behind a stable Broker and a replaced entity behind a stable logical ID. |
| Resource contention | Local HA control and trusted administration remain usable | Saturate one or both guests in an isolated lab and verify new sessions, bounded response times, emergency containment and recovery. |
| Network and identity | No guest access to management, no direct adapter access to HA | Exercise missing filters, bad identities, expired keys, source spoofing, reboot and rollback in an isolated lab. Verify allowed traffic as a control. |

Define the final authorization handoff across processes without exporting the bearer. Specify ownership of serialization, deadlines, idempotency, durable approvals and revocation acknowledgments. Resolve uncertain outcomes without blind retries. Retain the two-second adapter budget and the shared 1.5-second HA budget across the new hop. Reconcile [ADR-0002](0002-thermostat-write-confirmation-and-limits.md) and [ADR-0003](0003-storage-revoking-marker-and-ha-transport.md) explicitly. If a guarantee cannot be preserved, return for a decision before deployment.

The [operator rollout](../network.md#rollout-and-recovery) separates reversible bridge checks from changes to routing, filtering and public exposure. Checkpoint B stays open until the approved deployment passes real linking, renewal, family access, voice, timing and restoration checks.

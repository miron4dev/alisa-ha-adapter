# Network design for Checkpoint B

**Design review · 21 December 2026 · [MIR-48](https://linear.app/miron4dev/issue/MIR-48/checkpoint-b-demonstrate-authenticated-russian-voice-control) · [ADR-0006](adr/0006-isolate-the-adapter-and-ha-gateway.md)**

The operator completed the backup and preflight in step 1. Steps 2.1 and 2.2 are the next local experiment. Public ingress stays closed throughout that experiment. This document uses role names and example interface labels. Keep site addresses, physical inventory, device bindings, backups and command output private.

## Starting point

There are two different baselines for this review.

- **Installed network.** A standalone Proxmox node has one wired uplink to the home router. A wireless access point extends HOME. The router owns the internet connection and LAN routing. The node and the existing HA VM share the HOME bridge. HA already serves HTTPS. The operator can reach the physical console independently of the network.
- **Repository at [c9a5973](https://github.com/miron4dev/alisa-ha-adapter/tree/c9a5973c5fc02a2547c7c6aa8f234122bd34d2ed972a09368edb94837b35c22a).** The [adapter](architecture.md) directly authenticates to HA over REST and WebSocket. The [Compose service](../compose.yaml) publishes no ports by default. There is no Gateway, internal mTLS protocol or automated site provisioning. The [v1 specification](specification.md) still governs that binary.

Record the effective firewall rules and both forwarding flags privately. A running firewall daemon alone says nothing about installed rules. Check guest and router IPv6 exposure independently of host addresses and routes. Matching router and external IPv4 observations establish neither a static lease nor inbound reachability.

The operator verified private copies of the network and HA VM configurations and checked for pending changes, bridge names and prefix conflicts on the host. This local rollback material excludes the HA virtual disks. Check VPNs, guest routes, container networks and router reservations separately before assigning addresses.

## Target topology

Keep the existing HOME path intact. Add two internal Linux bridges, one guest per bridge, with no physical port, VLAN trunk or second guest interface into HOME. The host routes selected packets between zones. It must not terminate the public HTTPS session.

```mermaid
flowchart TB
    Y["Yandex Smart Home"] -->|"HTTPS 443"| R["Home router"]
    AP["Wireless access point and linking phone"] --- R
    R ---|"One wired uplink"| HOME
    subgraph PVE["Proxmox host"]
        HOME["vmbr0 / HOME"] --- MGMT["Host management"]
        HOME --- HA["Existing HA VM"]
        HOME --- F["Host routing, NAT and firewall"]
        F --- D["vmbr1 / DMZ"]
        D --- A["Adapter VM"]
        F --- B["vmbr2 / BACKEND"]
        B --- G["Gateway VM"]
    end
```

Lines show attachment. The flow table below defines which connections may cross those links. The home router continues serving HOME even when both new guests are off.

| Zone | Address plan | Attachment and sizing |
| --- | --- | --- |
| HOME | Preserve the management address, HA address, default route and router DHCP scope | Keep the existing HA guest and management interface unchanged |
| DMZ | Dedicated private /24, host gateway at offset 1 and adapter at offset 10 | One Linux amd64 VM, one NIC, hardened Docker adapter, start with 1 vCPU, 1 GiB RAM and 12 GiB disk |
| BACKEND | A different private /24, host gateway at offset 1 and Gateway at offset 10 | One Linux amd64 VM, one NIC, private service, same initial sizing |

The sizes are estimates. Check RAM, disk, CPU and request latency under load before exposure. Neither guest provides transit between zones. Enforce that boundary outside the guests. Verify [Docker forwarding and published ports](https://docs.docker.com/engine/network/packet-filtering-firewalls/) again after daemon restart. The **HA Gateway** authorizes application operations. The **host gateway addresses** provide IP routing. They are separate roles.

## Connection policy

Deny new connections by default. Permit return traffic for approved connections and the minimum control traffic required by the chosen protocols. Enforce guest source IP and MAC bindings, guest ingress and egress, host-local input and routed forwarding separately. Include every host address in the management boundary, even an address reached through another bridge.

| Initiator | Destination | Permitted purpose and conditions |
| --- | --- | --- |
| Yandex | Public TCP 443 → adapter VM TCP 443 → container TCP 8443 | Endpoint checks, OAuth token exchange and renewal, authenticated discovery, query, action and unlink. Deliver TLS intact and preserve the original source for peer limits. |
| Owner's browser | Same public HTTPS origin on TCP 443 | Reach the authorization form through a tested local path such as split DNS. Restrict that path to the owner during pairing. Start the window from the local CLI only. |
| Adapter | Gateway on BACKEND | One private mTLS service, proposed TCP 8443. Request allowed observations and bounded thermostat operations only. |
| Gateway | One configured HA origin on HOME | HTTPS REST and WSS on the verified HA port, typically TCP 8123. Only the Gateway holds the HA credential. |
| Adapter | Yandex Dialogs TCP 443 | Future state and discovery callbacks, separately authorized. No general outbound web access. |
| New guests | Explicit infrastructure endpoints | Only required DNS (UDP/TCP 53) and time synchronization (UDP 123 if needed). Plan updates separately and remove temporary permissions. |
| Trusted operator | Existing management path | Preserve console, web UI and administrative access from approved sources. Keep adapter health, link and revoke on its private Unix socket. |

Block direct DMZ access to HA, HOME clients, router management, hypervisor services and other BACKEND destinations. Deny new BACKEND connections to the DMZ, other LAN services and arbitrary internet destinations. Apply equivalent IPv6 restrictions or keep IPv6 unavailable on the new segments, including guests. Check link-local traffic, spoofing and router advertisements separately. Leave the existing HOME IPv6 settings alone.

### Routing decisions still to verify

1. **Ingress and return path.** The home router cannot simply forward to an unreachable guest prefix. Review a dedicated LAN ingress address routed through the host or a supported static route. If using two stages of destination NAT, map only TCP 443 to the adapter and reject local delivery to the host on a missing translation. Verify both directions, including the browser path. Preserve the client address through Docker. Do not trust forwarded HTTP headers.
2. **Private traffic.** Provide a return path from HA to BACKEND via a route or narrowly scoped source NAT. Verify which source HA sees and how that interacts with local-only accounts. Avoid shared unrestricted masquerading. Do not expose HA or Proxmox management on the router. Audit port mappings, UPnP, IPv6 pinholes and the router's catch-all “DMZ host” feature. Leave automatic port opening and catch-all forwarding off.
3. **Policy ownership.** Select one owner for each NAT and filtering rule. The [Proxmox firewall manual](https://github.com/proxmox/pve-docs/blob/master/pve-firewall.adoc) distinguishes guest IN/OUT from host and VNet FORWARD. The legacy backend ignores Proxmox FORWARD rules. Confirm the effective backend on the installed version, rule ordering, guest NIC flags and restart requirements before enabling forwarding. Treat any required HA restart as a separate maintenance decision.
4. **Failure behavior.** Separate bridges prevent direct Ethernet adjacency. Once routing is enabled, losing filter rules can still expose HOME. Prove that forwarding and public delivery stay closed during boot, reload, service failure and rollback. Include existing connections and NAT state. A guest startup check alone cannot guarantee this.
5. **Public identity.** Verify the [Yandex endpoint](https://yandex.ru/dev/dialogs/smart-home/doc/ru/start) and [account linking URLs](https://yandex.ru/dev/dialogs/smart-home/doc/ru/auth/add-skill-to-console) with a trusted full chain. Prefer a DNS name and external DNS-01 renewal. IP-only acceptance remains unverified. Keep DNS credentials off the VMs. Validate provider sources and updates before enforcing an IP list. A provider-wide address range cannot identify a skill. Packet filters cannot distinguish encrypted URL paths.

## Rollout and recovery

| Stage | Change | Evidence required before continuing |
| --- | --- | --- |
| 1 · Complete | Capture private configuration, check tools, routes, free names and console access | Compare backup copies with originals. Record absent files as well as existing ones. Recheck for drift immediately before each change. |
| 2.1 · Next | Create only two temporary, empty bridges in memory. Suppress host IPv6 on those bridges only. | No addresses, physical ports, guest NICs, forwarding, firewall changes or persistent edits. On error remove only bridges created by this attempt that are still empty. |
| 2.2 | Inspect bridge state and compare HOME with the baseline | Empty bridges may show no carrier. Confirm original bridge members, routes, disabled forwarding and unchanged configuration. Open fresh Proxmox and HA sessions from HOME. |
| 3 | Review and persist only the empty bridges | Check the exact diff, including staged files. Avoid cycling HOME. Verify live and persistent state independently. |
| 4–7 | Prepare and rehearse a timed rollback, protect management, install default-deny policies, then add addresses, routing and NAT in separate changes | Keep local console access. Verify each change through new sessions before disarming its timer. Test both permitted and denied paths with public ingress still closed. |
| 8–11 | Provision isolated guests and implement the Gateway contract | Test the actual images with synthetic services, invalid identities, revoked access, disconnects, restart and delayed responses. Confirm no HA token in the DMZ and no direct fallback. |
| 12–14 | Prepare certificates and the private skill, then authorize limited ingress and supervised voice testing | Check public TLS, linking, refresh, room and family access. Compare readings to active sources. Verify only the intended target changes within two seconds of adapter receipt. Restore and verify the original target even after failure. |

For a failed check, stop at the last verified stage. Before a risky change, prepare a local, time-bounded revert that restores the prior rules, routes, forwarding settings and configuration, including removal of newly introduced files. Keep the console ready. Do not blindly reload a stale backup or reboot with unreviewed staged changes. [Proxmox applies pending network configuration at boot](https://github.com/proxmox/pve-docs/blob/master/pve-network.adoc).

For exposure or suspected compromise, close router ingress, isolate the affected guests and terminate active paths. Revoke the adapter grant from a trusted environment and rotate affected credentials at their issuers. Treat an uncertain heating write as potentially applied. Verify HA state before any further action. Restore paired storage only under the [offline recovery procedure](runbook.md). Never reconnect a restored copy with live credentials alongside the original.

Before testing, record the original target, approved range and step privately. Test absolute and relative Russian heating commands with safe values. Measure speech processing separately from adapter receipt to HA target change. Check measured temperature, humidity and CO₂ while the target differs. Resolve discrepancies or keep them open as blockers.

Keep the revision, image identities, UTC times, HA version, private flow tests and per-phrase evidence outside Git. Only sanitized outcomes and blockers belong in Linear. [Household acceptance](acceptance.md#household-acceptance) remains open. This design does not demonstrate a working installation.

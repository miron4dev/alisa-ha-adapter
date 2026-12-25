# Network design for Checkpoint B

**Design review · 21 December 2026 · [MIR-48](https://linear.app/miron4dev/issue/MIR-48/checkpoint-b-demonstrate-authenticated-russian-voice-control) · [ADR-0006](adr/0006-isolate-the-adapter-and-ha-broker.md)**

This reference design uses example interfaces and role names. Keep the actual topology, rollout status, addresses, backups and test output in a private operator record. Publish only sanitized outcomes and blockers. The current direct HA image must stay out of this DMZ.

## Scope and assumptions

- **Example deployment.** Assume a Proxmox host behind an edge router, a private HTTPS endpoint for HA and independent console access. HOME represents trusted destinations. Keep any existing separation between the management network and HA. The design works with a single uplink.
- **Repository at [c9a5973](https://github.com/miron4dev/alisa-ha-adapter/tree/c9a5973c5fc02a2547c7c6aa8f234122bd34d2ed972a09368edb94837b35c22a).** The [adapter](architecture.md) directly authenticates to HA over REST and WebSocket. The [Compose service](../compose.yaml) publishes no ports by default. There is no HA Broker, internal mTLS protocol or automated site provisioning. The [v1 specification](specification.md) still governs that binary.

Record the effective firewall rules and both forwarding flags privately. A running firewall daemon alone says nothing about installed rules. Check guest and router IPv6 exposure independently of host addresses and routes. Matching router and external IPv4 observations establish neither a static lease nor inbound reachability.

Back up network settings and VM configuration separately from HA virtual disks. Check pending changes, bridge names and prefixes against host routes, VPNs, guests, container networks and router reservations before assigning addresses.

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
        B --- G["HA Broker VM"]
    end
```

Lines show attachment. The flow table below defines which connections may cross those links. The home router continues serving HOME even when both new guests are off.

| Zone | Address plan | Attachment and sizing |
| --- | --- | --- |
| HOME | Preserve the management address, HA address, default route and router DHCP scope | Keep the existing HA guest and management interface unchanged |
| DMZ | Dedicated private /24, host gateway at offset 1 and adapter at offset 10 | One Linux amd64 VM, one NIC, hardened Docker adapter, start with 1 vCPU, 1 GiB RAM and 12 GiB disk |
| BACKEND | A different private /24, host gateway at offset 1 and HA Broker at offset 10 | One Linux amd64 VM, one NIC, private service, same initial sizing |

The sizes are estimates. Set explicit [CPU limits](https://github.com/proxmox/pve-docs/blob/master/qm.adoc#resource-limits), scheduling priority, RAM ceilings, network rate and disk IOPS and throughput limits at the hypervisor. Bound logs. Reserve capacity for management and HA, then verify both under load.

Neither guest provides transit between zones. Enforce that boundary outside the guests. Verify [Docker forwarding and published ports](https://docs.docker.com/engine/network/packet-filtering-firewalls/) again after daemon restart. The **HA Broker** (`alisa-ha-broker`) authorizes application operations. The **host gateway addresses** provide IP routing. They are separate roles.

## Connection policy

Deny new connections by default. Permit return traffic for approved connections and the minimum control traffic required by the chosen protocols. Enforce guest source IP and MAC bindings, guest ingress and egress, host-local input and routed forwarding separately. Include every host address in the management boundary, even an address reached through another bridge.

| Initiator | Destination | Permitted purpose and conditions |
| --- | --- | --- |
| Yandex | Public TCP 443 → adapter VM TCP 443 → container TCP 8443 | Endpoint checks, OAuth token exchange and renewal, authenticated discovery, query, action and unlink. Deliver TLS intact and preserve the original source for peer limits. |
| Owner's browser | Same public HTTPS origin on TCP 443 | Reach the authorization form through a tested local path such as split DNS. Restrict that path to the owner during pairing. Start the window from the local CLI only. |
| Adapter | HA Broker on BACKEND | One private mTLS service, proposed TCP 8443. Request allowed observations and bounded thermostat operations only. |
| HA Broker | One configured HA origin on HOME | HTTPS REST and WSS on the verified HA port, typically TCP 8123. Only the HA Broker holds the HA credential. |
| Adapter | Yandex Dialogs TCP 443 | Future state and discovery callbacks, separately authorized. No general outbound web access. |
| New guests | Approved time source | Required for both the adapter (OAuth token expiry and Broker certificate validity, [specification.md](specification.md#7-implementation-and-operations)) and the HA Broker (certificate expiry, SPKI rotation windows and daily write caps) via restricted UDP 123 to an approved source or host-synchronized RTC/chrony. Deny DNS egress by default. Keep software updates in a separate maintenance window and remove temporary permissions. |
| Trusted operator | Existing management path | Preserve console, web UI and administrative access from approved sources. Keep adapter and Broker health and control commands on their private Unix sockets. Off-VM Broker audit logs, when enabled, use an unidirectional hypervisor-attached `virtio-serial` channel with bounded host quotas and a separate file for operator control records (zero IP access to host management). |

Block direct DMZ access to HA, HOME clients, router management, hypervisor services and other BACKEND destinations. Deny new BACKEND connections to the DMZ, other LAN services and arbitrary internet destinations. Apply equivalent IPv6 restrictions or keep IPv6 unavailable on the new segments, including guests. Check link-local traffic, spoofing and router advertisements separately. Leave the existing HOME IPv6 settings alone.

### Mandatory firewall controls

These are requirements for a routed deployment. Do not apply a global policy change from a remote session without proven console recovery, management exceptions and a timed rollback.

1. Use the nftables backend of `proxmox-firewall` with the [routed connection tracking fix in 1.2.0](https://github.com/proxmox/proxmox-firewall/blob/master/debian/changelog) or later. Check the effective backend and generated rules. The legacy backend ignores Proxmox FORWARD rules. Plan required guest restarts separately.
2. Enable filtering at Datacenter, host, both new guests and their individual NICs. Set Datacenter `policy_forward: DROP` after inventorying other routed traffic. On both new guests set `policy_in: DROP`, `policy_out: DROP`, enable MAC and IP filtering and populate `ipfilter-net0` with that NIC's assigned addresses. Inspect automatic DHCP, neighbor discovery and management exceptions. Audit host INPUT separately from FORWARD. Preserve approved administration and block access from either new zone to every host address.
3. Allow new connections only in the listed directions. Use [connection state](https://github.com/proxmox/proxmox-firewall/blob/master/proxmox-firewall/resources/proxmox-firewall.nft) for replies to permitted flows. Limit related traffic to required control messages. A TCP source port alone never authorizes a reply. Apply quarantine before state-based acceptance and remove affected connection tracking and NAT state during isolation.
4. Maintain a separate operator-owned nftables table outside the [Proxmox-managed tables](https://github.com/proxmox/pve-docs/blob/master/pve-firewall.adoc). Enforce host isolation, source bindings and a default drop for traffic involving the new zones with only the required flows allowed, even if Proxmox removes its rules. Scope this table to the new paths. Maintain its own boot and reload lifecycle. Never flush the entire ruleset.
5. Load the independent restrictions before the persistent bridges carry traffic. Keep forwarding, public delivery and guest connectivity disabled until both layers pass verification. On failure of either layer isolate the affected paths and withdraw public delivery. Require a tested interlock independent of the failing service. An empty temporary bridge without addresses, ports or routing is only a local preflight. Prove [failure behavior](acceptance.md#segmented-deployment-review) in a disposable lab before enabling routing on a real host.

Use fixed private endpoints and map the verified certificate names inside each workload. [Docker containers](https://docs.docker.com/engine/network/#custom-hosts) do not inherit custom host file entries from the VM. Preserve hostname validation. Keep guest and container DNS blocked, including forwarding via a local resolver. Review scoped resolution and destination enforcement separately before enabling callbacks. Browser split DNS runs outside these guests.

### Routing decisions still to verify

1. **Ingress and return path.** The home router cannot simply forward to an unreachable guest prefix. Review a dedicated LAN ingress address routed through the host or a supported static route. If using two stages of destination NAT, map only TCP 443 to the adapter and reject local delivery to the host on a missing translation. Verify both directions, including the browser path. Preserve the client address through Docker. Do not trust forwarded HTTP headers.
2. **Private traffic.** Provide a return path from HA to BACKEND via a route or narrowly scoped source NAT. Verify which source HA sees and how that interacts with local-only accounts. Avoid shared unrestricted masquerading. Do not expose HA or Proxmox management on the router. Audit port mappings, UPnP, IPv6 pinholes and the router's catch-all “DMZ host” feature. Leave automatic port opening and catch-all forwarding off.
3. **Public identity.** Verify the [Yandex endpoint](https://yandex.ru/dev/dialogs/smart-home/doc/ru/start) and [account linking URLs](https://yandex.ru/dev/dialogs/smart-home/doc/ru/auth/add-skill-to-console) with a trusted full chain. Prefer a DNS name and external DNS-01 renewal. IP-only acceptance remains unverified. Keep DNS credentials off the VMs. Validate provider sources and updates before enforcing an IP list. A provider-wide address range cannot identify a skill. Packet filters cannot distinguish encrypted URL paths.

## Rollout and recovery

| Stage | Change | Evidence required before continuing |
| --- | --- | --- |
| 1 | Capture private configuration, check tools, routes, free names and console access | Compare backup copies with originals. Record absent files as well as existing ones. Recheck for drift immediately before each change. |
| 2.1 | Create only two temporary, empty bridges in memory. Suppress host IPv6 on those bridges only. | No addresses, physical ports, guest NICs, forwarding, firewall changes or persistent edits. On error remove only bridges created by this attempt that are still empty. |
| 2.2 | Inspect bridge state and compare HOME with the baseline | Empty bridges may show no carrier. Confirm original bridge members, routes, disabled forwarding and unchanged configuration. Open fresh Proxmox and HA sessions from HOME. |
| 3 | Review and persist only the empty bridges | Check the exact diff, including staged files. Avoid cycling HOME. Verify live and persistent state independently. |
| 4–7 | Prepare and rehearse a timed rollback, protect management, install default-deny policies, then add addresses, routing and NAT in separate changes | Keep local console access. Verify each change through new sessions before disarming its timer. Test both permitted and denied paths with public ingress still closed. |
| 8–11 | Provision isolated guests and implement the HA Broker contract | Test the actual images with synthetic services, invalid identities, revoked access, disconnects, restart and delayed responses. Confirm no HA token in the DMZ and no direct fallback. |
| 12–14 | Prepare certificates and the private skill, then authorize limited ingress and supervised voice testing | Check public TLS, linking, refresh, room and family access. Compare readings to active sources. Verify only the intended target changes within two seconds of adapter receipt. Restore and verify the original target even after failure. |

For a failed check, stop at the last verified stage. Before a risky change, prepare a local, time-bounded revert that restores the prior rules, routes, forwarding settings and configuration, including removal of newly introduced files. Keep the console ready. Do not blindly reload a stale backup or reboot with unreviewed staged changes. [Proxmox applies pending network configuration at boot](https://github.com/proxmox/pve-docs/blob/master/pve-network.adoc).

Before testing, record the original target, approved range and step privately. Test absolute and relative Russian heating commands with safe values. Measure speech processing separately from adapter receipt to HA target change. Check measured temperature, humidity and CO₂ while the target differs. Resolve discrepancies or keep them open as blockers.

Keep the revision, image identities, UTC times, HA version, private flow tests and per-phrase evidence outside Git. [Household acceptance](acceptance.md#household-acceptance) requires direct evidence.

## Suspected guest compromise

The following procedure requires a trusted host and a separate HA Broker control path. Until both are available, keep the deployment private. If the hypervisor itself is suspect, isolate it upstream and use independent trusted systems for recovery.

1. **Contain immediately.** From a trusted console disconnect the suspect VM, block its traffic on the host and close router ingress. In parallel, remove the adapter's client identity at the HA Broker, close existing connections, invalidate resumable sessions and reject queued work. Do not wait for the adapter to respond. If the HA Broker is suspect or cannot confirm isolation, disconnect it too and revoke its HA credential at HA.
2. **Verify isolation.** Clear only affected connection tracking and NAT entries. Check that existing sessions and fresh connections cannot issue commands. Check HA and the physical heating state before taking further action. A command already handed off may have completed. Never blindly replay it.
3. **Invalidate credentials.** Unlink at Yandex even with ingress closed. [Provider-side unlink](https://yandex.ru/dev/dialogs/smart-home/doc/ru/reference/unlink) does not prove local cleanup. Local `revoke` requires the running adapter's Unix socket and cannot prove containment of a compromised guest. Replace the client key and certificate, public TLS key and certificate, OAuth client secret and Dialogs token. Revoke exposed credentials at their issuers, including the HA token for a compromised direct client or HA Broker. Replace affected Broker keys and trust anchors as needed.
4. **Rebuild offline.** Preserve evidence privately and quarantine the suspect VM and both stores. Rebuild from a verified clean image and trusted configuration. Use `init` only for a new installation with two empty directories. For a trusted backup restore follow only steps 1–3 of [offline recovery](runbook.md#6-offline-recovery), even after a full VM rollback. Stop before its resume step. Both initialization and recovery start without saved approvals. Keep the replacement disconnected until the checks below. Never return the old copy to service.
5. **Verify before relinking.** Reconcile mappings and the narrowest approved limits against independent records. Block writes if approvals are uncertain. Confirm an empty link and no pending work offline. Then reconnect only to the isolated test environment, admit only the new client and verify isolation, rejection of old identities and grants, limits and health. Restore limited ingress and link afresh only after those checks pass.

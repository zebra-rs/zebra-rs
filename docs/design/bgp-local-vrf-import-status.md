# Issue #3018 — Local VRF route leaking

[GitHub issue](https://github.com/zebra-rs/zebra-rs/issues/3018) · [Design and Phase 1 results](bgp-local-vrf-import-plan.md)

Status as of 2027-01-02 on [main at 3ada8a6ff](https://github.com/zebra-rs/zebra-rs/tree/3ada8a6ff).

**Next task — Phase 4B.** See the
[proposed PR order](#proposed-pr-order).

The BGP control plane distributes local imports and can export a selected,
installed import as an EVPN Type-5 route. Only tests simulate successful
installation. Production imports still show `forwarding pending`.

## Overview

| Phase | Scope | Status | Merged PR |
| --- | --- | --- | --- |
| 1 | Forwarding investigation and design | Complete | [#3023](https://github.com/zebra-rs/zebra-rs/pull/3023) |
| 2 | Configuration and policy | Complete | [#3025](https://github.com/zebra-rs/zebra-rs/pull/3025) |
| 3 | Local VRF route distribution | Complete | [#3026](https://github.com/zebra-rs/zebra-rs/pull/3026) |
| 4 | Forwarding and Type-5 origination | Partial | [#3031](https://github.com/zebra-rs/zebra-rs/pull/3031). Prerequisites: [#3039](https://github.com/zebra-rs/zebra-rs/pull/3039), iBGP Type-5 loops between `inter-as-hybrid` VRFs, and [#3043](https://github.com/zebra-rs/zebra-rs/pull/3043), one RD for each VRF |
| 5 | Integration testing and interoperability | Partial | Control-plane coverage in phases 2–4 |

The numbered phases follow the design document. The lettered subdivisions
and PR order below are proposed work units. Check off each item as its
implementation and tests land.

## Phase 1 — Forwarding investigation and design

- [x] Compare FRR `import vrf` semantics with zebra-rs and define the architecture.
- [x] Probe Linux cross-VRF forwarding for IPv4 and IPv6 connected routes.
- [x] Investigate firewall-local delivery and VXLAN forwarding dependencies.
- [x] Reproduce stale forwarding and main-table fallback after VRF deletion.
- [x] Prototype Type-5 re-advertisement and document loop prevention requirements.

The [FRR experiment](bgp-local-vrf-import-plan.md#fabric-acceptance)
showed that leaf B accepted both defaults. Leaf A saw its own ASN in the
AS_PATH and rejected them. Acceptance by both leaves remains open in Phase 5E.

## Phase 2 — Configuration and policy

- [x] Support multiple `import-vrf` sources per IPv4 and IPv6 family.
- [x] Allow reciprocal bindings and sources configured before creation. Reject self-import.
- [x] Match `source-vrf` using local metadata, including in called policies.
- [x] Filter by prefix sets, exclude exact host routes and add `NO_EXPORT` while preserving existing communities.
- [x] Handle missing policies and unresolved sets. Document the unfiltered binding behavior.
- [x] Provide a dual-stack configuration example and policy tests.

## Phase 3 — Local VRF route distribution

- [x] Subscribe by source and family, deliver an initial snapshot and follow replacements and withdrawals.
- [x] Select publications independently of the source VRF's installed winner.
- [x] Keep candidates from multiple sources, VPN RDs and EVPN RDs independent for the same prefix.
- [x] Publish eligible connected, originated, CE and remote fabric paths.
- [x] Track source generations, revisions, transport changes and endpoint lifetimes.
- [x] Replay the original paths after policy, binding and referenced-set changes.
- [x] Limit distribution to one local hop. Test reciprocal imports and three-VRF cycles.
- [x] Show source, candidate ranking and forwarding status in text and JSON.
- [x] Add [local import BDD scenarios](../../bdd/tests/features/bgp_vrf_local_import.feature).

## Phase 4 — Forwarding and Type-5 origination

### 4A — Type-5 export logic (complete)

- [x] Require a selected, reachable and installed import before Type-5 advertisement.
- [x] Apply the destination family advertise flag and EVPN export policy.
- [x] Strip source RTs, SID, encapsulation and router MAC. Use the destination RD, RTs, VNI, VTEP and router MAC.
- [x] Preserve applicable BGP attributes and enforce `NO_EXPORT` during live updates and replay.
- [x] Keep the local copy out of VPN export. Preserve eligible independent VPN and EVPN paths.
- [x] Fall back to an eligible alternative if VXLAN is unavailable or policy denies the leak. Recover on device return.
- [x] Preserve the source domain in D-PATH and prevent iBGP fabric loops.
- [x] Reconcile best-path changes, withdrawals, policy replay and stale ordinary BGP entries.
- [x] Address all 11 findings from the [first review](https://github.com/zebra-rs/zebra-rs/pull/3031#issuecomment-8304243089) and [second review](https://github.com/zebra-rs/zebra-rs/pull/3031#issuecomment-8305290899).

**Until activation.** 4B–4E and the installation results land without
changing production behavior: every import stays `forwarding pending` until
4F. Test each of them with unit tests and, for kernel state, with the
[forwarding probe](../../tests/local-vrf-import/README.md) or a test-only
switch. End-to-end BDD follows in 5B.

### Prerequisite — One RD for each VRF

The Type-5 and VPN routes a VRF originates are kept by RD and prefix, without
the VRF. Two VRFs with the same RD overwrite each other's route, and when one
withdraws it, the other's goes too. A leak makes that likely, because source
and destination then advertise the same prefix.

**Decision (2027-01-02).** Reject duplicate RDs. Ownership tracking for a
shared RD is not planned.

- [x] Refuse a commit that gives two BGP VRFs the same RD. Name both VRFs in the error.
- [x] Compare RDs by value. The schema accepts one spelling for each.
- [x] Check the resulting configuration, so that one commit can swap or move RDs.
- [x] Only log a warning for a startup configuration, as for other checks of this kind.
- [ ] Keep local imports pending for the VRFs of such a startup configuration, once 4F can install them.
- [ ] Add an upgrade note: a router with a shared RD still starts, but refuses commits until each VRF has its own.

No BDD configuration in the repository uses one RD for two VRFs of a router.

### 4B — Cross-VRF forwarding infrastructure

- [ ] Represent the published candidate's forwarding action using source instance, table, family, prefix, candidate identity and revision.
- [ ] Resolve the published candidate independently of the source table's winner. Never recurse through a local import.
- [ ] Support IPv4 and IPv6, including connected routes owned by the RIB.
- [ ] Resolve CE next hops and redistributed static routes in the source VRF. A publication carries resolved transport only for VPN and EVPN imports. `LocalPath::transport` is empty for every other path.
- [ ] Suppress unresolved paths and BGP-only networks with no underlying forwarding action.
- [ ] Track source interface, VRF device and table lifetimes. Invalidate dependent copies on deletion.
- [ ] Define ownership and ordering of imported FIB entries. Report unsupported forwarding backends.

**Installation constraint.** When a local import wins, `fib_install_v4` and
`fib_install_v6` delete the previous ordinary BGP entry. Ensure that repeated
reconciliation cannot delete the imported action. Consider a distinct route
type or explicit ordering with the cleanup. See the [implementation notes](https://github.com/zebra-rs/zebra-rs/pull/3031#issuecomment-8307033761).

| Primary file | Responsibility |
| --- | --- |
| [bgp/vrf/local.rs](../../zebra-rs/src/bgp/vrf/local.rs) | Publication and candidate lifecycle |
| [bgp/route.rs](../../zebra-rs/src/bgp/route.rs) | BGP forwarding integration |
| [rib/entry.rs](../../zebra-rs/src/rib/entry.rs) | Forwarding representation |
| [rib/resolve.rs](../../zebra-rs/src/rib/resolve.rs) | Next-hop resolution |
| [fib/netlink/handle.rs](../../zebra-rs/src/fib/netlink/handle.rs) | Linux kernel programming |

### 4C — Connected forwarding and local delivery

- [ ] Copy source interface output for attached hosts.
- [ ] Identify firewall-owned addresses inside selected connected prefixes.
- [ ] Install forwarding-only /32 and /128 exceptions through the owning VRF device, even when policy denies the exact host route.
- [ ] Keep exceptions out of BGP and EVPN. Respect independent destination routes.
- [ ] Reconcile address changes, covering-route replacement and withdrawal.
- [ ] Remove exceptions before the owning VRF loses local delivery to prevent recursive lookup.

### 4D — VXLAN forwarding

- [ ] Resolve remote Type-5 forwarding actions using the source VTEP, gateway, bridge, VNI and router MAC.
- [ ] Share adjacency ownership and track next-hop and transport revisions.
- [ ] Update all dependent routes on VTEP replacement or loss of reachability.
- [ ] Handle VXLAN device removal and recreation.
- [ ] Preserve resolved multipath forwarding where supported.

### 4E — Fallback protection

This phase does not depend on 4B.

Every VRF table zebra-rs manages ends in an unreachable default, for IPv4
and IPv6 (`vrf_unreachable_default`).

- [x] Add the IPv6 guard and leave SRv6 working. The outer lookup of an encapsulated packet starts in the VRF table and has to reach the main table: each SID of the table's SRv6 routes gets a `throw` route there (`fib/netlink/sid_throw.rs`), unless the VRF has the way to it itself. So does each one the main table's SRv6 routes (TI-LFA repairs, Mirror SIDs) and this router's Binding SIDs send to, because every further encapsulation is looked up from the VRF table again. Copied SID routes do not follow the underlay, and a rule by source address can be spoofed: see the [comparison](../../tests/local-vrf-import/ipv6-guard.sh).
- [x] Keep the guard across source withdrawal and deletion of the source VRF device. It belongs to the destination table and goes with that VRF only.
- [x] Decide what to do for VRF devices owned by another program (`--feature sonic`), which get no guard: imports stay pending there.
- [ ] Enforce that decision when imports are activated (4F).
- [ ] Drop packets from a VRF's interfaces that are addressed to a SID (RFC 8754, section 5.1). Not specific to local imports: the gap is older, and the `throw` routes narrow it to those SIDs. Until then the manual asks operators to filter.

**Both families.**

- [ ] Test with an independent main-table default, overlapping defaults and reciprocal more-specific routes.
- [ ] Verify SRv6 resolution in mixed configurations and explicitly reject unsupported combinations.

### 4F — Installation acknowledgment and activation

**Installation results.** BGP gets installation results only from FPM
(`RibRx::RouteOffload`), and only for the default VRF. The result of a netlink
install stays in the RIB. This part is a PR of its own, before activation.

- [ ] Report the result of an imported entry from the RIB to the destination VRF task, for netlink and FPM.
- [ ] Report separately that an entry lost to another protocol's route in the destination table, such as a static or connected one. It is not installed, and must not be advertised.

**Replacement.** Today each new revision starts pending, including one that
changes only attributes such as the MED. The Type-5 is withdrawn until the new
revision is installed. `replacement_needs_its_own_installation` asserts this
and has to change.

- [ ] Carry the installed state over when the forwarding action is unchanged, and advertise the new attributes at once.
- [ ] Otherwise keep the previous route and advertisement until the new action is confirmed, while the previous action is still usable.
- [ ] Withdraw at once when the source path, its device or its resolution is lost.

**Activation.**

- [ ] Connect FIB results to `LocalCandidate`. Set `installed: true` only on confirmed success.
- [ ] Match acknowledgments to the current source generation, candidate and revision. Ignore late results.
- [ ] Handle programming failures and loss of resolution. Withdraw affected Type-5 advertisements promptly.
- [ ] Restore surviving alternatives and recover automatically when forwarding returns.
- [ ] Expose specific forwarding failure and suppression reasons in CLI and JSON.
- [ ] Replace the "Phase 3 limitation" note in the [policy chapter](../../book/src/ch-05-00-policy.md) in the PR that activates forwarding.

## Phase 5 — Integration testing and interoperability

### 5A — Control-plane regression tests (complete for the current implementation)

- [x] Cover configuration, filtering, initial subscription, policy replay and withdrawal.
- [x] Test reciprocal and chained imports, multiple sources, source recreation and kernel VRF lifetimes.
- [x] Simulate installed candidates in Type-5 export, fallback, iBGP and D-PATH tests.

### 5B — Data-plane BDD

- [ ] Ping attached hosts and firewall addresses across VRFs over IPv4 and IPv6.
- [ ] Verify remote VXLAN forwarding and next-hop replacement.
- [ ] Prefer imports in reciprocal and three-VRF configurations. Verify stable publication and bounded convergence.
- [ ] Test source withdrawal, failover, failed installation, stale acknowledgments and recovery.
- [ ] Change only the MED or a community at the source during a ping. Verify no loss and no Type-5 withdrawal.
- [ ] Remove and recreate VRF and VXLAN devices. Verify no stale entries or main-table fallback.

### 5C — Complete EVPN fabric topology

```text
                 Internet / Exit
                       |
               +-------+-------+
               |               |
             Leaf A          Leaf B
               |               |
               +-------+-------+
                       |
                   Firewall
              +--------+--------+
              |                 |
          vrf104009           vrf54
           Internet           Tenant
              |                 |
         Internet Host      Tenant Host
```

- [ ] Use unnumbered eBGP EVPN sessions, distinct fabric RTs and no VPN neighbors.
- [ ] Verify isolation before enabling bindings. Enable both directions and add a second source to test filtering.
- [ ] Check source and destination BGP RIBs, kernel tables, outbound Type-5 routes and both receiving leaves. Verify exact RDs and RTs.
- [ ] Capture traffic on both VNIs and check firewall counters for tenant traffic and internet-initiated return traffic.
- [ ] Edit prefix sets, toggle `NO_EXPORT`, remove a source, flap one exit and withdraw both defaults.
- [ ] Verify withdrawal and recovery across session refresh, VRF restart and VXLAN device loss without a manual BGP clear.
- [ ] End each feature with explicit daemon and namespace teardown and a clean-environment assertion.

### 5D — Original issue acceptance criteria

Verify every row against the [design outcome](bgp-local-vrf-import-plan.md#outcome).
The tenant is `vrf54` and the internet VRF is `vrf104009`.

| Done | Direction | Prefixes | Expected behavior |
| --- | --- | --- | --- |
| ☐ | Internet → tenant | `0.0.0.0/0`, `::/0` | Match exact defaults and forward through the firewall. |
| ☐ | Both directions | `203.0.113.0/27`, `2001:db8:2f:ff00::/56` and more specifics | Leak permitted public routes and advertise them via the firewall, subject to the exclusions below. |
| ☐ | Internet → tenant | `203.0.113.25/32`, `2001:db8:2f:ff00::8/128` | Exclude exact paths from destination BGP and Type-5. Keep local delivery through the covering prefix. |
| ☐ | Internet → tenant | `203.0.113.26/32`, `2001:db8:2f:ff00::9/128` | Permit neighboring host routes from the same source. |
| ☐ | Tenant → internet | `10.132.32.0/22` and more specifics | Keep locally usable with additive `NO_EXPORT`. Neither eBGP leaf receives the copy. |
| ☐ | Any | Other unmatched sources or prefixes | Deny under the example policies. |

### 5E — SONiC/FRR interoperability and documentation

- [ ] Repeat the acceptance checks on the reporter's SONiC/FRR topology.
- [ ] Verify acceptance on both leaves, including shared leaf ASNs. Preserve normal AS-loop checks and document any required leaf policy.
- [ ] Withdraw the origin and verify no route persists through a fabric loop.
- [ ] Record software versions, ASNs, accepted paths and packet captures.
- [ ] Publish configuration examples and verified limitations in the [EVPN Type-5 chapter](../../book/src/ch-02-06-bgp-evpn-type5.md).
- [ ] Run the [verification commands](bgp-local-vrf-import-plan.md#verification-commands), including workspace tests and staged BDD regressions.
- [ ] Close #3018 once both families pass forwarding, policy, leaf acceptance and withdrawal checks and existing gateway and ordinary VRF tests remain green.

## Proposed PR order

| Order | Work | Depends on |
| --- | --- | --- |
| 1 | Reject duplicate RDs (done) | — |
| 2 | 4E — Fallback protection (guards done, tests with leaks follow 4F) | — |
| 3 | 4B — Forwarding infrastructure | Merged #3031 |
| 4 | 4C — Connected forwarding and local delivery | 4B |
| 5 | 4D — VXLAN forwarding | 4B |
| 6 | 4F — Installation results | 4B |
| 7 | 4F — Replacement and activation | All of the above |
| 8 | 5B — Data-plane BDD | 4F |
| 9 | 5C–5D — Full EVPN fabric acceptance | 5B |
| 10 | 5E — Interoperability and documentation | 5C–5D |

Add focused regression tests with each implementation change. The later BDD
phases exercise the complete forwarding path across the topology.

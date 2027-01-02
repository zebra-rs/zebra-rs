# Local BGP VRF imports and EVPN Type-5 re-advertisement

Proposal for [#3018](https://github.com/zebra-rs/zebra-rs/issues/3018) following
the [source review](https://github.com/zebra-rs/zebra-rs/issues/3018#issuecomment-8280819795).
The baseline is `40142259e`. Phases 1–3 and the Type-5 export logic of
phase 4 are merged. Forwarding is not. See the
[implementation status](bgp-local-vrf-import-status.md) for the remaining work.

## Outcome

A firewall with no VPN peers must learn the exit defaults in the internet
VRF, forward tenant traffic through that VRF, and attract return traffic
through the firewall. Both directions must work over IPv4 and IPv6.
The firewall must stop advertising a path when it loses forwarding.

| Source → destination | Destination import policy | Expected Type-5 at the eBGP leaves |
| --- | --- | --- |
| vrf104009 → vrf54 | Permit 0.0.0.0/0 and ::/0 (exact prefix lengths) | Tenant defaults via the firewall |
| vrf104009 → vrf54 | Deny 203.0.113.25/32 and 2001:db8:2f:ff00::8/128 before permitting the public ranges below | Neither excluded host route from this import |
| vrf104009 → vrf54 | Permit 203.0.113.0/27 and 2001:db8:2f:ff00::/56 and more specifics after the host exclusions | Tenant public routes via the firewall |
| vrf54 → vrf104009 | Permit 203.0.113.0/27 and 2001:db8:2f:ff00::/56 and more specifics | Internet VRF public routes via the firewall |
| vrf54 → vrf104009 | Permit 10.132.32.0/22 and more specifics, add NO_EXPORT | Private routes usable on the firewall, absent on both eBGP leaves in the internet VRF |
| Any other source or prefix | Deny in the example policies | No leaked route |

The host exclusions filter individual routes. A covering route can still
forward traffic to those addresses, including addresses owned by the
firewall. Assert absence of the excluded paths in the destination BGP
RIB and Type-5 advertisements, and presence of permitted neighbors such
as 203.0.113.26/32 and 2001:db8:2f:ff00::9/128 from the same source.
A forwarding-only host route for local delivery may appear in the kernel.

## 1. Prove forwarding and fabric acceptance first

### Phase 1 results

Run the [two probes](../../tests/local-vrf-import/README.md) independently.
The kernel experiment manually installed Type-5 forwarding state. The
control-plane experiment sent real Type-5 updates through the existing
gateway implementation. Neither establishes end-to-end parity with FRR.

#### Linux forwarding

Linux 6.8.0-163-generic on arm64, iproute2 6.1.0. A dual-stack host
attaches to the firewall's tenant VRF. The internet VRF reaches the
remote exit through a bridge on L3VNI 104009. The exit answers on
198.51.100.1 and 2001:db8:2::1 and initiates probes back to the host.
The main table initially contains only the underlay connected route.

Selected routes from the VRF-device experiment, with metrics omitted.

```text
table 54
  10.0.0.0/24 dev lan
  2001:db8:1::/64 dev lan
  default dev vrf104009                 (IPv4 and IPv6)
table 104009
  10.0.0.0/24 dev vrf54
  2001:db8:1::/64 dev vrf54
  default via 192.0.2.2 dev br104 onlink
  default via ::ffff:192.0.2.2 dev br104 onlink
```

The 78 ping checks covered 18 conditions between the host and the exit
in both directions for both families, plus three dual-stack probes from
the exit to the firewall's tenant addresses.
A forward-chain drop stopped
both families. Moving only the source defaults and adjacency to VTEP 192.0.2.3
and router MAC 02:00:00:00:00:03 kept the tenant routes unchanged.
Abridged tcpdump observations from the firewall follow.

```text
lan In          10.0.0.2 > 198.51.100.1 echo request
vrf104009 Out   10.0.0.2 > 198.51.100.1 echo request
wan Out         192.0.2.1 > 192.0.2.3 UDP 4789 VNI 104009
inner Ethernet  02:00:00:00:00:01 > 02:00:00:00:00:03
vrf54 Out       198.51.100.1 > 10.0.0.2 echo reply
```

| Experiment | VRF device | Copy of the resolved action |
| --- | --- | --- |
| Connected return and VXLAN default | Both families forward | Both families forward using LAN output and on-link bridge gateways directly |
| Exit to the firewall’s own 10.0.0.1 and 2001:db8:1::1 | Both reachable | Both fail with only `dev lan`. Adding `10.0.0.1/32 dev vrf54` and `2001:db8:1::1/128 dev vrf54` in table 104009 restores delivery and preserves host connectivity |
| Add a host blackhole only in the source VRF | Both families stop at the second lookup | Both continue via the selected default |
| Remove source defaults, main unusable | Both stop | A stale copy can still reach the exit |
| Firewall drop | Both stop | Both stop |

With the device route still installed, adding usable defaults to main
after source withdrawal restored connectivity. High-metric unreachable
defaults in the source prevented this escape.

Deleting `vrf104009` also removes the tenant's device default. With the
table 54 guards removed, lookups from `lan` switched from `dev vrf104009`
in table 54 to independent main-table defaults on `up2`. With a return
path through this backup link, traffic passed in both directions for
IPv4 and IPv6. Restoring only the unreachable defaults in **table 54**
blocked both families. The [existing guard](../../zebra-rs/src/fib/netlink/handle.rs#L268-L295)
covers IPv4 only. Global IPv6 guards would break current SRv6 resolution.

**Decision for phase 4.** Reference the published candidate's own
resolved action, even when another path wins in the source VRF. A second
lookup can choose a different prefix, including a reciprocal leak,
even when BGP filtered that path. Support connected interface output
and VXLAN gateway, bridge, VNI and RMAC dependencies. Share adjacency
ownership and track revisions so a VTEP change replaces every dependent
route. Invalidate copies on source loss, including device and table
deletion. The stale-copy test makes this a release requirement.
Prevent main-table fall-through in participating destination tables
before advertising. Validate scoped guards with mixed SRv6
configurations or reject unsupported combinations.
Retest overlapping defaults and reciprocal more-specific routes in BDD.

#### Fabric acceptance

The staged debug build originated IPv4 and IPv6 defaults at AS 65020.
FRR 10.4.1 leaf A sent them to zebra-rs AS 65000. Its two VXLAN VRFs used
`gateway-pe`, separate EVPN RTs and a one-way local VPN RT 65535:99,
without VPN peers or D-PATH. The smaller internet VNI 99 keeps this test
independent of the forwarding probe. Tenant VNI 54 used RD 65000:54.

| Observation | RD | AS_PATH | Both defaults |
| --- | --- | --- | --- |
| Received at firewall from leaf A | 65020:99 | 65011 65020 | Selected |
| Firewall to leaf A on wire | 65000:54 | 65000 65011 65020 | Sent, absent from leaf A's EVPN table |
| Firewall to leaf B on wire | 65000:54 | 65000 65011 65020 | Sent, selected by leaf B (65012) |

Leaf B showed next hop 192.0.1.1, RT 65000:54 and router MAC
02:00:00:00:54:01. Leaf A's ASN occurs in the path. Re-advertising
under a new RD does not remove that ASN. Keep normal AS-loop checks
and preserve AS_PATH by default. The two-leaf acceptance requirement
remains open. Before claiming parity, compare the reporter's FRR path
and policies on SONiC with unnumbered sessions, including shared leaf
ASNs. Evaluate any explicit path rewrite together with protection
against fabric returns and an origin-withdrawal test. Local provenance
alone cannot protect a route returning over eBGP.

## 2. Configuration and policy

Proposed example for the tenant side, with the existing EVPN RD, RTs,
VTEP, L3VNI and router MAC configured separately.

```text
set router bgp vrf vrf54 afi-safi ipv4 import-vrf vrf104009
set router bgp vrf vrf54 afi-safi ipv6 import-vrf vrf104009
set router bgp vrf vrf54 afi-safi ipv4 policy import tenant-in
set router bgp vrf vrf54 afi-safi ipv6 policy import tenant-in
set router bgp vrf vrf54 afi-safi evpn advertise-ipv4 true
set router bgp vrf vrf54 afi-safi evpn advertise-ipv6 true
```

Configure the reverse bindings on vrf104009 with a separate policy.
No synthetic local RT, VPN session or `gateway-pe` setting is required.

- Add a repeatable source name under each VRF unicast family in
  `zebra-rs/yang/zebra-bgp-vrf.yang`. Register callbacks in
  `bgp/config.rs` and store sets in `bgp/vrf_config.rs` under
  `zebra-rs/src/`. Reject self-import. Allow reciprocal configuration.
  A missing source stays inactive until its instance appears.
- Require a distinct RD for each BGP VRF. The VPN and EVPN tables hold a
  VRF's exports by RD and prefix, so two VRFs with one RD replace and
  withdraw each other's routes. A leak makes that likely, because source
  and destination advertise the same prefix. A commit with a duplicate
  is refused ([#3043](https://github.com/zebra-rs/zebra-rs/pull/3043)).
  A startup configuration with one is loaded with a warning.
- Add `match source-vrf` in `zebra-rs/yang/config.yang` and the policy
  evaluator. Pass the source name as local metadata through
  `bgp/vrf/policy.rs`. It must never be inferred from an RT or accepted
  from a peer. Without that metadata the match fails. Combine it with
  prefix sets using the existing match and ordered action rules.
- Apply the destination's family import policy once to a fresh copy of
  the published path. An unbound policy permits configured sources. A
  referenced but missing policy denies. Preserve existing behavior for
  other imports sharing that binding. Re-evaluate on policy, binding
  and referenced set changes, including previously denied routes.
- Document that enabling an unfiltered binding imports all published
  paths. Show a single commit with both bindings and filters, separate
  prefix sets for host denials, additive NO_EXPORT and a final deny.

## 3. Select publications independently of local imports

Use the global BGP instance to track subscribers by source and family.
Use the existing VRF task channels in `bgp/vrf/msg.rs` and `bgp/inst.rs`.
Keep this path independent of the RD-keyed VPN table.

1. For each prefix, run normal BGP best-path selection over eligible
   source candidates only. Include reachable originated, redistributed,
   CE and remote fabric paths. Exclude explicit local imports and sibling
   RT leaks before ranking. Retain provenance so a remote fabric path
   remains eligible even though it too is marked `vrf_imported`.
   Publish one path on subscription and retain its resolved multipath
   forwarding where supported. Use the same selection for live updates.
   Recompute on candidate changes, including loss of reachability or a
   transport change while the installed winner stays the same.
2. Carry source instance identity, family, prefix, revision, original
   attributes and a forwarding reference. Serialize snapshot and live
   updates through the source task. Reject stale generations after
   deletion, restart or resubscription. Purge old candidates when
   either endpoint or a binding disappears.
3. Give each source its own destination candidate. Replace the two-way
   VPN/EVPN low-bit assumption in `import_id_of` and `import_source_of`
   or reserve a disjoint local ID range with a typed lookup. Audit
   withdrawal, display, policy replay and transport lookup together.
   Keep equal prefixes from different sources, VPN RDs and EVPN RDs
   independent. Use normal destination best-path selection and treat
   local imports as imported candidates.
4. Limit distribution to one local hop. Keep publishing the best
   eligible candidate when a local import wins the source VRF's own
   selection. Replace the publication when its eligible path changes
   and withdraw only when no eligible path remains. Suppress duplicate
   updates. Withdrawing on an import win would make a ring of three
   VRFs unstable when each prefers the import over its own path. Each
   VRF would publish exactly when its source does not, a condition
   that cannot hold at all three nodes.
   Reject recursive forwarding dependencies. Preserve normal BGP AS-loop
   protection on return from the fabric. Local metadata alone cannot
   detect a path that traversed a peer.
5. Keep one source snapshot per active source/family for replay, or
   request a fresh snapshot on policy edits. Avoid scanning all VRFs
   per update. Expose source, selected status, forwarding readiness and
   suppression reason in VRF show output and JSON.

## 4. Install forwarding and originate Type-5

- Implement the forwarding reference proven in step 1 across
  `bgp/route.rs`, `rib/entry.rs`, `rib/resolve.rs` and
  `fib/netlink/handle.rs`. Track source table and device lifetime.
  Resolve the published candidate independently of the source table's
  installed winner. Key the forwarding reference by source instance,
  prefix, candidate identity and revision. Never substitute a same-prefix
  winner or resolve through another local import. If the candidate lacks
  an independent usable action, suppress installation and advertisement.
  A BGP-only network with no underlying route must not attract traffic. Handle
  connected routes owned by the RIB independently of BGP installation.
- For imported connected prefixes, distinguish attached hosts from
  addresses owned by the firewall. Copy interface output for attached
  hosts. For every address owned by the source VRF inside the selected
  connected prefix, install a forwarding-only /32 or /128 through the
  owning VRF device for local delivery. Derive this exception from the
  covering route and address ownership even if policy denies the exact
  host route. Never create a BGP candidate or Type-5 route for the
  exception. Respect independent destination routes. Reconcile exceptions
  on address changes and covering-route replacement or withdrawal.
  Remove the exception before the owning VRF loses local delivery so
  its lookup cannot recurse through a covering route.
- Establish scoped fallback protection in the importing table for each
  participating family before activating the leak. Keep it in place
  across source withdrawal and device deletion. Test with an independent
  main-table default and verify SRv6 reachability where supported.
- Tie destination installation results to the candidate revision.
  Suppress advertisement until the selected leak has usable forwarding
  and installation succeeds. Ignore late acknowledgments. On failure,
  loss of resolution or withdrawal, reconcile the route and advertisement
  with the surviving winner. Never fall back to self or the main table.
  Explicitly report unsupported forwarding backends.
- Keep local imports pending in VRFs that share an RD. Only a startup
  configuration can still contain them. Their Type-5 routes would replace
  each other. Resume when a commit gives each VRF its own RD.
- In `vrf_exports`, handle a selected local import separately. Allow
  only Type-5 export of that copy, gated by the family advertise flag,
  usable VXLAN device, RD, VTEP, L3VNI, router MAC and EVPN export
  policy. Preserve ordinary VPN export of independent own candidates.
  Reuse `export_vrf_type5` and `originate_vrf_type5` with a strict
  missing-device withdrawal for local imports.
- Strip source RTs, SID, encapsulation and router MAC from the outgoing
  copy. Attach destination RTs and forwarding attributes. Preserve
  applicable BGP attributes including additive NO_EXPORT. Exercise
  `route_update_evpn` for live updates and replay. Withdraw a previously
  advertised route when a policy edit adds NO_EXPORT.
- Leave ordinary VPN/EVPN imports, gateway direction and D-PATH checks
  unchanged. Test mixed configurations so a local candidate cannot
  bypass filtering or enter the VPN table through another export mode.

## 5. Test plan

Add Rust tests under the corresponding `tests/` directories. Run each
group with its implementation change.

| Area | Cases and assertions |
| --- | --- |
| Config and policy | Round-trip multiple sources, self rejection, duplicate RD refused at commit and loaded at startup, missing source, family isolation, same prefix from allowed and denied sources, exact defaults, host exclusions, additive community preservation, missing policy and live set edits |
| Distribution | Both startup orders, late subscription, snapshot racing withdrawal, duplicate update, one remote route (same RD) through distinct sources, two sources with failover, source deletion and recreation, no stale replay |
| Selection and loops | Connected, CE and remote Type-5 winners, stable publications under preferred imports, reciprocal and three-node cycles, duplicate RT and explicit imports, final origin loss leaves no copies |
| Forwarding | IPv4 and IPv6 attached hosts and firewall addresses, address changes, VXLAN paths, unresolved source, failed install, stale acknowledgment, next-hop replacement, device removal and recovery, no wrong-table fallback |
| Export | Destination RD, RTs, VNI, VTEP and MAC, no source forwarding attributes, no VPN copy, per-family disable, export deny, missing device, NO_EXPORT to eBGP versus iBGP, initial dump and refresh |

### Publication and local delivery regressions

- Give A, B and C independent paths to the same prefix. A imports B,
  B imports C and C imports A. Raise local preference on every import
  above the VRF's own path. Repeat with A and B importing each other.
  Exercise crossed updates and staggered startup. With usable forwarding,
  each VRF must select its import and still publish its own path. Drain
  the queues within a bounded number of events and assert no further
  publication, FIB or Type-5 changes. Change A's own next hop, then
  withdraw A's own path while its import still wins. Only subscribers
  to A should receive the replacement and withdrawal. Check that the
  subscriber uses A's original forwarding action, then its replacement,
  and falls back to its own path after withdrawal.
- Assign 203.0.113.25 and 2001:db8:2f:ff00::8 to the internet VRF.
  Permit the connected /27 and /56 and deny the exact /32 and /128.
  From the tenant, ping both firewall addresses and adjacent hosts.
  Verify local delivery through the forwarding exceptions and absence
  of the denied host paths from destination BGP and outbound Type-5.
  Remove and restore the addresses, then withdraw the covering routes.
  Check exception removal and recreation without stale host routes.

### Namespace and interoperability tests

Add `bdd/tests/features/bgp_vrf_local_import.feature` with a matching
tag and Makefile target. Use the existing gateway and VRF policy features
for setup patterns. Split into separate features if needed. Each feature
must end with `Scenario: Teardown topology`, stop every daemon, delete
all namespaces and assert that the test environment is clean.

1. Start two leaves, the firewall, an exit and tenant and internet hosts.
   Use unnumbered eBGP EVPN, distinct fabric RTs and no VPN neighbors.
   Establish the baseline with no bindings. Verify isolation.
2. Enable both directions and check every row in the outcome table in
   the source and destination BGP RIBs, kernel tables, outbound EVPN
   RIB and both receiving leaves. Use a second source with the same
   prefix to prove source filtering. Check exact RD and RT to distinguish
   the original fabric route from the firewall's advertisement.
3. Send IPv4 and IPv6 traffic from the tenant through the default and
   initiate return traffic from the internet to the public prefixes.
   Verify firewall counters and captures on both VNIs. Check the private
   route locally and its absence at each eBGP receiver.
4. Change a prefix set, toggle NO_EXPORT, remove one source, flap one
   exit path, then withdraw both exit defaults. Check failover followed
   by removal from both families and leaves. Refresh sessions and verify
   no resurrection. Restore the exit, restart a VRF and remove the VXLAN
   device. Verify withdrawal and recovery without a manual BGP clear.
5. Repeat the acceptance checks on the offered SONiC/FRR lab topology.
   Record versions, ASNs, accepted paths and packet traces. Track any
   required leaf policy explicitly.

### Verification commands

After Rust changes and registration of the new BDD target, run from
the repository root on a Linux runner with non-interactive sudo for BDD.

```sh
cargo fmt --all
cargo test -p zebra-rs
cargo test --workspace --exclude bdd
make -C bdd bgp_vrf_local_import
make -C bdd stage && (cd bdd && cargo test --test cucumber -- --concurrency=1 --tags "@bgp_vrf_policy or @bgp_vrf_import_no_reexport or @bgp_vrf_rt_change or @bgp_vrf_rt_change_v6 or @bgp_vrf_gateway_pe or @bgp_vrf_gateway_d_path or @bgp_vrf_gateway_rr or @bgp_vrf_hybrid_rr or @bgp_vrf_hybrid_type5 or @bgp_vrf_hybrid_both_tables or @bgp_vrf_evpn_type5")
```

Use the staged toolchain. Publish the example and verified limitations in
`book/src/ch-02-06-bgp-evpn-type5.md`. Close the issue once both families
pass forwarding, policy, leaf acceptance and withdrawal checks and the
existing gateway and ordinary VRF tests remain green.

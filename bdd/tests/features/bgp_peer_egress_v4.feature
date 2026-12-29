@serial
@bgp_peer_egress_v4
Feature: BGP IPv4-unicast read paths at N>1 (show / session-up sync read the empty main shard)

  Regression test for a correctness gap in BGP RIB sharding. At
  ZEBRA_BGP_SHARDS>1, plain IPv4-unicast routes are dispatched to the
  worker-shard pool (RouteBatchV4) and live ONLY in the pool shards; the
  reduce (`route_apply_bestpath_v4_batch`) used to do FIB-install +
  advertise but never mirror the best-path back into the synchronous
  `bgp.shard`, so every read path that consults `bgp.shard.v4` was empty
  at N>1:

    * `show bgp ipv4` — the operator can't see the v4 Loc-RIB;
    * `route_sync_ipv4` — a peer that establishes AFTER routes exist gets
      only the End-of-RIB marker (no routes).

  Forwarding itself is unaffected: the event-driven advertise runs off the
  best-path delta, not `bgp.shard`. This is IPv4-unicast-specific (the only
  pooled family); v6 / VPNv4 / VPNv6 / labeled-unicast are sync-ingested,
  so their `bgp.shard` tables stay populated and read correctly at N>1.

  z2 is the sharded device under test (4 shards) and the transit between
  z1 (origin) and two downstream peers:
    * z3 establishes BEFORE the routes exist → learns them via the
      EVENT-DRIVEN advertise (off the delta) — the positive control, PASSES.
    * z4 establishes AFTER the routes exist → can only learn them via z2's
      session-up `route_sync_ipv4` — the path that was broken at N>1.

  FIXED by the read-replica mirror: the pool reduce
  (`route_apply_bestpath_v4_batch` → `BgpShard::mirror_v4`) now keeps the
  main shard's `bgp.shard.v4` in step with the pool-owned table, so both
  read paths — `route_sync_ipv4` (for the late peer z4) and `show bgp
  ipv4` (z2's own RIB) — see the routes at N>1. This feature now guards
  against regressing that. (The sync build still runs serially on the
  main task; parallelizing its egress is a separate optimization, see
  docs/design/bgp-rib-sharding-plan.md §B.4.)

  A THIRD read path — `show bgp neighbor <peer> received-routes` (the
  peer's Adj-RIB-In) — is NOT covered by the Loc-RIB mirror: the
  authoritative adj_in lives in the pool shards, so at N>1 this read
  scatter-gathers it from every shard (A2 ⑤, `ShardMsg::DumpAdjInV4`). The
  received-routes scenario below guards that.

  A FOURTH — `show bgp ipv4 summary`'s per-neighbor PfxRcd/Snt — reads BOTH
  off-main owners: PfxRcd from the pool shards' Adj-RIB-In (N>1), PfxSnt
  from the PET's Adj-RIB-Out (peer-task). The synchronous row read finds
  both main-side copies empty, so it gathers the COUNTS (count-only
  messages — no prefixes/attributes) before rendering. The summary scenario
  below guards that.

  Test Topology:
  ```
                         ┌── z3 (AS65003)  early peer  → event-driven (control)
  z1 (AS65001) ── z2 (AS65002, 4 shards) ──┤
   10.0.0.1/24    10.0.0.2/24              └── z4 (AS65004)  late peer   → sync (bug)
   origin         sharded transit
  ```
  All four on bridge br0. z1 originates 10.10.10.0/24 + 10.10.11.0/24.

  Scenario: z1, the sharded z2, and the early peer z3 come up (no routes yet)
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "10.0.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "10.0.0.2/24" on bridge "br0"
    And I create namespace "z3" with IP "10.0.0.3/24" on bridge "br0"
    And I create namespace "z4" with IP "10.0.0.4/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2" with 4 shards and peer task
    And I start zebra-rs in namespace "z3"
    And I apply config "z1-base.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    And I wait 10 seconds for BGP to operate
    Then BGP session in "z2" to "10.0.0.1" should be "Established"
    And BGP session in "z2" to "10.0.0.3" should be "Established"

  Scenario: control — z1 originates while z3 is up; the event-driven advertise reaches z3
    Given the test topology exists
    # z3 was Established before the routes existed, so it learns them via
    # the event-driven advertise (which runs off the best-path delta, not
    # bgp.shard). This MUST pass at N>1 — it proves the sharded z2 ingests
    # and forwards correctly, so the z4 failure below is the read path, not
    # ingest/forwarding.
    When I apply config "z1-routes.yaml" to namespace "z1"
    And I wait 10 seconds for BGP to operate
    Then show command "show bgp ipv4" in namespace "z3" should contain "10.10.10.0/24"
    And show command "show bgp ipv4" in namespace "z3" should contain "10.10.11.0/24"

  Scenario: the late peer z4 gets the routes on sync, and z2 can show its own RIB
    Given the test topology exists
    # z4's daemon starts now — AFTER z2 already holds z1's routes — so z4 can
    # obtain them only via z2's `route_sync_ipv4` initial dump. And z2's own
    # `show bgp ipv4` reads the same `bgp.shard.v4`. Both read the main shard,
    # which the pool reduce now mirrors, so both see the routes at N>1 (these
    # FAILED before the read-replica mirror).
    When I start zebra-rs in namespace "z4"
    And I apply config "z4.yaml" to namespace "z4"
    And I wait 15 seconds for BGP to operate
    Then BGP session in "z2" to "10.0.0.4" should be "Established"
    And show command "show bgp ipv4" in namespace "z4" should contain "10.10.10.0/24"
    And show command "show bgp ipv4" in namespace "z4" should contain "10.10.11.0/24"
    And show command "show bgp ipv4" in namespace "z2" should contain "10.10.10.0/24"
    And show command "show bgp ipv4" in namespace "z2" should contain "10.10.11.0/24"

  Scenario: z2's received-routes from z1 are gathered from the pool shards (N>1 Adj-RIB-In)
    Given the test topology exists
    # The v4-unicast Adj-RIB-In lives ONLY in the pool shards at N>1 (the
    # mirror replicates the Loc-RIB, not adj_in), so `show bgp neighbor
    # <z1> received-routes` must scatter-gather it from every shard (A2 ⑤,
    # ShardMsg::DumpAdjInV4). Before the gather this read hit the empty
    # main-side adj_in copy and showed nothing — a silent N>1 gap, untested
    # until now. Both prefixes present ⇒ the merge across shards is complete
    # (.10 and .11 hash to possibly-different shards).
    Then show command "show bgp neighbor 10.0.0.1 received-routes" in namespace "z2" should contain "10.10.10.0/24"
    And show command "show bgp neighbor 10.0.0.1 received-routes" in namespace "z2" should contain "10.10.11.0/24"

  Scenario: a neighbor that asks for its routes again gets them (ROUTE-REFRESH)
    Given the test topology exists
    # z3 denies every route inbound, and then takes the policy off. It did
    # not keep what it denied, so it asks z2 for the routes. They did not
    # change on z2, and the egress task does not send what it sent already:
    # it has to be told to.
    When I apply config "z3-deny.yaml" to namespace "z3"
    Then show command "show bgp ipv4" in namespace "z3" should eventually not contain "10.10.10.0/24"
    When I apply config "z3.yaml" to namespace "z3"
    Then show command "show bgp ipv4" in namespace "z3" should eventually contain "10.10.10.0/24"
    And show command "show bgp ipv4" in namespace "z3" should eventually contain "10.10.11.0/24"

  Scenario: z2's `show bgp ipv4 summary` per-neighbor counts come from the off-main owners
    Given the test topology exists
    # The FOURTH N>1 read path: the summary's PfxRcd/Snt column. At N>1 +
    # peer-task both counts live off the main task — PfxRcd in the pool
    # shards' Adj-RIB-In, PfxSnt in the PET's Adj-RIB-Out — so the row's
    # main-side reads come back empty and every neighbor printed "0/0".
    # The count-gather fixes it: z2 received z1's two routes (PfxRcd 2) and
    # advertised both to z3 and z4 (PfxSnt 2), never back to their source z1
    # (split-horizon, PfxSnt 0). So z1's row is "2/0" (proves the shard
    # PfxRcd gather) and z3's / z4's are "0/2" (proves the PET PfxSnt query).
    # The slash makes each substring specific to the PfxRcd/Snt column, and
    # under the bug every row is "0/0", so neither appears.
    Then show command "show bgp ipv4 summary" in namespace "z2" should contain "2/0"
    And show command "show bgp ipv4 summary" in namespace "z2" should contain "0/2"

  Scenario: z1 withdraws one route; the sharded reduce removes it from z2's mirror
    Given the test topology exists
    # z1 re-originates only 10.10.11.0/24 (dropping .10). At N=4, z2's pool
    # ingests the withdraw and the reduce's mirror must DROP .10 from
    # bgp.shard.v4 — exercising mirror_v4's remove (`replaced`) path — so
    # `show bgp ipv4` (which reads the cands mirror) no longer lists it. .11
    # staying is the positive control, so the negative assertion isn't
    # vacuous. z4 losing .10 confirms the withdraw also propagates downstream.
    When I apply config "z1-withdraw.yaml" to namespace "z1"
    And I wait 10 seconds for BGP to operate
    Then show command "show bgp ipv4" in namespace "z2" should not contain "10.10.10.0/24"
    And show command "show bgp ipv4" in namespace "z2" should contain "10.10.11.0/24"
    And show command "show bgp ipv4" in namespace "z4" should not contain "10.10.10.0/24"
    And show command "show bgp ipv4" in namespace "z4" should contain "10.10.11.0/24"

  Scenario: z1's session drops; the sharded peer-down sweep clears z2's mirror
    Given the test topology exists
    # z2 still holds .11 (positive control). Stop z1 — z2's route_clean sweeps
    # z1's v4 slice on the pool, and the reduce's mirror must drop .11 from
    # bgp.shard.v4 (the peer-down remove path) so `show` no longer lists it.
    Then show command "show bgp ipv4" in namespace "z2" should contain "10.10.11.0/24"
    When I stop zebra-rs in namespace "z1"
    And I wait 20 seconds for BGP to operate
    Then BGP session in "z2" to "10.0.0.1" should not be "Established"
    And show command "show bgp ipv4" in namespace "z2" should not contain "10.10.11.0/24"
    And show command "show bgp ipv4" in namespace "z4" should not contain "10.10.11.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I stop zebra-rs in namespace "z4"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete namespace "z4"
    And I delete bridge "br0"
    Then the test environment should be clean

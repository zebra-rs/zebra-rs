@serial
@bgp_bmp_adj_rib_out_group_task
Feature: BGP Monitoring Protocol — the Adj-RIBs-Out with the per-group egress task
  As a network operator
  I want what each neighbor is sent reported with the per-group egress task,
  so that the station sees each neighbor's own Adj-RIB-Out, not its group's.

  Started with ZEBRA_BGP_EGRESS_GROUP_TASK=1, z1 keeps what the neighbors
  of one update group are sent of IPv4 unicast in one table, in a task of
  the group's. Each member is sent every route of it but the ones it is
  the source of: split horizon is applied when a route goes out, and is
  not in the table. The task tells the BGP task, member by member, what
  changes, answers the initial dump and counts: `afi-safi ipv4
  adj-rib-out-post` reports each neighbor's own Adj-RIB-Out.

  z2 and z3 are in one group. Each originates a route; z1 originates one
  too. z2 is sent z1's and z3's, z3 is sent z1's and z2's. A route both
  originate moves from one to the other when the first withdraws it: it
  then leaves the second's Adj-RIB-Out and enters the first's.

  The station is tests/scripts/bmp_collector.py on h1, as in the
  feature @bgp_bmp_adj_rib_out.

  Test Topology:
  ```
  ┌────────────────────────────────────────────────────────────────┐
  │                              br0                               │
  └──────┬─────────────────┬─────────────────┬─────────────────┬───┘
    ┌────┴────┐       ┌────┴────┐       ┌────┴────┐       ┌────┴────┐
    │   z2    │       │   z1    │       │   z3    │       │   h1    │
    │ AS65002 │◀eBGP─▶│  (DUT)  │◀eBGP─▶│ AS65003 │       │ station │
    │ .50.2/24│       │ AS65001 │       │ .50.4/24│       │ .50.3/24│
    └─────────┘       │ .50.1/24│       └─────────┘       └────▲────┘
                      └────┬────┘                              │
                           └────────── BMP, TCP 5000 ──────────┘
  ```

  Scenario: Each member of the group is reported what it is sent
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.50.4/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I start zebra-rs in namespace "z1" with egress group task
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And BGP session in "z1" to "192.168.50.4" should eventually be "Established"
    And the zebra-rs log in namespace "z1" should contain "BGP egress group task: spawned"
    And show command "show bgp ipv4" in namespace "z2" should eventually contain "10.3.1.0/24"
    And show command "show bgp ipv4" in namespace "z3" should eventually contain "10.2.1.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.4 peer_type=0 as=65003 bgp_id=3.3.3.3"
    # The dump: each member's table, without its own route.
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=2 eor=ipv4 prefixes=10.1.1.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out routes=2 eor=ipv4 prefixes=10.1.1.0/24,10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out route=10.3.1.0/24 as_path=65001_65003 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out route=10.2.1.0/24 as_path=65001_65002 next_hop=192.168.50.1"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should contain "10.3.1.0/24"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 4 routes"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should not contain "bgp_id=2.2.2.2 time=zero view=out announce=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should not contain "bgp_id=3.3.3.3 time=zero view=out announce=10.3.1.0/24"
    # Each report counts what that member is sent.
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set stats=9 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=2 adj_rib_out_post_1/1=2"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.4 peer_type=0 as=65003 bgp_id=3.3.3.3 time=set stats=9 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=2 adj_rib_out_post_1/1=2"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should not contain "type=error"

  Scenario: A route a member withdraws leaves the others' Adj-RIBs-Out
    Given the test topology exists
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.1.0/24" in namespace "z2"
    Then show command "show bgp ipv4" in namespace "z3" should eventually not contain "10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should eventually contain "bgp_id=3.3.3.3 time=set view=out withdraw=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out routes=1 eor=ipv4 prefixes=10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.4 peer_type=0 as=65003 bgp_id=3.3.3.3 time=set stats=9 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=1 adj_rib_out_post_1/1=1"
    # z2 never held it: nothing is said to it.
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should not contain "bgp_id=2.2.2.2 time=set view=out withdraw=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=2 eor=ipv4 prefixes=10.1.1.0/24,10.3.1.0/24"

  Scenario: A route that moves from one member to another changes both
    Given the test topology exists
    # Both originate it; which of them z1 selects, the other is sent it.
    When I apply command "set router bgp afi-safi ipv4 network 10.5.1.0/24" in namespace "z2"
    And I apply command "set router bgp afi-safi ipv4 network 10.5.1.0/24" in namespace "z3"
    Then show command "show bgp ipv4" in namespace "z1" should eventually contain "10.5.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should eventually contain "view=out announce=10.5.1.0/24"
    # z2 withdraws it: z1's path is z3's now. z2 is sent it, z3 not.
    When I apply command "delete router bgp afi-safi ipv4 network 10.5.1.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=3 eor=ipv4 prefixes=10.1.1.0/24,10.3.1.0/24,10.5.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out route=10.5.1.0/24 as_path=65001_65003 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out routes=1 eor=ipv4 prefixes=10.1.1.0/24"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should eventually contain "10.5.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set stats=9 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=0 adj_rib_in_1/1=0 tw_updates=0 tw_prefixes=0 adj_rib_out_post=3 adj_rib_out_post_1/1=3"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.4 peer_type=0 as=65003 bgp_id=3.3.3.3 time=set stats=9 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=2 adj_rib_in_1/1=2 tw_updates=0 tw_prefixes=0 adj_rib_out_post=1 adj_rib_out_post_1/1=1"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should not contain "type=error"

  # BMP has no resume: a station that comes back is told everything
  # again, from the dump — each member's table asked of the group's task.
  Scenario: A station that restarts is sent each member's table again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_adj_rib_out_group_task.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/out routes=3 eor=ipv4 prefixes=10.1.1.0/24,10.3.1.0/24,10.5.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_group_task.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.4/out routes=1 eor=ipv4 prefixes=10.1.1.0/24"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 4 routes"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp_adj_rib_out_group_task.log /tmp/bgp_bmp_adj_rib_out_group_task.log.close /tmp/bgp_bmp_adj_rib_out_group_task.log.rib /tmp/bgp_bmp_adj_rib_out_group_task.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

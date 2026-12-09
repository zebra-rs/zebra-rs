@serial
@bgp_bmp_adj_rib_out_peer_task
Feature: BGP Monitoring Protocol — the Adj-RIBs-Out with the per-peer egress task
  As a network operator
  I want what a neighbor is sent reported whichever egress model runs,
  so that the station sees the same Adj-RIB-Out with the per-peer egress task.

  With `router bgp sharding peer-sharding true` what a neighbor is sent
  of IPv4 unicast is kept by a task of its own, not by the BGP task. That
  task tells the BGP task what changes in it, answers the initial dump,
  and counts it: `afi-safi ipv4 adj-rib-out-post` reports it as it does
  without the task — each route, the End-of-RIB, statistics 15 and 17.
  IPv6 unicast stays with the BGP task and is reported as ever.

  The station is tests/scripts/bmp_collector.py on h1, as in the
  feature @bgp_bmp_adj_rib_out.

  Test Topology:
  ```
  ┌──────────────────────────────────────────────────┐
  │                       br0                        │
  └──────┬──────────────────┬──────────────────┬─────┘
    ┌────┴────┐        ┌────┴────┐        ┌────┴────┐
    │   z2    │        │   z1    │        │   h1    │
    │ AS65002 │◀─eBGP─▶│  (DUT)  │        │ station │
    │ .50.2/24│        │ AS65001 │        │ BMP     │
    └─────────┘        │ .50.1/24│        │ .50.3/24│
                       └────┬────┘        └────▲────┘
                            └─ BMP, TCP 5000 ──┘
  ```

  Scenario: What the per-peer egress task holds is reported
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I execute "ip -6 addr add 2001:db8:50::1/64 dev vz1ns" in namespace "z1"
    And I execute "ip -6 addr add 2001:db8:50::2/64 dev vz2ns" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    # z2 is sent both routes.
    And show command "show bgp ipv4" in namespace "z2" should eventually contain "10.1.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:1::/48"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    # The dump: the IPv4 route the neighbor's task holds, as z2 has it,
    # and the IPv6 one the BGP task holds, each table closed.
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out announce=10.1.1.0/24 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out eor=ipv4"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out announce=2001:db8:1::/48 as_path=65001 next_hop=2001:db8:50::1"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out eor=ipv6"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=2 eor=ipv4,ipv6 prefixes=10.1.1.0/24,2001:db8:1::/48"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should contain "10.1.1.0/24"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-out-post, ipv6 adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 2 routes"
    # The report counts both families (17) and their total (15).
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set stats=11 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=0 adj_rib_in_1/1=0 adj_rib_in_2/1=0 tw_updates=0 tw_prefixes=0 adj_rib_out_post=2 adj_rib_out_post_1/1=1 adj_rib_out_post_2/1=1"
    And show command "show bgp bmp" in namespace "z1" should not contain "not sent"

  Scenario: A route the per-peer egress task is given, and one it withdraws, are told
    Given the test topology exists
    # A change after the dump: z2 is sent a new route of each family.
    When I apply command "set router bgp afi-safi ipv4 network 10.1.2.0/24" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually contain "10.1.2.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out announce=10.1.2.0/24 as_path=65001 next_hop=192.168.50.1"
    When I apply command "set router bgp afi-safi ipv6 network 2001:db8:2::/48" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out announce=2001:db8:2::/48 as_path=65001 next_hop=2001:db8:50::1"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=4 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.1.2.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "adj_rib_out_post=4 adj_rib_out_post_1/1=2 adj_rib_out_post_2/1=2"
    # The task withdraws one.
    When I apply command "delete router bgp afi-safi ipv4 network 10.1.1.0/24" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually not contain "10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out withdraw=10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=3 eor=ipv4,ipv6 prefixes=10.1.2.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "adj_rib_out_post=3 adj_rib_out_post_1/1=1 adj_rib_out_post_2/1=2"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should not contain "type=error"

  # What the neighbor was sent goes with its Peer Down, and so does its
  # task. When the session is back its new task's table is told as it
  # fills: there is no dump to close, so no End-of-RIB.
  Scenario: The neighbor's session comes back, and its task's table is told again
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.2 enabled false" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.2/"
    When I apply command "set router bgp neighbor 192.168.50.2 enabled true" in namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=3 eor=none prefixes=10.1.2.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And command "grep -c view=out.announce=10.1.2.0/24 /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "2"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set stats=11 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=0 adj_rib_in_1/1=0 adj_rib_in_2/1=0 tw_updates=0 tw_prefixes=0 adj_rib_out_post=3 adj_rib_out_post_1/1=1 adj_rib_out_post_2/1=2"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should not contain "type=error"

  # BMP has no resume: a station that comes back is told everything
  # again, from the dump — the IPv4 table asked of the task — and each
  # table is closed again.
  Scenario: A station that restarts is sent the task's table again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_adj_rib_out_peer_task.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=out announce=10.1.2.0/24 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/out routes=3 eor=ipv4,ipv6 prefixes=10.1.2.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 3 routes"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should not contain "type=error"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp_adj_rib_out_peer_task.log /tmp/bgp_bmp_adj_rib_out_peer_task.log.close /tmp/bgp_bmp_adj_rib_out_peer_task.log.rib /tmp/bgp_bmp_adj_rib_out_peer_task.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

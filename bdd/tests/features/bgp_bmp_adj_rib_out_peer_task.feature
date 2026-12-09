@serial
@bgp_bmp_adj_rib_out_peer_task
Feature: BGP Monitoring Protocol — the Adj-RIBs-Out with the per-peer egress task
  As a network operator
  I want the router to say which Adj-RIB-Out it does not report,
  so that an empty table at the station is not read as "nothing is sent".

  With `router bgp sharding peer-sharding true` what a neighbor is sent
  of IPv4 unicast is kept by a task of its own, where BMP does not read
  it yet. `afi-safi ipv4 adj-rib-out-post` then sends nothing — no
  route, no End-of-RIB — `show bgp bmp` says so, and the Statistics
  Report leaves the family out, and with it the total. IPv6 unicast
  stays with the BGP task and is reported as ever.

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

  Scenario: What the per-peer egress task holds is not reported, and said so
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
    # The station is told of the IPv6 one, and that table is closed.
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out announce=2001:db8:1::/48 as_path=65001 next_hop=2001:db8:50::1"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out eor=ipv6"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=1 eor=ipv6 prefixes=2001:db8:1::/48"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-out-post, ipv6 adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 1 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: ipv4 not sent, an egress task holds it"
    # The report counts IPv6 (17). IPv4 is not counted, so there is no
    # total (15): a sum of a part is not sent as one.
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set stats=9 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=0 adj_rib_in_1/1=0 adj_rib_in_2/1=0 tw_updates=0 tw_prefixes=0 adj_rib_out_post_2/1=1"
    # A change after the dump: z2 is sent a new route of each family, the
    # IPv4 one first. The station is told of the IPv6 one alone.
    When I apply command "set router bgp afi-safi ipv4 network 10.1.2.0/24" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually contain "10.1.2.0/24"
    When I apply command "set router bgp afi-safi ipv6 network 2001:db8:2::/48" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out announce=2001:db8:2::/48 as_path=65001 next_hop=2001:db8:50::1"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=2 eor=ipv6 prefixes=2001:db8:1::/48,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should not contain "announce=10.1."
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should not contain "eor=ipv4"
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should not contain "adj_rib_out_post="
    And command "cat /tmp/bgp_bmp_adj_rib_out_peer_task.log" in namespace "h1" should not contain "adj_rib_out_post_1/1"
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

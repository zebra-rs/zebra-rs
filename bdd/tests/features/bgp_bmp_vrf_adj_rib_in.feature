@serial
@bgp_bmp_vrf_adj_rib_in
Feature: BGP Monitoring Protocol — the Adj-RIBs-In of the neighbors of a VRF
  As a network operator
  I want the monitoring station to be told what the neighbors of a VRF
  sent, what inbound policy left of it, and how many routes that is
  (BMP, RFC 7854 §4.6 and §4.8), each under the VRF the neighbor is in.

  A target that is shown the Adj-RIBs-In (`afi-safi ipv4 adj-rib-in-pre`,
  `adj-rib-in-post`) is shown them of every neighbor it is told of: those
  of the default instance, and those of each VRF that says `bmp target
  <target>`. A route of a VRF's neighbor goes with that neighbor's
  per-peer header — peer type 1 and the VRF's route distinguisher, or
  peer type 2 and the VRF's kernel table — so that a station holds the
  routes of two VRFs apart, the same prefix from the same address
  included. `stats-interval` sends a Statistics Report about each of
  them as well.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  keeps the routes it was told per peer in /tmp/bgp_bmp_vrf_adj_rib_in.log.rib
  and the last report of each peer in /tmp/bgp_bmp_vrf_adj_rib_in.log.stats;
  the neighbor of a VRF is named there by its address, `@`, and its
  distinguisher.

  Test Topology:
  ```
   ce1 ────────── pe1 ────────── ce2
   AS 65001     AS 65000       AS 65002
   10.1.0.2    vrf-a | vrf-b   10.1.0.2
                RD   | no RD
             65000:1 | table 2
                     │
                     h1   the station, 192.168.50.3, TCP 5000
  ```
  ce1 announces 10.11.1.0/24, 10.11.2.0/24 and 10.11.3.0/24. pe1's
  inbound policy denies the second and puts AS 65099 in front of the
  path of the third. ce2, at the same address in the other VRF,
  announces 10.11.1.0/24 too, and 10.12.1.0/24. vrf-a has a route of its
  own besides, the connected 10.1.0.0/30, which is no neighbor's.

  # The station starts after the routers have converged, so everything it
  # is told at first comes from the dump.
  Scenario: A session opens with both RIBs of the neighbors of each VRF
    Given a clean test environment
    When I create namespace "ce1"
    And I create namespace "pe1"
    And I create namespace "ce2"
    And I create namespace "h1"
    And I connect namespace "ce1" interface "pe1" to namespace "pe1" interface "ce1"
    And I connect namespace "pe1" interface "ce2" to namespace "ce2" interface "pe1"
    And I connect namespace "pe1" interface "h1" to namespace "h1" interface "pe1"
    And I execute "ip addr add 192.168.50.3/24 dev pe1" in namespace "h1"
    And I execute "ip link set pe1 up" in namespace "h1"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "ce2"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "ce2.yaml" to namespace "ce2"
    And I apply config "pe1.yaml" to namespace "pe1"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And BGP session in "ce2" to "10.1.0.1" should eventually be "Established"
    And command "ip -d link show vrf-b" in namespace "pe1" should eventually contain "vrf table 2"
    # What pe1 holds, as its own commands say it: policy kept
    # 10.11.2.0/24 out of vrf-a's table, where the connected route is.
    And show command "show bgp vrf vrf-a ipv4" in namespace "pe1" should eventually contain "10.11.1.0/24"
    And show command "show bgp vrf vrf-a ipv4" in namespace "pe1" should eventually contain "10.11.3.0/24"
    And show command "show bgp vrf vrf-a ipv4" in namespace "pe1" should eventually contain "10.1.0.0/30"
    And show command "show bgp vrf vrf-a ipv4" in namespace "pe1" should not contain "10.11.2.0/24"
    And show command "show bgp vrf vrf-b ipv4" in namespace "pe1" should eventually contain "10.12.1.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1"
    Then command "head -1 /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002"
    # A route of the dump goes with the per-peer header of the neighbor's
    # Peer Up: the peer type and the distinguisher of its VRF. The route
    # policy denied, as ce1 sent it; the route policy changed, before and
    # after.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=zero rd=0000fde800000001 view=pre announce=10.11.2.0/24 as_path=65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "rd=0000fde800000001 view=pre announce=10.11.3.0/24 as_path=65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "rd=0000fde800000001 view=post announce=10.11.3.0/24 as_path=65099_65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=zero rd=0000000000000002 view=pre announce=10.12.1.0/24 as_path=65002 next_hop=10.1.0.2"
    # Each RIB is closed with its End-of-RIB.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "rd=0000fde800000001 view=pre eor=ipv4"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "rd=0000fde800000001 view=post eor=ipv4"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "rd=0000000000000002 view=pre eor=ipv4"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "rd=0000000000000002 view=post eor=ipv4"
    # What the station holds of ce1: everything it sent, and what policy
    # left of that — and not the connected route of the VRF, which no
    # neighbor sent.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/pre routes=3 eor=ipv4 prefixes=10.11.1.0/24,10.11.2.0/24,10.11.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/post routes=2 eor=ipv4 prefixes=10.11.1.0/24,10.11.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/post route=10.11.3.0/24 as_path=65099_65001 next_hop=10.1.0.2"
    # And of ce2, at the same address: its own two routes, the prefix
    # both announce with ce2's path.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000000000000002/pre routes=2 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000000000000002/post routes=2 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000000000000002/pre route=10.11.1.0/24 as_path=65002 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/pre route=10.11.1.0/24 as_path=65001 next_hop=10.1.0.2"
    # Four tables, all of neighbors of a VRF: the default instance has no
    # neighbor, and nothing is told under peer type 0.
    And command "grep -c routes= /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "4"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should not contain "peer_type=0"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should not contain "10.1.0.0/30"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should not contain "type=error"

  # A new route passes policy as it is: told in both RIBs of the VRF's
  # neighbor, with the time it changed. The other VRF's neighbor is not
  # touched.
  Scenario: A route a neighbor of a VRF announces and withdraws is told as it happens
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.11.4.0/24" in namespace "ce1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001 view=pre announce=10.11.4.0/24 as_path=65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "time=set rd=0000fde800000001 view=post announce=10.11.4.0/24 as_path=65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/pre routes=4 eor=ipv4 prefixes=10.11.1.0/24,10.11.2.0/24,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/post routes=3 eor=ipv4 prefixes=10.11.1.0/24,10.11.3.0/24,10.11.4.0/24"
    # ce1 takes back the prefix both CEs announce: gone from ce1's RIBs,
    # still in ce2's.
    When I apply command "delete router bgp afi-safi ipv4 network 10.11.1.0/24" in namespace "ce1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "time=set rd=0000fde800000001 view=pre withdraw=10.11.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "time=set rd=0000fde800000001 view=post withdraw=10.11.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/pre routes=3 eor=ipv4 prefixes=10.11.2.0/24,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/post routes=2 eor=ipv4 prefixes=10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000000000000002/pre routes=2 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should not contain "rd=0000000000000002 view=pre withdraw="

  # RFC 7854 §4.8. Every second the station is sent a report about each
  # neighbor it was told of, under that neighbor's header: the routes in
  # its Adj-RIB-In are what it sent, whatever policy made of them.
  Scenario: A Statistics Report says how many routes each neighbor of a VRF has sent
    Given the test topology exists
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001 stats=9"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002 stats=9"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.stats" in namespace "h1" should eventually contain "conn=1 report=10.1.0.2@0000fde800000001 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=3 tw_updates=0 tw_prefixes=0"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.stats" in namespace "h1" should eventually contain "conn=1 report=10.1.0.2@0000000000000002 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=2 adj_rib_in_1/1=2 tw_updates=0 tw_prefixes=0"
    When I apply command "set router bgp afi-safi ipv4 network 10.12.2.0/24" in namespace "ce2"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.stats" in namespace "h1" should eventually contain "conn=1 report=10.1.0.2@0000000000000002 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=3 tw_updates=0 tw_prefixes=0"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.stats" in namespace "h1" should eventually contain "conn=1 report=10.1.0.2@0000fde800000001 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=3"
    And show command "show bgp bmp" in namespace "pe1" should contain "Statistics: every 1 seconds, 0 rounds skipped"

  # The routes of a neighbor whose session ends go with its Peer Down
  # (RFC 7854 §4.9): the station empties both RIBs, and is not sent a
  # withdrawal for each route. The other VRF's are not touched. When the
  # session is back the neighbor is announced again and its routes are
  # told as they arrive; there is no dump to close, so no End-of-RIB.
  Scenario: The routes of a neighbor of a VRF that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 10.1.0.1 enabled false" in namespace "ce1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001 reason=4"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually not contain "table=10.1.0.2@0000fde800000001/"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000000000000002/pre routes=3 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24,10.12.2.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.stats" in namespace "h1" should eventually not contain "report=10.1.0.2@0000fde800000001"
    When I apply command "set router bgp neighbor 10.1.0.1 enabled true" in namespace "ce1"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/pre routes=3 eor=none prefixes=10.11.2.0/24,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/post routes=2 eor=none prefixes=10.11.3.0/24,10.11.4.0/24"
    # Both RIBs were emptied and filled again without one withdrawal of
    # 10.11.3.0/24, in either.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should not contain "withdraw=10.11.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.stats" in namespace "h1" should eventually contain "conn=1 report=10.1.0.2@0000fde800000001 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=3"

  # BMP has no resume: a station that comes back is told everything again,
  # from the dump, and each RIB of each VRF's neighbor is closed again.
  Scenario: A station that restarts is sent the RIBs of every VRF again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_vrf_adj_rib_in.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=zero rd=0000fde800000001 view=pre announce=10.11.4.0/24 as_path=65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000fde800000001/pre routes=3 eor=ipv4 prefixes=10.11.2.0/24,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000fde800000001/post routes=2 eor=ipv4 prefixes=10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000000000000002/pre routes=3 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24,10.12.2.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000000000000002/post routes=3 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24,10.12.2.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.stats" in namespace "h1" should eventually contain "conn=2 report=10.1.0.2@0000000000000002 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=3"

  # A VRF that stops reporting takes its neighbor back (reason 5), and a
  # station forgets its routes with that. When the VRF reports again its
  # neighbor's session is still the one it was: the station is told of
  # it, and sent its routes from the tables — a dump of that VRF alone,
  # on the session that is open.
  Scenario: A VRF that starts to report is sent whole on the session that is open
    Given the test topology exists
    When I apply command "delete router bgp vrf vrf-b bmp target c1" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002 reason=5"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually not contain "conn=2 table=10.1.0.2@0000000000000002/"
    # What ce2 sends while its VRF does not report is not told…
    When I apply command "set router bgp afi-safi ipv4 network 10.12.3.0/24" in namespace "ce2"
    Then show command "show bgp vrf vrf-b ipv4" in namespace "pe1" should eventually contain "10.12.3.0/24"
    When I apply command "set router bgp vrf vrf-b bmp target c1" in namespace "pe1"
    # …until the VRF reports again: it is in the dump, with no time.
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=zero rd=0000000000000002 view=pre announce=10.12.3.0/24 as_path=65002 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000000000000002/pre routes=4 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24,10.12.2.0/24,10.12.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000000000000002/post routes=4 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24,10.12.2.0/24,10.12.3.0/24"
    And BGP session in "ce2" to "10.1.0.1" should be "Established"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should not contain "time=set rd=0000000000000002 view=pre announce=10.12.3.0/24"
    # One session of the station all along since it came back, and the
    # other VRF's tables as they were.
    And command "grep -c type=initiation /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should eventually contain "2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000fde800000001/pre routes=3 eor=ipv4 prefixes=10.11.2.0/24,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_in.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "pe1" should contain ", 0 overruns"

  # Removing its log is what stops the station. pe1 goes first: it sends
  # a report every second, and nothing is to arrive once the files are
  # gone.
  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I execute "rm -f /tmp/bgp_bmp_vrf_adj_rib_in.log /tmp/bgp_bmp_vrf_adj_rib_in.log.close /tmp/bgp_bmp_vrf_adj_rib_in.log.rib /tmp/bgp_bmp_vrf_adj_rib_in.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "ce2"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    And I delete namespace "ce2"
    And I delete namespace "h1"
    Then the test environment should be clean

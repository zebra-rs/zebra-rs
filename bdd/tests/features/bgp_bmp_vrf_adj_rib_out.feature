@serial
@bgp_bmp_vrf_adj_rib_out
Feature: BGP Monitoring Protocol — the Adj-RIBs-Out of the neighbors of a VRF
  As a network operator
  I want the monitoring station to be told what the neighbors of a VRF
  are sent, after outbound policy (BMP, RFC 8671), each under the VRF
  the neighbor is in.

  A target that is shown the Adj-RIBs-Out (`afi-safi ipv4
  adj-rib-out-post`) is shown them of every neighbor it is told of:
  those of the default instance, and those of each VRF that says `bmp
  target <target>`. A route a VRF's neighbor is sent goes with that
  neighbor's per-peer header — peer type 1 and the VRF's route
  distinguisher, or peer type 2 and the VRF's kernel table — with the O
  flag, so that a station holds what two VRFs send apart, the same
  prefix to the same address included. The Statistics Report of each
  counts it. The router has no `advertised-routes` command for a VRF:
  what a CE holds as received is what the tables are compared with.

  The station is tests/scripts/bmp_collector.py on h1, as in the
  feature @bgp_bmp_vrf_adj_rib_in. It keeps the routes it was told per
  peer in /tmp/bgp_bmp_vrf_adj_rib_out.log.rib and the last report of each peer
  in /tmp/bgp_bmp_vrf_adj_rib_out.log.stats; the neighbor of a VRF is
  named there by its address, `@`, and its distinguisher, and what it is
  sent is the table `/out`.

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
  vrf-a originates 10.21.1.0/24, 10.21.2.0/24 and 10.21.3.0/24. pe1's
  outbound policy toward ce1 denies the second and prepends AS 65099
  to the path of the third (pe1's own AS goes in front of that).
  vrf-b originates 10.21.1.0/24 too, and 10.22.1.0/24, and sends ce2 both
  as they are. Each CE announces a prefix of its own, which is not sent
  back to it.

  # The station starts after the routers have converged, so everything it
  # is told at first comes from the dump.
  Scenario: A session opens with what the neighbors of each VRF are sent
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
    # What each CE holds of pe1, as its own command says it: ce1 has the
    # path policy changed and not the route policy denied; ce2 has both
    # of its VRF's routes.
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce1" should eventually contain "65000 65099"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce1" should eventually contain "10.21.1.0/24"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce2" should eventually contain "10.22.1.0/24"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce2" should eventually contain "10.21.1.0/24"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce1" should not contain "10.21.2.0/24"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce1" should contain "Total number of prefixes 2"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce2" should contain "Total number of prefixes 2"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1"
    Then command "head -1 /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002"
    # A route of the dump goes with the per-peer header of the neighbor's
    # Peer Up — the peer type and the distinguisher of its VRF — and the
    # O flag: as it leaves, with pe1's AS in front and pe1 as the next
    # hop, and the path policy changed.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=zero rd=0000fde800000001 view=out announce=10.21.1.0/24 as_path=65000 next_hop=10.1.0.1"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "rd=0000fde800000001 view=out announce=10.21.3.0/24 as_path=65000_65099 next_hop=10.1.0.1"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=zero rd=0000000000000002 view=out announce=10.22.1.0/24 as_path=65000 next_hop=10.1.0.1"
    # Each table is closed with its End-of-RIB.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "rd=0000fde800000001 view=out eor=ipv4"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "rd=0000000000000002 view=out eor=ipv4"
    # What the station holds of ce1 — not the route policy denies, and
    # not ce1's own — and of ce2, at the same address: the prefix both
    # VRFs originate is in each table.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/out routes=2 eor=ipv4 prefixes=10.21.1.0/24,10.21.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000000000000002/out routes=2 eor=ipv4 prefixes=10.21.1.0/24,10.22.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/out route=10.21.3.0/24 as_path=65000_65099 next_hop=10.1.0.1"
    # Two tables, both of neighbors of a VRF: the default instance has
    # no neighbor, nothing is told under peer type 0, and nothing of the
    # Adj-RIBs-In, which the target is not shown.
    And command "grep -c routes= /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "peer_type=0"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "view=pre"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "view=post"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "type=error"
    # The Statistics Report of each counts what it is sent (RFC 8671):
    # per family (17), and in all (15) — its session carries IPv4 alone.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001 stats=9 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=2 adj_rib_out_post_1/1=2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002 stats=9 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=2 adj_rib_out_post_1/1=2"
    And show command "show bgp bmp" in namespace "pe1" should eventually contain "Monitoring: ipv4 adj-rib-out-post"
    And show command "show bgp bmp" in namespace "pe1" should eventually contain "VRF vrf-a: 1 peers reported up to c1, as peer type 1 with distinguisher 65000:1"

  # A route is told when the VRF puts it in its neighbor's table, with
  # the time, and its withdrawal takes it out. The other VRF's neighbor
  # is not touched.
  Scenario: A route a neighbor of a VRF is sent and taken back is told as it happens
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-a afi-safi ipv4 network 10.21.4.0/24" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001 view=out announce=10.21.4.0/24 as_path=65000 next_hop=10.1.0.1"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/out routes=3 eor=ipv4 prefixes=10.21.1.0/24,10.21.3.0/24,10.21.4.0/24"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce1" should eventually contain "10.21.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.stats" in namespace "h1" should eventually contain "conn=1 report=10.1.0.2@0000fde800000001 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=3 adj_rib_out_post_1/1=3 reports="
    When I apply command "delete router bgp vrf vrf-a afi-safi ipv4 network 10.21.4.0/24" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "time=set rd=0000fde800000001 view=out withdraw=10.21.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/out routes=2 eor=ipv4 prefixes=10.21.1.0/24,10.21.3.0/24"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce1" should eventually not contain "10.21.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000000000000002/out routes=2 eor=ipv4 prefixes=10.21.1.0/24,10.22.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "time=set rd=0000000000000002 view=out"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.stats" in namespace "h1" should eventually contain "conn=1 report=10.1.0.2@0000000000000002 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=2 adj_rib_out_post_1/1=2 reports="

  # A commit that changes the policy is applied to what the VRF's
  # neighbor is sent, and the station is told what that changes: the
  # route that is no longer denied is sent, the one that is denied now
  # is taken back — from ce1 alone; ce2, in the other VRF, keeps the
  # same prefix. The route the policy leaves as it was goes through it
  # again with each commit and is not told again.
  Scenario: A change of the outbound policy of a VRF's neighbor is told as what it changes
    Given the test topology exists
    When I apply command "delete prefix-set CE1-DENIED prefixes 10.21.2.0/24" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "time=set rd=0000fde800000001 view=out announce=10.21.2.0/24 as_path=65000 next_hop=10.1.0.1"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/out routes=3 eor=ipv4 prefixes=10.21.1.0/24,10.21.2.0/24,10.21.3.0/24"
    When I apply command "set prefix-set CE1-DENIED prefixes 10.21.1.0/24" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "time=set rd=0000fde800000001 view=out withdraw=10.21.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/out routes=2 eor=ipv4 prefixes=10.21.2.0/24,10.21.3.0/24"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce1" should eventually contain "10.21.2.0/24"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce1" should eventually not contain "10.21.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000000000000002/out routes=2 eor=ipv4 prefixes=10.21.1.0/24,10.22.1.0/24"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce2" should contain "10.21.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "time=set rd=0000fde800000001 view=out announce=10.21.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "time=set rd=0000000000000002 view=out"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "type=error"

  # What a neighbor was sent goes with its Peer Down (RFC 7854 §4.9):
  # the station empties the table, and is not sent a withdrawal for each
  # route. The other VRF's is not touched. When the session is back the
  # neighbor is announced again and its routes are told as the VRF puts
  # them in its table; there is no dump to close, so no End-of-RIB.
  Scenario: What a neighbor of a VRF was sent goes with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 10.1.0.1 enabled false" in namespace "ce1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001 reason=4"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually not contain "table=10.1.0.2@0000fde800000001/"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000000000000002/out routes=2 eor=ipv4 prefixes=10.21.1.0/24,10.22.1.0/24"
    When I apply command "set router bgp neighbor 10.1.0.1 enabled true" in namespace "ce1"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=10.1.0.2@0000fde800000001/out routes=2 eor=none prefixes=10.21.2.0/24,10.21.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "time=set rd=0000fde800000001 view=out announce=10.21.3.0/24 as_path=65000_65099 next_hop=10.1.0.1"
    And show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce1" should eventually contain "65000 65099"
    # The table was emptied and filled again without one withdrawal.
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "withdraw=10.21.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "withdraw=10.21.2.0/24"
    And command "grep -c type=peer_down /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "1"

  # BMP has no resume: a station that comes back is told everything
  # again, from the dump, and the table of each VRF's neighbor is closed
  # again.
  Scenario: A station that restarts is sent what the neighbors of every VRF are sent again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_vrf_adj_rib_out.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=zero rd=0000fde800000001 view=out announce=10.21.2.0/24 as_path=65000 next_hop=10.1.0.1"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000fde800000001/out routes=2 eor=ipv4 prefixes=10.21.2.0/24,10.21.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000000000000002/out routes=2 eor=ipv4 prefixes=10.21.1.0/24,10.22.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.stats" in namespace "h1" should eventually contain "conn=2 report=10.1.0.2@0000fde800000001 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=2 adj_rib_out_post_1/1=2 reports="

  # A VRF that stops reporting takes its neighbor back (reason 5), and a
  # station forgets what it was sent with that. When the VRF reports
  # again its neighbor's session is still the one it was: the station is
  # told of it, and sent its table — a dump of that VRF alone, on the
  # session that is open.
  Scenario: A VRF that starts to report is sent whole on the session that is open
    Given the test topology exists
    When I apply command "delete router bgp vrf vrf-b bmp target c1" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002 reason=5"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually not contain "conn=2 table=10.1.0.2@0000000000000002/"
    # What ce2 is sent while its VRF does not report is not told…
    When I apply command "set router bgp vrf vrf-b afi-safi ipv4 network 10.22.2.0/24" in namespace "pe1"
    Then show command "show bgp neighbor 10.1.0.1 received-routes" in namespace "ce2" should eventually contain "10.22.2.0/24"
    When I apply command "set router bgp vrf vrf-b bmp target c1" in namespace "pe1"
    # …until the VRF reports again: it is in the dump, with no time.
    Then command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=zero rd=0000000000000002 view=out announce=10.22.2.0/24 as_path=65000 next_hop=10.1.0.1"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000000000000002/out routes=3 eor=ipv4 prefixes=10.21.1.0/24,10.22.1.0/24,10.22.2.0/24"
    And BGP session in "ce2" to "10.1.0.1" should be "Established"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "time=set rd=0000000000000002 view=out announce=10.22.2.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.stats" in namespace "h1" should eventually contain "conn=2 report=10.1.0.2@0000000000000002 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=3 adj_rib_out_post_1/1=3 reports="
    # One session of the station all along since it came back, and the
    # other VRF's table as it was.
    And command "grep -c type=initiation /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should eventually contain "2"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=2 table=10.1.0.2@0000fde800000001/out routes=2 eor=ipv4 prefixes=10.21.2.0/24,10.21.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_adj_rib_out.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "pe1" should contain ", 0 overruns"

  # Removing its log is what stops the station. pe1 goes first: it sends
  # a report every second, and nothing is to arrive once the files are
  # gone.
  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I execute "rm -f /tmp/bgp_bmp_vrf_adj_rib_out.log /tmp/bgp_bmp_vrf_adj_rib_out.log.close /tmp/bgp_bmp_vrf_adj_rib_out.log.rib /tmp/bgp_bmp_vrf_adj_rib_out.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "ce2"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    And I delete namespace "ce2"
    And I delete namespace "h1"
    Then the test environment should be clean

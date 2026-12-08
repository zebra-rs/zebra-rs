@serial
@bgp_bmp_vrf_loc_rib
Feature: BGP Monitoring Protocol — the Loc-RIB of a VRF
  As a network operator
  I want the monitoring station to be told what each VRF has selected,
  next to what the router itself has (BMP, RFC 9069), each table as a
  peer of its own.

  A target that is shown the Loc-RIB (`afi-safi ipv4 loc-rib`) is shown
  that of every instance that reports to it: the default instance's, and
  that of each VRF that says `bmp target <target>`. Each is a peer of
  type 3. The default instance's has no distinguisher and the table name
  `global`; a VRF's goes under the VRF's name and the distinguisher of
  the VRF's neighbors — its route distinguisher, or the number of its
  kernel table — with the VRF's own router-id. `stats-interval` sends a
  Statistics Report about each.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  keeps the routes it was told per peer in /tmp/bgp_bmp_vrf_loc_rib.log.rib
  and the last report of each peer in /tmp/bgp_bmp_vrf_loc_rib.log.stats;
  the Loc-RIB of a VRF is named there `loc_rib`, `@`, and its
  distinguisher.

  Test Topology:
  ```
   ce1 ────────── pe1 ────────── ce2
   AS 65001     AS 65000       AS 65002
   10.1.0.2    vrf-a | vrf-b   10.1.0.2
                RD   | no RD
             65000:1 | table 2
                     │           vrf-c  RD 65000:3, router-id 10.0.0.3,
                     │                  imports from vrf-a
                     │           vrf-z  RD 0:0
                     h1   the station, 192.168.50.3, TCP 5000
  ```
  ce1 announces 10.11.1.0/24, 10.11.2.0/24 and 10.11.3.0/24. pe1's
  inbound policy denies the second and puts AS 65099 in front of the
  path of the third; vrf-a has its connected 10.1.0.0/30 besides, and
  exports all of it with a route target vrf-c imports. ce2, at the same
  address in vrf-b, announces 10.11.1.0/24 too, and 10.12.1.0/24. The
  default instance originates 10.100.0.0/24, and vrf-z 10.99.0.0/24.

  A step runs its command without a shell, so a whole line of the
  station's log is matched where a pattern with a blank would be.

  # The station starts after the routers have converged, so everything it
  # is told at first comes from the dump.
  Scenario: A session opens with the Loc-RIB of each instance, each a peer of its own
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
    # What pe1 holds, as its own commands say it.
    And show command "show bgp vrf vrf-a ipv4" in namespace "pe1" should eventually contain "10.11.1.0/24"
    And show command "show bgp vrf vrf-a ipv4" in namespace "pe1" should eventually contain "10.11.3.0/24"
    And show command "show bgp vrf vrf-a ipv4" in namespace "pe1" should eventually contain "10.1.0.0/30"
    And show command "show bgp vrf vrf-a ipv4" in namespace "pe1" should not contain "10.11.2.0/24"
    And show command "show bgp vrf vrf-b ipv4" in namespace "pe1" should eventually contain "10.12.1.0/24"
    And show command "show bgp vrf vrf-c ipv4" in namespace "pe1" should eventually contain "10.11.3.0/24"
    And show command "show bgp vrf vrf-c ipv4" in namespace "pe1" should eventually contain "10.1.0.0/30"
    And show command "show bgp vrf vrf-z ipv4" in namespace "pe1" should eventually contain "10.99.0.0/24"
    And show command "show bgp ipv4" in namespace "pe1" should eventually contain "10.100.0.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1"
    Then command "head -1 /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    # RFC 9069 §5.1, §5.2.1: a peer of type 3 for each table. A VRF's has
    # the distinguisher of the VRF's neighbors, the VRF's router-id, and
    # the VRF's name.
    # The whole Peer Up of each: no address and no ports, the OPEN nobody
    # sent on both sides, and the table's name at the end. vrf-c has a
    # router-id of its own, and says it.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=set rd=0000fde800000001 local=0.0.0.0 local_port=0 remote_port=0 sent_as=65000 sent_id=1.1.1.1 sent_hold=0 sent_caps=1,5,65 sent_mp=1/1 rcvd_as=65000 rcvd_id=1.1.1.1 rcvd_hold=0 rcvd_caps=1,5,65 rcvd_mp=1/1 tlv_3=vrf-a"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=set rd=0000000000000002 local=0.0.0.0 local_port=0 remote_port=0 sent_as=65000 sent_id=1.1.1.1 sent_hold=0 sent_caps=1,5,65 sent_mp=1/1 rcvd_as=65000 rcvd_id=1.1.1.1 rcvd_hold=0 rcvd_caps=1,5,65 rcvd_mp=1/1 tlv_3=vrf-b"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=0.0.0.0 peer_type=3 as=65000 bgp_id=10.0.0.3 time=set rd=0000fde800000003 local=0.0.0.0 local_port=0 remote_port=0 sent_as=65000 sent_id=10.0.0.3 sent_hold=0 sent_caps=1,5,65 sent_mp=1/1 rcvd_as=65000 rcvd_id=10.0.0.3 rcvd_hold=0 rcvd_caps=1,5,65 rcvd_mp=1/1 tlv_3=vrf-c"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=set local=0.0.0.0 local_port=0 remote_port=0 sent_as=65000 sent_id=1.1.1.1 sent_hold=0 sent_caps=1,5,65 sent_mp=1/1 rcvd_as=65000 rcvd_id=1.1.1.1 rcvd_hold=0 rcvd_caps=1,5,65 rcvd_mp=1/1 tlv_3=global"
    # The neighbors of the VRFs are told as before, under the same
    # distinguishers.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002"
    # A route of the dump goes with the header of its table's Peer Up,
    # without a timestamp, and each table is closed with its End-of-RIB.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=zero rd=0000fde800000001 announce=10.11.3.0/24 as_path=65099_65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "time=zero rd=0000fde800000001 eor=ipv4"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "time=zero rd=0000000000000002 eor=ipv4"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "bgp_id=10.0.0.3 time=zero rd=0000fde800000003 eor=ipv4"
    # What the station holds of vrf-a: what policy left of ce1's routes,
    # and the connected route the VRF redistributes — which, as every
    # route of a VRF that is no neighbor's, has the VRF's router-id as
    # its next hop.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000001 routes=3 eor=ipv4 prefixes=10.1.0.0/30,10.11.1.0/24,10.11.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000001 route=10.11.1.0/24 as_path=65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000001 route=10.11.3.0/24 as_path=65099_65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000001 route=10.1.0.0/30 as_path=empty next_hop=1.1.1.1"
    # Of vrf-b: ce2's two, the prefix both CEs announce with ce2's path.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000000000000002 routes=2 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000000000000002 route=10.11.1.0/24 as_path=65002 next_hop=10.1.0.2"
    # Of vrf-c: what it imports from vrf-a, with the path each has there
    # and vrf-c's own router-id as the next hop.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000003 routes=3 eor=ipv4 prefixes=10.1.0.0/30,10.11.1.0/24,10.11.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000003 route=10.11.3.0/24 as_path=65099_65001 next_hop=10.0.0.3"
    # And of the default instance its own route, and none of a VRF's.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=1 eor=ipv4 prefixes=10.100.0.0/24"
    # Four tables. vrf-z reports too, and has a route, but its route
    # distinguisher is 0:0: a zero distinguisher says the default
    # instance, so its Loc-RIB is not announced and its route is nowhere.
    And command "grep -c routes= /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "4"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should not contain "tlv_3=vrf-z"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should not contain "10.99.0.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should not contain "type=error"

  # A change is told under the table it happened in, with the time: in
  # vrf-a where the route is learned, and in vrf-c, which imports it.
  # vrf-b and the default instance are not touched.
  Scenario: What a VRF selects is told as it changes
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.11.4.0/24" in namespace "ce1"
    Then command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=set rd=0000fde800000001 announce=10.11.4.0/24 as_path=65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "bgp_id=10.0.0.3 time=set rd=0000fde800000003 announce=10.11.4.0/24 as_path=65001 next_hop=10.0.0.3"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000001 routes=4 eor=ipv4 prefixes=10.1.0.0/30,10.11.1.0/24,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000003 routes=4 eor=ipv4 prefixes=10.1.0.0/30,10.11.1.0/24,10.11.3.0/24,10.11.4.0/24"
    # ce1 takes back the prefix both CEs announce: gone from vrf-a and
    # from vrf-c, still in vrf-b.
    When I apply command "delete router bgp afi-safi ipv4 network 10.11.1.0/24" in namespace "ce1"
    Then command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "time=set rd=0000fde800000001 withdraw=10.11.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "time=set rd=0000fde800000003 withdraw=10.11.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000001 routes=3 eor=ipv4 prefixes=10.1.0.0/30,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000fde800000003 routes=3 eor=ipv4 prefixes=10.1.0.0/30,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib@0000000000000002 routes=2 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=1 eor=ipv4 prefixes=10.100.0.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should not contain "rd=0000000000000002 withdraw="

  # RFC 9069 §5.6. Every second the station is sent a report about each
  # Loc-RIB, under that table's header: the routes selected in it.
  Scenario: A Statistics Report says how many routes each VRF has selected
    Given the test topology exists
    Then command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=set rd=0000fde800000001 stats=2"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib@0000fde800000001 loc_rib=3 loc_rib_1/1=3"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib@0000000000000002 loc_rib=2 loc_rib_1/1=2"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib@0000fde800000003 loc_rib=3 loc_rib_1/1=3"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=1 loc_rib_1/1=1"
    When I apply command "set router bgp afi-safi ipv4 network 10.12.2.0/24" in namespace "ce2"
    Then command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib@0000000000000002 loc_rib=3 loc_rib_1/1=3"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib@0000fde800000001 loc_rib=3 loc_rib_1/1=3"
    And show command "show bgp bmp" in namespace "pe1" should contain "Statistics: every 1 seconds, 0 rounds skipped"
    # Rounds later, still nothing of vrf-z: no table, no route, no report.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should not contain "tlv_3=vrf-z"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should not contain "10.99.0.0/24"
    And command "grep -c report= /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "6"

  # BMP has no resume: a station that comes back is told everything
  # again, from the dump, and each table is closed again.
  Scenario: A station that restarts is sent the Loc-RIB of every VRF again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_vrf_loc_rib.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=zero rd=0000fde800000001 announce=10.11.4.0/24 as_path=65001 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib@0000fde800000001 routes=3 eor=ipv4 prefixes=10.1.0.0/30,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib@0000000000000002 routes=3 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24,10.12.2.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib@0000fde800000003 routes=3 eor=ipv4 prefixes=10.1.0.0/30,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib routes=1 eor=ipv4 prefixes=10.100.0.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "conn=2 report=loc_rib@0000000000000002 loc_rib=3 loc_rib_1/1=3"

  # A VRF that stops reporting takes its Loc-RIB back after its
  # neighbors: a Peer Down with reason 6 and the table's name (RFC 9069
  # §5.3). When it reports again the table is announced again and sent
  # whole — a dump of that VRF alone, on the session that is open.
  Scenario: A VRF that stops reporting takes its Loc-RIB back, and one that starts is sent it whole
    Given the test topology exists
    When I apply command "delete router bgp vrf vrf-b bmp target c1" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002 reason=5"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=set rd=0000000000000002 reason=6 tlv_3=vrf-b"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually not contain "conn=2 table=loc_rib@0000000000000002"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually not contain "conn=2 report=loc_rib@0000000000000002"
    # What vrf-b selects while it does not report is not told…
    When I apply command "set router bgp afi-safi ipv4 network 10.12.3.0/24" in namespace "ce2"
    Then show command "show bgp vrf vrf-b ipv4" in namespace "pe1" should eventually contain "10.12.3.0/24"
    When I apply command "set router bgp vrf vrf-b bmp target c1" in namespace "pe1"
    # …until the VRF reports again: it is in the dump, with no time.
    Then command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=zero rd=0000000000000002 announce=10.12.3.0/24 as_path=65002 next_hop=10.1.0.2"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib@0000000000000002 routes=4 eor=ipv4 prefixes=10.11.1.0/24,10.12.1.0/24,10.12.2.0/24,10.12.3.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should not contain "time=set rd=0000000000000002 announce=10.12.3.0/24"
    # And it is counted again in the rounds that follow.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "conn=2 report=loc_rib@0000000000000002 loc_rib=4 loc_rib_1/1=4"
    # One session of the station all along since it came back, and the
    # other tables as they were.
    And command "grep -c type=initiation /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "2"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib@0000fde800000001 routes=3 eor=ipv4 prefixes=10.1.0.0/30,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib routes=1 eor=ipv4 prefixes=10.100.0.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "pe1" should contain ", 0 overruns"

  # A new `rd` starts the VRF's BGP again, as it does without BMP. The
  # station reads the end of the table under the old distinguisher and,
  # from the new task, the table under the new one — every route again
  # once the CE is back.
  Scenario: A VRF whose route distinguisher changes is a new table to the station
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-a rd 65000:9" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=set rd=0000fde800000001 reason=6 tlv_3=vrf-a"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=peer_up peer=0.0.0.0 peer_type=3 as=65000 bgp_id=1.1.1.1 time=set rd=0000fde800000009 local=0.0.0.0 local_port=0 remote_port=0 sent_as=65000 sent_id=1.1.1.1 sent_hold=0 sent_caps=1,5,65 sent_mp=1/1 rcvd_as=65000 rcvd_id=1.1.1.1 rcvd_hold=0 rcvd_caps=1,5,65 rcvd_mp=1/1 tlv_3=vrf-a"
    And BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib@0000fde800000009 routes=3 eor=ipv4 prefixes=10.1.0.0/30,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually not contain "conn=2 table=loc_rib@0000fde800000001"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1" should eventually contain "conn=2 report=loc_rib@0000fde800000009 loc_rib=3 loc_rib_1/1=3"
    # vrf-c imports the same routes again, under its own distinguisher.
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib@0000fde800000003 routes=3 eor=ipv4 prefixes=10.1.0.0/30,10.11.3.0/24,10.11.4.0/24"
    And command "cat /tmp/bgp_bmp_vrf_loc_rib.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "pe1" should contain ", 0 overruns"

  # Removing its log is what stops the station. pe1 goes first: it sends
  # a report every second, and nothing is to arrive once the files are
  # gone.
  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I execute "rm -f /tmp/bgp_bmp_vrf_loc_rib.log /tmp/bgp_bmp_vrf_loc_rib.log.close /tmp/bgp_bmp_vrf_loc_rib.log.rib /tmp/bgp_bmp_vrf_loc_rib.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "ce2"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    And I delete namespace "ce2"
    And I delete namespace "h1"
    Then the test environment should be clean

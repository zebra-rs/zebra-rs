@serial
@bgp_bmp_adj_rib_out
Feature: BGP Monitoring Protocol — the Adj-RIBs-Out, after policy (RFC 8671)
  As a network operator
  I want the router to send a monitoring station what it sends each
  neighbor,
  so that the station sees what outbound policy filtered or changed, and
  what each neighbor was told, without asking the neighbor.

  `router bgp bmp target <name> afi-safi <ipv4|ipv6> adj-rib-out-post`
  shows a station the routes each neighbor of the default instance is
  sent, with the attributes they go out with. They are one more RIB of
  the neighbor: the routes go under the neighbor's own per-peer header,
  with the O flag set and the L flag beside it. A session opens with
  every route of it, a neighbor at a time, each family closed by an
  End-of-RIB; after that each change is sent when it happens.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_adj_rib_out.log, where
  `view=out` is the O flag with the L flag, and keeps the tables a
  station would hold in /tmp/bgp_bmp_adj_rib_out.log.rib: per neighbor
  one named `<address>/out`, with a summary line whose `prefixes=` is the
  sorted list of what it holds. A summary line matched whole therefore
  says what the table holds, no more and no less. A route of the initial
  dump has `time=zero`, a change has `time=set`.

  z1 originates 10.1.1.0/24, 10.1.2.0/24, 10.1.3.0/24 and
  2001:db8:1::/48. Its outbound policy toward z2 denies 10.1.2.0/24 and
  puts AS 65099 in front of the path of 10.1.3.0/24. z3 has no policy
  and is sent path identifiers (RFC 7911): the station reads the UPDATEs
  of each neighbor as the OPENs of its Peer Up say, so a route sent to z3
  has a `path_id`, and one sent to z2 has none. z2 announces 10.2.1.0/24
  and z3 10.3.1.0/24, which z1 sends on to the other.

  Test Topology:
  ```
  ┌───────────────────────────────────────────────────────────────────┐
  │                               br0                                 │
  └──────┬──────────────────┬──────────────────┬──────────────────┬───┘
    ┌────┴────┐        ┌────┴────┐        ┌────┴────┐        ┌────┴────┐
    │   z2    │        │   z1    │        │   z3    │        │   h1    │
    │ AS65002 │◀─eBGP─▶│  (DUT)  │◀─eBGP─▶│ AS65003 │        │ station │
    │ .50.2/24│        │ AS65001 │        │ ADD-PATH│        │ BMP     │
    └─────────┘        │ .50.1/24│        │ .50.4/24│        │ .50.3/24│
                       └────┬────┘        └─────────┘        └────▲────┘
                            └──────────── BMP, TCP 5000 ──────────┘
  ```

  # The station starts after the routers have converged, so everything it
  # is told at first comes from the dump.
  Scenario: A session opens with what every neighbor is sent
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.50.4/24" on bridge "br0"
    # IPv6 unicast rides the IPv4 session; its next hop is an address of
    # the link.
    And I execute "ip -6 addr add 2001:db8:50::1/64 dev vz1ns" in namespace "z1"
    And I execute "ip -6 addr add 2001:db8:50::2/64 dev vz2ns" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And BGP session in "z1" to "192.168.50.4" should eventually be "Established"
    # What the neighbors hold of z1, as their own commands say it: z2 has
    # the path policy changed and not the route policy denied; z3 has
    # that one.
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should eventually contain "65099 65001"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should eventually contain "10.3.1.0/24"
    And show command "show bgp neighbor 192.168.50.1 received-routes ipv6" in namespace "z2" should eventually contain "2001:db8:1::/48"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z3" should eventually contain "10.1.2.0/24"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z3" should eventually contain "10.2.1.0/24"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should not contain "10.1.2.0/24"
    And show command "show bgp neighbor 192.168.50.2 advertised-routes" in namespace "z1" should eventually contain "Total number of prefixes 3"
    And show command "show bgp neighbor 192.168.50.4 advertised-routes" in namespace "z1" should eventually contain "Total number of prefixes 4"
    # `adj-rib-out-post` under a family that is not reported is taken and
    # does nothing but say so.
    And daemon log in namespace "z1" should eventually contain "adj-rib-out-post is not supported for the family; ignored"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    # z1's OPEN offers to send z3 path identifiers for IPv4 (1/1/2), and
    # z3's to receive them (1/1/1).
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.4 peer_type=0 as=65003 bgp_id=3.3.3.3"
    And command "grep peer_up.peer=192.168.50.4 /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "sent_add_path=1/1/2"
    And command "grep peer_up.peer=192.168.50.4 /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "rcvd_add_path=1/1/1"
    # What z2 is sent: the routes as they leave, with z1's AS in front
    # and z1 as the next hop; the path policy changed; z3's route, sent
    # on; and each family closed.
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=out announce=10.1.1.0/24 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out announce=10.1.3.0/24 as_path=65099_65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out announce=10.3.1.0/24 as_path=65001_65003 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out announce=2001:db8:1::/48 as_path=65001 next_hop=2001:db8:50::1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out eor=ipv4"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=out eor=ipv6"
    # What z3 is sent: each route under its path identifier, the one z2
    # is denied among them.
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65003 bgp_id=3.3.3.3 time=zero view=out announce=10.1.2.0/24 path_id=1 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=3.3.3.3 time=zero view=out announce=10.2.1.0/24 path_id=1 as_path=65001_65002 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=3.3.3.3 time=zero view=out eor=ipv4"
    # What the station holds of each. The route policy denies is not in
    # z2's table, and neither is z2's own route, which z1 does not send
    # back. z3's has no End-of-RIB for IPv6, which its session does not
    # carry.
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=4 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.1.3.0/24,10.3.1.0/24,2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out routes=4 eor=ipv4 prefixes=10.1.1.0/24#1,10.1.2.0/24#1,10.1.3.0/24#1,10.2.1.0/24#1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out route=10.1.3.0/24 as_path=65099_65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out route=10.1.3.0/24 path_id=1 as_path=65001 next_hop=192.168.50.1"
    # Nothing was asked of the Adj-RIBs-In, and nothing of them is sent.
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "view=pre"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "view=post"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-out-post, ipv6 adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should not contain "vpnv4"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 8 routes"
    # The Statistics Report of each neighbor counts what it is sent (RFC
    # 8671): per family (17), and in all (15).
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set stats=11 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 adj_rib_in_2/1=0 tw_updates=0 tw_prefixes=0 adj_rib_out_post=4 adj_rib_out_post_1/1=3 adj_rib_out_post_2/1=1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.4 peer_type=0 as=65003 bgp_id=3.3.3.3 time=set stats=9 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=4 adj_rib_out_post_1/1=4"

  # A route is told when z1 puts it in the neighbor's table, and its
  # withdrawal takes it out. z2's own routes are sent on to z3 and not
  # back to z2.
  Scenario: A route sent and taken back is told as it happens
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.1.4.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set view=out announce=10.1.4.0/24 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=5 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.1.3.0/24,10.1.4.0/24,10.3.1.0/24,2001:db8:1::/48"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should eventually contain "10.1.4.0/24"
    When I apply command "delete router bgp afi-safi ipv4 network 10.1.4.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out withdraw=10.1.4.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=4 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.1.3.0/24,10.3.1.0/24,2001:db8:1::/48"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should eventually not contain "10.1.4.0/24"
    # The same to the neighbor that is sent path identifiers: a route z2
    # announces goes on to z3 under one, and the withdrawal names the
    # path it takes back.
    When I apply command "set router bgp afi-safi ipv4 network 10.2.2.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65003 bgp_id=3.3.3.3 time=set view=out announce=10.2.2.0/24 path_id=1 as_path=65001_65002 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out routes=5 eor=ipv4 prefixes=10.1.1.0/24#1,10.1.2.0/24#1,10.1.3.0/24#1,10.2.1.0/24#1,10.2.2.0/24#1"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z3" should eventually contain "10.2.2.0/24"
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.2.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=3.3.3.3 time=set view=out withdraw=10.2.2.0/24 path_id=1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out routes=4 eor=ipv4 prefixes=10.1.1.0/24#1,10.1.2.0/24#1,10.1.3.0/24#1,10.2.1.0/24#1"
    # z1 never sent z2 its own route back: nothing of it in z2's table,
    # which is as it was.
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=4 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.1.3.0/24,10.3.1.0/24,2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "bgp_id=2.2.2.2 time=set view=out announce=10.2.2.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "type=error"

  # A commit that changes the policy is applied to what the neighbor is
  # sent, and the station is told what that changes: a route that is
  # denied now is taken back, one that is no longer denied is sent, one
  # that is changed is sent again as it goes out now. Every commit puts
  # all of z2's routes through the policy again, and so does the soft
  # reset: a route that comes out as it was is sent to z2 again and told
  # to the station once, in the dump.
  Scenario: A change of outbound policy is told as what it changes
    Given the test topology exists
    When I apply command "set prefix-set Z2-DENIED prefixes 10.1.1.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out withdraw=10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=3 eor=ipv4,ipv6 prefixes=10.1.3.0/24,10.3.1.0/24,2001:db8:1::/48"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should eventually not contain "10.1.1.0/24"
    When I apply command "delete prefix-set Z2-DENIED prefixes 10.1.2.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out announce=10.1.2.0/24 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=4 eor=ipv4,ipv6 prefixes=10.1.2.0/24,10.1.3.0/24,10.3.1.0/24,2001:db8:1::/48"
    When I apply command "set prefix-set Z2-PREPENDED prefixes 10.1.2.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out announce=10.1.2.0/24 as_path=65099_65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out route=10.1.2.0/24 as_path=65099_65001 next_hop=192.168.50.1"
    When I run "clear bgp ipv4 neighbor 192.168.50.2 soft out" in namespace "z1"
    And I apply command "delete prefix-set Z2-DENIED prefixes 10.1.1.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out announce=10.1.1.0/24 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=5 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.1.2.0/24,10.1.3.0/24,10.3.1.0/24,2001:db8:1::/48"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should eventually contain "10.1.2.0/24"
    And show command "show bgp neighbor 192.168.50.2 advertised-routes" in namespace "z1" should eventually contain "Total number of prefixes 4"
    # The routes the policy left as they were, through four commits and
    # a soft reset: not told again.
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "time=set view=out announce=10.1.3.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "time=set view=out announce=10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "time=set view=out announce=2001:db8:1::/48"
    # z3 has no policy: its table is as it was.
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out routes=4 eor=ipv4 prefixes=10.1.1.0/24#1,10.1.2.0/24#1,10.1.3.0/24#1,10.2.1.0/24#1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "type=error"

  # What a neighbor was sent goes with its Peer Down, as what it sent
  # does (RFC 7854 §4.9): the station empties the table, and is not sent
  # a withdrawal for each route. What z3 is sent changes: z2's route is
  # taken back from it. When the session is back z2 is announced again
  # and its routes are told as z1 puts them in its table; there is no
  # dump to close, so no End-of-RIB.
  Scenario: What a neighbor was sent goes with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.2/"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=3.3.3.3 time=set view=out withdraw=10.2.1.0/24 path_id=1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out routes=3 eor=ipv4 prefixes=10.1.1.0/24#1,10.1.2.0/24#1,10.1.3.0/24#1"
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out routes=5 eor=none prefixes=10.1.1.0/24,10.1.2.0/24,10.1.3.0/24,10.3.1.0/24,2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out announce=10.1.3.0/24 as_path=65099_65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out routes=4 eor=ipv4 prefixes=10.1.1.0/24#1,10.1.2.0/24#1,10.1.3.0/24#1,10.2.1.0/24#1"
    And show command "show bgp neighbor 192.168.50.1 received-routes" in namespace "z2" should eventually contain "10.3.1.0/24"
    # The table was emptied and filled again without one withdrawal.
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "bgp_id=2.2.2.2 time=set view=out withdraw=10.1.3.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "bgp_id=2.2.2.2 time=set view=out withdraw=10.3.1.0/24"
    And command "grep -c type=peer_down.peer=192.168.50.2 /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "type=error"

  # BMP has no resume: a station that comes back is told everything
  # again, from the dump, and each table is closed again.
  Scenario: A station that restarts is sent every Adj-RIB-Out again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_adj_rib_out.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=out announce=10.1.2.0/24 as_path=65099_65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/out routes=5 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.1.2.0/24,10.1.3.0/24,10.3.1.0/24,2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.4/out routes=4 eor=ipv4 prefixes=10.1.1.0/24#1,10.1.2.0/24#1,10.1.3.0/24#1,10.2.1.0/24#1"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 9 routes"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.stats" in namespace "h1" should eventually contain "conn=2 report=192.168.50.2 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 adj_rib_in_2/1=0 tw_updates=0 tw_prefixes=0 adj_rib_out_post=5 adj_rib_out_post_1/1=4 adj_rib_out_post_2/1=1 reports="
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.stats" in namespace "h1" should eventually contain "conn=2 report=192.168.50.4 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=4 adj_rib_out_post_1/1=4 reports="

  # A station cannot be told that a table it was promised is no longer
  # coming, so a change to what is monitored ends the session
  # (Termination, reason 0). The next one promises IPv4 alone. The
  # Statistics Reports go on counting both families: they say how large
  # the tables are, whatever of them the station is shown. With the last
  # view gone the station is told of sessions and of no route.
  Scenario: A view taken out of the configuration is no longer sent
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1 afi-safi ipv6" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=2 type=termination reason=0"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=3 type=initiation"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.2/out routes=4 eor=ipv4 prefixes=10.1.1.0/24,10.1.2.0/24,10.1.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.4/out routes=4 eor=ipv4 prefixes=10.1.1.0/24#1,10.1.2.0/24#1,10.1.3.0/24#1,10.2.1.0/24#1"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should not contain "ipv6 adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 8 routes"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log.stats" in namespace "h1" should eventually contain "conn=3 report=192.168.50.2 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=1 adj_rib_in_1/1=1 adj_rib_in_2/1=0 tw_updates=0 tw_prefixes=0 adj_rib_out_post=5 adj_rib_out_post_1/1=4 adj_rib_out_post_2/1=1 reports="
    When I apply command "delete router bgp bmp target c1 afi-safi ipv4" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=3 type=termination reason=0"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=4 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: sessions only"
    # A report comes two seconds into the session, long after a dump
    # would have: there was none.
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should eventually contain "conn=4 type=statistics_report peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "conn=4 type=route_monitoring"
    And show command "show bgp bmp" in namespace "z1" should not contain "Adj-RIB-Out:"
    And command "cat /tmp/bgp_bmp_adj_rib_out.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp_adj_rib_out.log /tmp/bgp_bmp_adj_rib_out.log.close /tmp/bgp_bmp_adj_rib_out.log.rib /tmp/bgp_bmp_adj_rib_out.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

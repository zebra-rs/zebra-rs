@serial
@bgp_bmp_adj_rib_in
Feature: BGP Monitoring Protocol — the Adj-RIBs-In, before and after policy (RFC 7854)
  As a network operator
  I want the router to send a monitoring station what each neighbor sent
  it, and what its inbound policy made of that,
  so that the station sees a route the router filtered or changed without
  logging in to ask, and sees every change as it happens.

  `router bgp bmp target <name> afi-safi <family> adj-rib-in-pre` shows a
  station the routes of every neighbor as they were received;
  `adj-rib-in-post` shows what inbound policy left of them. They are two
  RIBs of the same neighbor: the routes of both go under the neighbor's
  own per-peer header, and the L flag tells them apart. A session opens
  with every route of both, a neighbor at a time, each RIB closed by an
  End-of-RIB; after that each change is sent when it happens.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_adj_rib_in.log, where
  `view=pre` / `view=post` is the L flag, and keeps the tables a station
  would hold in /tmp/bgp_bmp_adj_rib_in.log.rib: per neighbor one named
  `<address>/pre` and one `<address>/post`, each with a summary line whose
  `prefixes=` is the sorted list of what it holds. A summary line matched
  whole therefore says what the table holds, no more and no less. A route
  of the initial dump has `time=zero`, a change has `time=set`.

  z2 announces 10.2.1.0/24, 10.2.2.0/24, 10.2.3.0/24 and 2001:db8:2::/48.
  z1's inbound policy denies 10.2.2.0/24 and puts AS 65099 in front of the
  path of 10.2.3.0/24. z3 announces 10.3.1.0/24 and sends path identifiers
  (RFC 7911): the station reads its UPDATEs as the OPENs of its Peer Up
  say, so a route of z3 has a `path_id`, and one of z2 has none.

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
  Scenario: A session opens with both RIBs of every neighbor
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
    # What z1 holds, as its own commands say it: everything z2 sent is in
    # the Adj-RIB-In, and policy kept 10.2.2.0/24 out of the table.
    And show command "show bgp neighbor 192.168.50.2 received-routes" in namespace "z1" should eventually contain "10.2.2.0/24"
    And show command "show bgp neighbor 192.168.50.2 received-routes" in namespace "z1" should eventually contain "10.2.3.0/24"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.1.0/24"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.3.0/24"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.3.1.0/24"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "2001:db8:2::/48"
    And show command "show bgp ipv4" in namespace "z1" should not contain "10.2.2.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    # z3's OPEN offers to send path identifiers for IPv4 (1/1/2), and
    # z1's to receive them (1/1/1).
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.4 peer_type=0 as=65003 bgp_id=3.3.3.3"
    And command "grep peer_up.peer=192.168.50.4 /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "sent_add_path=1/1/1"
    And command "grep peer_up.peer=192.168.50.4 /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "rcvd_add_path=1/1/2"
    # The route policy denied, as z2 sent it; the route policy changed,
    # before and after; and both RIBs closed for each family.
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=pre announce=10.2.2.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=pre announce=10.2.3.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=post announce=10.2.3.0/24 as_path=65099_65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=pre announce=2001:db8:2::/48 as_path=65002 next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=pre eor=ipv4"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=pre eor=ipv6"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=post eor=ipv4"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=post eor=ipv6"
    # What the station holds of z2: everything it sent, and what policy
    # left of that.
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=4 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=3 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre route=10.2.3.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post route=10.2.3.0/24 as_path=65099_65002 next_hop=192.168.50.2"
    # And of z3: one route under its path identifier in each RIB, and no
    # End-of-RIB for IPv6, which its session does not carry.
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre routes=1 eor=ipv4 prefixes=10.3.1.0/24#1"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/post routes=1 eor=ipv4 prefixes=10.3.1.0/24#1"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre route=10.3.1.0/24 path_id=1 as_path=65003 next_hop=192.168.50.4"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre, ipv4 adj-rib-in-post, ipv6 adj-rib-in-pre, ipv6 adj-rib-in-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 9 routes"

  # A new route passes policy as it is: told in both RIBs, what was
  # received first. Its withdrawal takes it out of both.
  Scenario: A route announced and withdrawn is told in both RIBs as it happens
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set view=pre announce=10.2.4.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post announce=10.2.4.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=5 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.4.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=4 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,10.2.4.0/24,2001:db8:2::/48"
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre withdraw=10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post withdraw=10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=4 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=3 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,2001:db8:2::/48"
    # The same from the neighbor that sends path identifiers: the
    # withdrawal names the path it takes back.
    #
    # (`soft out`: a zebra-rs that sends path identifiers to a neighbor
    # does not send it a `network` that is added or deleted while the
    # session is up — a bug of the sender, outside BMP. The soft reset is
    # what makes z3 say it. It also makes z3 send 10.3.1.0/24 again as it
    # was, and the routes it learned from z1, which z1 refuses for its own
    # AS in the path: none of that is a change to z3's Adj-RIB-In, and the
    # tables below have to stay as they are.)
    When I apply command "set router bgp afi-safi ipv4 network 10.3.2.0/24" in namespace "z3"
    And I run "clear bgp ipv4 neighbor 192.168.50.1 soft out" in namespace "z3"
    Then show command "show bgp ipv4" in namespace "z1" should eventually contain "10.3.2.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre routes=2 eor=ipv4 prefixes=10.3.1.0/24#1,10.3.2.0/24#1"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/post routes=2 eor=ipv4 prefixes=10.3.1.0/24#1,10.3.2.0/24#1"
    When I apply command "delete router bgp afi-safi ipv4 network 10.3.2.0/24" in namespace "z3"
    And I run "clear bgp ipv4 neighbor 192.168.50.1 soft out" in namespace "z3"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=3.3.3.3 time=set view=pre withdraw=10.3.2.0/24 path_id=1"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre routes=1 eor=ipv4 prefixes=10.3.1.0/24#1"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/post routes=1 eor=ipv4 prefixes=10.3.1.0/24#1"
    # z3 sent 10.3.1.0/24 twice more, as it was: the station was told of it
    # once, in the dump.
    And command "grep -c view=pre.announce=10.3.1.0/24 /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "1"
    And command "grep -c view=pre.announce=10.3.1.0/24 /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should not contain "3"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should not contain "type=error"

  # A route z2 sends that policy denies is in one RIB only. The route
  # sent after it, which policy lets through, is in both: so the denied
  # one was not held back, it was not sent.
  Scenario: A route that policy denies is told as received and not as accepted
    Given the test topology exists
    When I apply command "set prefix-set Z2-DENIED prefixes 10.2.5.0/24" in namespace "z1"
    And I apply command "set router bgp afi-safi ipv4 network 10.2.5.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre announce=10.2.5.0/24 as_path=65002 next_hop=192.168.50.2"
    When I apply command "set router bgp afi-safi ipv4 network 10.2.6.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post announce=10.2.6.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=6 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.5.0/24,10.2.6.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=4 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,10.2.6.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should not contain "view=post announce=10.2.5.0/24"
    And show command "show bgp neighbor 192.168.50.2 received-routes" in namespace "z1" should contain "10.2.5.0/24"
    And show command "show bgp ipv4" in namespace "z1" should not contain "10.2.5.0/24"

  # The routes of a neighbor whose session ends go with its Peer Down
  # (RFC 7854 §4.9): the station empties both RIBs, and is not sent a
  # withdrawal for each route. z3's RIBs are not touched. When the session
  # is back the neighbor is announced again and its routes are told as
  # they arrive; there is no dump to close, so no End-of-RIB.
  Scenario: The routes of a neighbor that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.2/"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre routes=1 eor=ipv4 prefixes=10.3.1.0/24#1"
    And show command "show bgp ipv4" in namespace "z1" should eventually not contain "10.2.1.0/24"
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=6 eor=none prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.5.0/24,10.2.6.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=4 eor=none prefixes=10.2.1.0/24,10.2.3.0/24,10.2.6.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre announce=10.2.1.0/24 as_path=65002 next_hop=192.168.50.2"
    # Both RIBs were emptied and filled again without one withdrawal of
    # 10.2.1.0/24, in either — and none from z3, which had the route from
    # z1, offered it back, and took that back when z1 withdrew it: z1 had
    # refused the offer, so nothing left z3's Adj-RIB-In.
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should not contain "withdraw=10.2.1.0/24"
    And command "grep -c type=peer_down.peer=192.168.50.2 /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "1"

  # A change of policy changes what policy leaves, and nothing of what was
  # received: 10.2.2.0/24 is no longer denied, and the station is told so
  # in the RIB after policy alone. z1 asks z2 for its routes again (route
  # refresh) and z2 sends them all; they are what z1 holds already, so the
  # station is told of 10.2.1.0/24 as received once in this session of z2 —
  # when the session came back, above — and not again.
  Scenario: A change of policy is told in the RIB after policy alone
    Given the test topology exists
    When I apply command "delete prefix-set Z2-DENIED prefixes 10.2.2.0/24" in namespace "z1"
    And I run "clear bgp ipv4 neighbor 192.168.50.2 soft in" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=5 eor=none prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.6.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post announce=10.2.2.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=6 eor=none prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.5.0/24,10.2.6.0/24,2001:db8:2::/48"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.2.0/24"
    And command "grep -c time=set.view=pre.announce=10.2.1.0/24 /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "1"
    And command "grep -c time=set.view=pre.announce=10.2.1.0/24 /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should not contain "2"
    And command "grep -c time=set.view=pre.announce=10.2.1.0/24 /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should not contain "3"

  # BMP has no resume: a station that comes back is told everything again,
  # from the dump, and each RIB is closed again.
  Scenario: A station that restarts is sent every RIB again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_adj_rib_in.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=pre announce=10.2.5.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/pre routes=6 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.5.0/24,10.2.6.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/post routes=5 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.6.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.4/pre routes=1 eor=ipv4 prefixes=10.3.1.0/24#1"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.4/post routes=1 eor=ipv4 prefixes=10.3.1.0/24#1"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 13 routes"

  # A station cannot be told that a RIB it was promised is no longer
  # coming, so a change to what is monitored ends the session (Termination,
  # reason 0). The next one promises what policy left of IPv4 alone: the
  # other RIB of each neighbor is not there, and neither is IPv6. A route
  # policy denies is not sent; the one committed after it, which policy
  # accepts, is.
  Scenario: A RIB taken out of the configuration is no longer sent
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1 afi-safi ipv4 adj-rib-in-pre" in namespace "z1"
    And I apply command "delete router bgp bmp target c1 afi-safi ipv6" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should eventually contain "type=termination reason=0"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-post"
    And show command "show bgp bmp" in namespace "z1" should not contain "adj-rib-in-pre"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 5 routes"
    When I apply command "set router bgp afi-safi ipv4 network 10.2.7.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in.log.rib" in namespace "h1" should eventually contain "table=192.168.50.2/post routes=5 eor=ipv4 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.6.0/24,10.2.7.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should not contain "view=pre announce=10.2.7.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp_adj_rib_in.log /tmp/bgp_bmp_adj_rib_in.log.close /tmp/bgp_bmp_adj_rib_in.log.rib /tmp/bgp_bmp_adj_rib_in.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

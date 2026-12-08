@serial
@bgp_bmp_loc_rib
Feature: BGP Monitoring Protocol — the Loc-RIB (RFC 9069)
  As a network operator
  I want the router to send a monitoring station the routes it selected,
  the ones it originates included, and every change to them as it happens,
  so that the station holds the router's Loc-RIB without logging in to ask.

  `router bgp bmp target <name> afi-safi <family> loc-rib` names what a
  station is shown. There is no neighbor behind a Loc-RIB, so the router
  announces one that does not exist — a Peer Up of peer type 3 with a zero
  address, the router's own AS and BGP Identifier, and the table's name
  `global` — and then sends every selected route of the family in a Route
  Monitoring message, closed by an End-of-RIB. After that each change is
  sent when it happens.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_loc_rib.log and keeps the
  table a station would hold in /tmp/bgp_bmp_loc_rib.log.rib: a summary
  line per connection whose `prefixes=` is the sorted list of what it
  holds, and a line per route. A summary line matched whole therefore says
  what the station holds, no more and no less. A route of the initial dump
  has `time=zero` (when the path was selected is not known), a change has
  `time=set`.

  z2 originates 10.2.1.0/24 and 10.2.2.0/24; z1 originates 10.1.1.0/24 and
  2001:db8:1::/48, which has no neighbor to go to.

  Test Topology:
  ```
  ┌─────────────────────────────────────────────────────────┐
  │                          br0                            │
  └───────┬────────────────────┬────────────────────┬───────┘
     ┌────┴────┐          ┌────┴────┐          ┌────┴────┐
     │   z1    │          │   z2    │          │   h1    │
     │  (DUT)  │◀──eBGP──▶│ zebra-rs│          │ station │
     │ AS65001 │          │ AS65002 │          │ BMP     │
     │ .50.1/24│          │ .50.2/24│          │ .50.3/24│
     └────┬────┘          └─────────┘          └────▲────┘
          └───────────────── BMP, TCP 5000 ─────────┘
  ```

  # The station starts after the routers have converged, so everything it
  # is told at first comes from the dump.
  Scenario: A session opens with the Loc-RIB announced and every route in it
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.1.0/24"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.2.0/24"
    And show command "show bgp ipv4" in namespace "z1" should contain "10.1.1.0/24"
    And show command "show bgp ipv6" in namespace "z1" should contain "2001:db8:1::/48"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_loc_rib.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    # RFC 9069 §5.2: no address, no ports, the router's own AS and
    # identifier, and an OPEN nobody sent in both places. It says how the
    # routes that follow are encoded: 4-octet AS numbers (capability 65),
    # the two families (1/1 and 2/1), and that an IPv4 route may have an
    # IPv6 next hop (capability 5). Then the table's name.
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1 time=set local=0.0.0.0 local_port=0 remote_port=0 sent_as=65001 sent_id=1.1.1.1 sent_hold=0 sent_caps=1,5,65 sent_mp=1/1,2/1 rcvd_as=65001 rcvd_id=1.1.1.1 rcvd_hold=0 rcvd_caps=1,5,65 rcvd_mp=1/1,2/1 tlv_3=global"
    # A route learned from z2, and one z1 originates: no AS in its path,
    # no next hop but z1 itself.
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1 time=zero announce=10.2.1.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "time=zero announce=10.1.1.0/24 as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "time=zero announce=2001:db8:1::/48 as_path=empty next_hop=::"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "time=zero eor=ipv4"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "time=zero eor=ipv6"
    # What the station holds is what `show bgp` on z1 says above.
    And command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=4 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.2.0/24,2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 loc-rib, ipv6 loc-rib"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 4 routes"

  # A new route, the same prefix with another path selected, the first
  # path again, and the route gone. z1 originating the prefix z2 announces
  # is what changes the selected path without touching z2.
  Scenario: A route announced, changed and withdrawn is told as it happens
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.2.3.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1 time=set announce=10.2.3.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=5 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,2001:db8:1::/48"
    When I apply command "set router bgp afi-safi ipv4 network 10.2.3.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib route=10.2.3.0/24 as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "time=set announce=10.2.3.0/24 as_path=empty next_hop=0.0.0.0"
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.3.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib route=10.2.3.0/24 as_path=65002 next_hop=192.168.50.2"
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.3.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "time=set withdraw=10.2.3.0/24"
    And command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=4 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.2.0/24,2001:db8:1::/48"
    And show command "show bgp ipv4" in namespace "z1" should eventually not contain "10.2.3.0/24"

  # The routes of a neighbor whose session ends leave the Loc-RIB without
  # an UPDATE from anybody. The station is told of each, and of each again
  # when the session is back.
  Scenario: The routes of a neighbor that goes away are withdrawn, and told again when it is back
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "time=set withdraw=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "time=set withdraw=10.2.2.0/24"
    And command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=2 eor=ipv4,ipv6 prefixes=10.1.1.0/24,2001:db8:1::/48"
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=4 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.2.0/24,2001:db8:1::/48"

  # BMP has no resume: a station that comes back is told everything again,
  # from the dump.
  Scenario: A station that restarts is sent the whole Loc-RIB again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_loc_rib.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=peer_up peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1 time=zero announce=10.2.2.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib routes=4 eor=ipv4,ipv6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.2.0/24,2001:db8:1::/48"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 4 routes"

  # A station cannot be told that a RIB it was promised is no longer
  # coming, so a change to what is monitored ends the session (Termination,
  # reason 0). The next one promises IPv4 alone, and an IPv6 route that
  # appears afterwards is not sent: the IPv4 route committed after it is
  # there, the IPv6 one is not.
  Scenario: A family taken out of the configuration is no longer sent
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1 afi-safi ipv6" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=2 type=termination reason=0"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=3 type=peer_up peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1 time=set local=0.0.0.0 local_port=0 remote_port=0 sent_as=65001 sent_id=1.1.1.1 sent_hold=0 sent_caps=1,5,65 sent_mp=1/1 rcvd_as=65001"
    And command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=3 table=loc_rib routes=3 eor=ipv4 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.2.0/24"
    And show command "show bgp bmp" in namespace "z1" should eventually not contain "ipv6 loc-rib"
    And show command "show bgp bmp" in namespace "z1" should contain "Monitoring: ipv4 loc-rib"
    When I apply command "set router bgp afi-safi ipv6 network 2001:db8:2::/48" in namespace "z1"
    And I apply command "set router bgp afi-safi ipv4 network 10.1.2.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=3 table=loc_rib routes=4 eor=ipv4 prefixes=10.1.1.0/24,10.1.2.0/24,10.2.1.0/24,10.2.2.0/24"
    And show command "show bgp ipv6" in namespace "z1" should contain "2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should not contain "2001:db8:2::/48"

  # RFC 9069 §5.3: the Loc-RIB is announced under the router's BGP
  # Identifier, so a new identifier is a new peer. The old one is taken
  # back (reason 6, with the table's name) and the new one announced and
  # dumped. A new identifier also resets the session to z2, whose routes
  # are back in the table once it is Established again.
  #
  # The commit deletes `router-id 1.1.1.1` before it sets the new one, and
  # in between z1 goes by the identifier the RIB picked, 192.168.50.1. The
  # station is not told of that router: one Peer Down, one Peer Up.
  Scenario: A new router-id takes the Loc-RIB back and announces it again
    Given the test topology exists
    When I apply command "set router bgp global router-id 1.1.1.9" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=3 type=peer_down peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1 time=set reason=6 tlv_3=global"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "conn=3 type=peer_up peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.9 time=set local=0.0.0.0 local_port=0 remote_port=0 sent_as=65001 sent_id=1.1.1.9"
    And BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "bgp_id=1.1.1.9 time=set announce=10.2.1.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_loc_rib.log.rib" in namespace "h1" should eventually contain "conn=3 table=loc_rib routes=4 eor=ipv4 prefixes=10.1.1.0/24,10.1.2.0/24,10.2.1.0/24,10.2.2.0/24"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should not contain "bgp_id=192.168.50.1"
    And command "grep -c conn=3.type=peer_down.peer=0.0.0.0 /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should eventually contain "1"
    And command "cat /tmp/bgp_bmp_loc_rib.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp_loc_rib.log /tmp/bgp_bmp_loc_rib.log.close /tmp/bgp_bmp_loc_rib.log.rib /tmp/bgp_bmp_loc_rib.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

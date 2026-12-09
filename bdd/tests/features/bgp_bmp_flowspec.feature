@serial
@bgp_bmp_flowspec
Feature: BGP Monitoring Protocol — Flow Specification (RFC 7854, RFC 8955, RFC 8956)
  As a network operator
  I want the router to send a monitoring station the flow specifications
  its neighbors send it and the ones it selected,
  so that the station sees which traffic filters are in the network and
  who announces them, without logging in to ask.

  `router bgp bmp target <name> afi-safi flowspec-ipv4` and `afi-safi
  flowspec-ipv6` show a station the flow specifications of the RIBs named
  under them, as `afi-safi ipv4` shows the unicast routes. A flow
  specification is sent as a neighbor sends it: MP_REACH_NLRI of SAFI 133
  and of its address family, the components that say which packets it
  matches, and no next hop — what is done with the traffic is in the
  extended communities among its attributes. The router has no inbound
  policy for Flow Specification: what a neighbor sent and what was left
  of it are the same routes, in two RIBs. A flow specification that does
  not pass validation (RFC 9117) is reported as one that does: validity
  decides whether the router acts on it and sends it on, not whether it
  holds it.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_flowspec.log, where a message
  about a flow specification has `family=flowspec-ipv4` or
  `family=flowspec-ipv6`, each flow specification as its components in
  brackets (`[dst:10.27.1.0/24]`), and `next_hop=none`: the station takes
  an MP_REACH_NLRI whose next hop has a length for a message it cannot
  read. The tables a station would hold are in
  /tmp/bgp_bmp_flowspec.log.rib: the flow specifications of a RIB, of
  both families, are the table named after it with `/flowspec` at the end
  (`192.168.50.2/pre/flowspec`, `loc_rib/flowspec`), each with a summary
  line whose `prefixes=` is the sorted list of what it holds and whose
  `eor=` names the families the table was closed for. A summary line
  matched whole therefore says what the table holds, no more and no
  less. A route of the initial dump has `time=zero`, a change has
  `time=set`.

  The router originates no flow specification, so the neighbors are two
  scripted speakers (tests/scripts/bgp_flowspec_send.py). s4 is an
  internal neighbor and sends three IPv4 flow specifications, to
  10.27.1.0/24, 10.27.2.0/24 and 10.27.3.0/24; s6 is an external one, in
  AS 65006, and sends three IPv6 ones, to 2001:db8:27:1::/64 and the two
  after it — which z1 holds as invalid: it has no unicast route to what
  they match.

  `adj-rib-out-post` under a Flow Specification family shows a station
  what each neighbor is sent of it (RFC 8671), as it does for the
  unicast families (the feature bgp_bmp_adj_rib_out), under the
  neighbor's per-peer header with the O flag. The station keeps it in a
  table `<neighbor>/out/flowspec`. z2, a router in AS 65002 that sends
  nothing, is the neighbor z1 sends flow specifications on to — and what
  it is sent is less than what z1 holds: s4's second one has NO_EXPORT
  and its third NO_ADVERTISE (RFC 1997), and s6's are invalid, which
  are not sent on. What goes to z2 has z1's AS in its path. The table
  of a scripted speaker, which is sent nothing, is empty and closed.

  Test Topology:
  ```
  ┌───────────────────────────────────────────────────────────────────────┐
  │                                  br0                                  │
  └──────┬──────────────────┬──────────────────┬──────────────────┬───────┘
    ┌────┴─────┐       ┌────┴─────┐       ┌────┴─────┐       ┌────┴────┐
    │    s4    │       │    z1    │       │    s6    │       │   h1    │
    │ AS 65001 │─iBGP─▶│  (DUT)   │◀─eBGP─│ AS 65006 │       │ station │
    │ .50.2/24 │ v4    │ AS 65001 │    v6 │ .50.4/24 │       │ BMP     │
    │ scripted │ flow  │ .50.1/24 │  flow │ scripted │       │ .50.3/24│
    └──────────┘       └──┬────┬──┘       └──────────┘       └────▲────┘
                          │    └────────── BMP, TCP 5000 ─────────┘
                     eBGP │ v4 and v6 flow
                    ┌─────▼────┐
                    │    z2    │
                    │ AS 65002 │
                    │ .50.5/24 │
                    └──────────┘
  ```

  # The station starts after the sessions are up and the rules are held,
  # so everything it is told at first comes from the dump.
  Scenario: A session opens with the flow specifications of every RIB, a family at a time
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "s4" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "s6" with IP "192.168.50.4/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.5/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I spawn "timeout 600 python3 tests/scripts/bgp_flowspec_send.py 192.168.50.1 65001 192.168.50.2 4 /tmp/bgp_bmp_flowspec_s4 ibgp" in namespace "s4"
    And I spawn "timeout 600 python3 tests/scripts/bgp_flowspec_send.py 192.168.50.1 65006 192.168.50.4 6 /tmp/bgp_bmp_flowspec_s6" in namespace "s6"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And BGP session in "z1" to "192.168.50.4" should eventually be "Established"
    And BGP session in "z1" to "192.168.50.5" should eventually be "Established"
    # What z1 holds, as its own command says it. Rule 1 is sent last.
    And show command "show bgp flowspec" in namespace "z1" should eventually contain "dst 10.27.1.0/24"
    And show command "show bgp flowspec" in namespace "z1" should eventually contain "[valid (as-path local)]"
    And show command "show bgp flowspec ipv6" in namespace "z1" should eventually contain "dst 2001:db8:27:1::/64"
    # The external neighbor's do not pass validation.
    And show command "show bgp flowspec ipv6" in namespace "z1" should eventually contain "[invalid (no unicast route)]"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_flowspec.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    # The neighbors, and what their OPENs say each session carries.
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2"
    And command "grep peer_up.peer=192.168.50.2 /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "rcvd_mp=1/133"
    And command "grep peer_up.peer=192.168.50.4 /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "rcvd_mp=2/133"
    # The OPEN nobody sent, of the Loc-RIB: the two families, and no word
    # of an IPv6 next hop for an IPv4 route (capability 5) — a flow
    # specification has no next hop.
    And command "grep peer_up.peer=0.0.0.0 /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "sent_caps=1,65 sent_mp=1/133,2/133"
    # What s4 sent, and what was left of it: the same, with no next hop.
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=empty next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre family=flowspec-ipv4 announce=[dst:10.27.2.0/24] as_path=empty next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre family=flowspec-ipv4 announce=[dst:10.27.3.0/24] as_path=empty next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=post family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=empty next_hop=none"
    # What s6 sent: IPv6 flow specifications, by way of its AS, that z1
    # holds as invalid — and reports.
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65006 bgp_id=192.168.50.4 time=zero view=pre family=flowspec-ipv6 announce=[dst:2001:db8:27:1::/64] as_path=65006 next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.4 time=zero view=post family=flowspec-ipv6 announce=[dst:2001:db8:27:1::/64] as_path=65006 next_hop=none"
    # Each RIB is closed for the family its session carries, and for no
    # other.
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre eor=flowspec-ipv4"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=post eor=flowspec-ipv4"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer=192.168.50.4 peer_type=0 as=65006 bgp_id=192.168.50.4 time=zero view=pre eor=flowspec-ipv6"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer=192.168.50.4 peer_type=0 as=65006 bgp_id=192.168.50.4 time=zero view=post eor=flowspec-ipv6"
    # The Loc-RIB: both families, each closed.
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=empty next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=flowspec-ipv6 announce=[dst:2001:db8:27:1::/64] as_path=65006 next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero eor=flowspec-ipv4"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero eor=flowspec-ipv6"
    # What the station holds: of each neighbor the family it sent, and of
    # the Loc-RIB both in one table.
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/flowspec routes=3 eor=flowspec-ipv4 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/flowspec routes=3 eor=flowspec-ipv4 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre/flowspec routes=3 eor=flowspec-ipv6 prefixes=[dst:2001:db8:27:1::/64],[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/post/flowspec routes=3 eor=flowspec-ipv6 prefixes=[dst:2001:db8:27:1::/64],[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/flowspec routes=6 eor=flowspec-ipv4,flowspec-ipv6 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24],[dst:2001:db8:27:1::/64],[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/flowspec route=[dst:2001:db8:27:1::/64] as_path=65006 next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should not contain "type=error"
    # What z2 is sent (RFC 8671): of the six flow specifications z1
    # holds, the one that may leave the AS and is valid, by way of z1's
    # AS. Its table is closed for both families the session carries; a
    # speaker that is sent nothing has an empty table, closed too. z2
    # holds what the station is told, and no other.
    And show command "show bgp flowspec" in namespace "z2" should eventually contain "dst 10.27.1.0/24"
    And show command "show bgp flowspec" in namespace "z2" should not contain "dst 10.27.2.0/24"
    And show command "show bgp flowspec ipv6" in namespace "z2" should eventually contain "(no flow specifications)"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.5 peer_type=0 as=65002 bgp_id=192.168.50.5 time=zero view=out family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=65001 next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer=192.168.50.5 peer_type=0 as=65002 bgp_id=192.168.50.5 time=zero view=out eor=flowspec-ipv4"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer=192.168.50.5 peer_type=0 as=65002 bgp_id=192.168.50.5 time=zero view=out eor=flowspec-ipv6"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.5/out/flowspec routes=1 eor=flowspec-ipv4,flowspec-ipv6 prefixes=[dst:10.27.1.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.5/out/flowspec route=[dst:10.27.1.0/24] as_path=65001 next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/flowspec routes=0 eor=flowspec-ipv4 prefixes=none"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out/flowspec routes=0 eor=flowspec-ipv6 prefixes=none"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: flowspec-ipv4 adj-rib-in-pre, flowspec-ipv4 adj-rib-in-post, flowspec-ipv4 loc-rib, flowspec-ipv4 adj-rib-out-post, flowspec-ipv6 adj-rib-in-pre, flowspec-ipv6 adj-rib-in-post, flowspec-ipv6 loc-rib, flowspec-ipv6 adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 12 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 1 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 6 routes"
    # The Statistics Reports count each family by itself.
    And command "cat /tmp/bgp_bmp_flowspec.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=6 loc_rib_1/133=3 loc_rib_2/133=3"
    And command "cat /tmp/bgp_bmp_flowspec.log.stats" in namespace "h1" should eventually contain "adj_rib_in=3 adj_rib_in_1/133=3"
    And command "cat /tmp/bgp_bmp_flowspec.log.stats" in namespace "h1" should eventually contain "adj_rib_in=3 adj_rib_in_2/133=3"
    # And what each neighbor is sent (RFC 8671 §6.2): per family (17),
    # and in all (15).
    And command "cat /tmp/bgp_bmp_flowspec.log.stats" in namespace "h1" should eventually contain "adj_rib_out_post=1 adj_rib_out_post_1/1=0 adj_rib_out_post_1/133=1 adj_rib_out_post_2/133=0"
    And command "cat /tmp/bgp_bmp_flowspec.log.stats" in namespace "h1" should eventually contain "adj_rib_out_post=0 adj_rib_out_post_1/133=0"

  # s4 sends its first flow specification again with another community.
  # The flow specification is the same route, and its attributes are
  # others: it is told again, in both RIBs of s4 and in the Loc-RIB.
  Scenario: A flow specification whose attributes change is told again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_flowspec_s4.noadv1" in namespace "s4"
    Then command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=set view=pre family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=empty next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=empty next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=empty next_hop=none"
    # With NO_ADVERTISE it goes to no neighbor: z1 withdraws it from z2,
    # and the station is told that z2 is sent nothing now.
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.5 time=set view=out family=flowspec-ipv4 withdraw=[dst:10.27.1.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.5/out/flowspec routes=0 eor=flowspec-ipv4,flowspec-ipv6 prefixes=none"
    And show command "show bgp flowspec" in namespace "z2" should eventually contain "(no flow specifications)"
    # The same route, not a fourth one.
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/flowspec routes=3 eor=flowspec-ipv4 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should not contain "type=error"

  # s6 withdraws its first flow specification — one z1 holds as invalid.
  # It is withdrawn from both RIBs of s6 and from the Loc-RIB, named by
  # its components, and counted no longer.
  Scenario: A withdrawn flow specification is withdrawn from every RIB
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_flowspec_s6.withdraw1" in namespace "s6"
    Then command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65006 bgp_id=192.168.50.4 time=set view=pre family=flowspec-ipv6 withdraw=[dst:2001:db8:27:1::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.4 time=set view=post family=flowspec-ipv6 withdraw=[dst:2001:db8:27:1::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=flowspec-ipv6 withdraw=[dst:2001:db8:27:1::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre/flowspec routes=2 eor=flowspec-ipv6 prefixes=[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/post/flowspec routes=2 eor=flowspec-ipv6 prefixes=[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/flowspec routes=5 eor=flowspec-ipv4,flowspec-ipv6 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24],[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=5 loc_rib_1/133=3 loc_rib_2/133=2"
    And command "cat /tmp/bgp_bmp_flowspec.log.stats" in namespace "h1" should eventually contain "adj_rib_in=2 adj_rib_in_2/133=2"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should not contain "type=error"

  # z1 ends its session with s4. A Peer Down ends both RIBs of the
  # neighbor: the station forgets its flow specifications without a
  # withdrawal. The Loc-RIB is another matter — its peer stays up, and
  # each flow specification that was s4's is withdrawn from it. What s6
  # sent stays.
  Scenario: The flow specifications of a neighbor that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.2 enabled false" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.2/"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=flowspec-ipv4 withdraw=[dst:10.27.1.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=flowspec-ipv4 withdraw=[dst:10.27.2.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=flowspec-ipv4 withdraw=[dst:10.27.3.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/flowspec routes=2 eor=flowspec-ipv4,flowspec-ipv6 prefixes=[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre/flowspec routes=2 eor=flowspec-ipv6 prefixes=[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=2 loc_rib_1/133=0 loc_rib_2/133=2"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should not contain "type=error"

  # When the session is back its flow specifications are told as changes,
  # and a table that fills that way is closed by no End-of-RIB. The
  # speaker that had the session ended with it: another one is started.
  Scenario: The flow specifications of a neighbor that comes back are told as changes
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.2 enabled true" in namespace "z1"
    And I spawn "timeout 600 python3 tests/scripts/bgp_flowspec_send.py 192.168.50.1 65001 192.168.50.2 4 /tmp/bgp_bmp_flowspec_s4 ibgp" in namespace "s4"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/flowspec routes=3 eor=none prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/flowspec routes=3 eor=none prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24]"
    # The new speaker's first flow specification has no community: z2 is
    # sent it again, which is told as a change to a table that stayed.
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.5 time=set view=out family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=65001 next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.5/out/flowspec routes=1 eor=flowspec-ipv4,flowspec-ipv6 prefixes=[dst:10.27.1.0/24]"
    And show command "show bgp flowspec" in namespace "z2" should eventually contain "dst 10.27.1.0/24"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/flowspec routes=5 eor=flowspec-ipv4,flowspec-ipv6 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24],[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should not contain "type=error"

  # BMP has no resume: a station that comes back is told everything again,
  # from the dump, and each table is closed again.
  Scenario: A station that restarts is sent every Flow Specification RIB again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_flowspec.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=empty next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/pre/flowspec routes=3 eor=flowspec-ipv4 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.4/post/flowspec routes=2 eor=flowspec-ipv6 prefixes=[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.5/out/flowspec routes=1 eor=flowspec-ipv4,flowspec-ipv6 prefixes=[dst:10.27.1.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/out/flowspec routes=0 eor=flowspec-ipv4 prefixes=none"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib/flowspec routes=5 eor=flowspec-ipv4,flowspec-ipv6 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24],[dst:2001:db8:27:2::/64],[dst:2001:db8:27:3::/64]"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 10 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 1 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 5 routes"

  # A station cannot be told that a RIB it was promised is no longer
  # coming, so a change to what is monitored ends the session
  # (Termination, reason 0). The two families are monitored one by one:
  # the next session promises nothing of IPv6, its dump is the IPv4 flow
  # specifications, and a flow specification s6 sends after that is not
  # told — z1 has it by then, and what s4 changes after it is told.
  Scenario: A family taken out of the configuration is no longer sent
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1 afi-safi flowspec-ipv6" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "type=termination reason=0"
    And show command "show bgp bmp" in namespace "z1" should eventually not contain "flowspec-ipv6"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=3 table=loc_rib/flowspec routes=3 eor=flowspec-ipv4 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.2/pre/flowspec routes=3 eor=flowspec-ipv4 prefixes=[dst:10.27.1.0/24],[dst:10.27.2.0/24],[dst:10.27.3.0/24]"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 6 routes"
    # What z2 is sent of the IPv4 family is told still, closed for that
    # family alone.
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.5/out/flowspec routes=1 eor=flowspec-ipv4 prefixes=[dst:10.27.1.0/24]"
    When I execute "touch /tmp/bgp_bmp_flowspec_s6.noadv1" in namespace "s6"
    Then show command "show bgp flowspec ipv6" in namespace "z1" should eventually contain "dst 2001:db8:27:1::/64"
    When I execute "touch /tmp/bgp_bmp_flowspec_s4.noadv1" in namespace "s4"
    Then command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=3 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=set view=pre family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=empty next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=3 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=flowspec-ipv4 announce=[dst:10.27.1.0/24] as_path=empty next_hop=none"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should eventually contain "conn=3 type=route_monitoring peer=192.168.50.5 peer_type=0 as=65002 bgp_id=192.168.50.5 time=set view=out family=flowspec-ipv4 withdraw=[dst:10.27.1.0/24]"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.5/out/flowspec routes=0 eor=flowspec-ipv4 prefixes=none"
    And command "grep conn=3 /tmp/bgp_bmp_flowspec.log" in namespace "h1" should not contain "flowspec-ipv6"
    And command "cat /tmp/bgp_bmp_flowspec.log.rib" in namespace "h1" should not contain "conn=3 table=192.168.50.4"
    And command "cat /tmp/bgp_bmp_flowspec.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # z1 is stopped first: the scripted speakers end with their sessions,
  # the station writes its tables when a session ends, and removing its
  # log is what stops it.
  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I execute "rm -f /tmp/bgp_bmp_flowspec.log /tmp/bgp_bmp_flowspec.log.close /tmp/bgp_bmp_flowspec.log.rib /tmp/bgp_bmp_flowspec.log.stats" in namespace "h1"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "s4"
    And I delete namespace "s6"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

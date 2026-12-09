@serial
@bgp_bmp_mup
Feature: BGP Monitoring Protocol — MUP (RFC 7854, draft-ietf-bess-mup-safi)
  As a network operator
  I want the router to send a monitoring station its Mobile User Plane
  routes, each under its route distinguisher and with what its route type
  says,
  so that the station sees which segments every PE announces and which
  tunnel each mobile session is on, and what the router made of them,
  without logging in to ask.

  `router bgp bmp target <name> afi-safi mup` shows a station the MUP
  routes of the RIBs named under it, as `afi-safi ipv4` shows the unicast
  ones. The one name is two address families, as it is under `router bgp
  afi-safi`: IPv4 MUP and IPv6 MUP, each a RIB of its own to the station,
  with its own End-of-RIB and its own counters. A MUP route is sent as a
  neighbor sends it: MP_REACH_NLRI of SAFI 85 and of the address family
  the route is of, the next hop it has in the table — an IPv4 or an IPv6
  address whichever the family — and the NLRI of the route type: an
  Interwork or a Direct Segment Discovery route, or a Type 1 Session
  Transformed route with the tunnel of its session. A route the router
  originates is in the Loc-RIB under the distinguisher of its VRF. A
  withdrawal names the route, and has zero where a session said its
  tunnel.

  `adj-rib-out-post` under `mup` shows a station what each neighbor is
  sent of both MUP families (RFC 8671), as it does for the unicast
  families (the feature bgp_bmp_adj_rib_out): the routes as they go
  out, under the neighbor's per-peer header with the O flag. The next
  hop is the one the neighbor is told — which is not the one the route
  has in the Loc-RIB. The station keeps them in a table
  `<neighbor>/out/mup`.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_mup.log, where a message
  about a MUP route has `family=ipv4-mup` or `family=ipv6-mup` — the
  station tells the two apart, whatever the router calls them — each
  route as `show bgp mup` writes its key (`[ISD][65001:10][10.0.1.0/24]`),
  and an announced session its `teid`, `qfi`, `endpoint` and `source`. The
  tables a station would hold are in /tmp/bgp_bmp_mup.log.rib: the MUP
  routes of a RIB, of both families, are the table named after it with
  `/mup` at the end (`192.168.50.2/pre/mup`, `loc_rib/mup`), each with a
  summary line whose `prefixes=` is the sorted list of what it holds, by
  distinguisher, and whose `eor=` names the families the table was closed
  for. A summary line matched whole therefore says what the table holds,
  no more and no less. A route of the initial dump has `time=zero`, a
  change has `time=set`.

  z2 is a MUP PE and a MUP controller. Its VRF N3 (distinguisher 65001:10)
  has an Interwork segment, 10.0.1.0/24; its VRF N6 (65001:20) a Direct
  segment; its VRF mobile-up (65001:100) the sessions `pfcp-inject`
  establishes on its PFCP listener, each a Type 1 Session Transformed
  route in the family of the address of the UE. z1 has a Direct segment
  of its own, in its VRF N6 (65001:21), by way of its controller address
  — an IPv6 next hop on an IPv4 MUP route. The router has no inbound
  policy for MUP: what z2 sent and what z1 left of it are the same
  routes, in two RIBs.

  Test Topology:
  ```
  ┌────────────────────────────────────────────────────────────────┐
  │                              br0                               │
  └─────────┬───────────────────────┬───────────────────────┬──────┘
       ┌────┴─────┐            ┌────┴─────┐            ┌────┴────┐
       │    z2    │            │    z1    │            │   h1    │
       │ AS 65001 │◀── iBGP ──▶│  (DUT)   │            │ station │
       │ .50.2/24 │  MUP, v4   │ AS 65001 │            │ BMP     │
       │ N3 N6 N9 │            │ .50.1/24 │            │ .50.3/24│
       │ mobile-up│            │  N3 N6   │            └────▲────┘
       │  MUP-C   │            └────┬─────┘                 │
       └────▲─────┘                 └──── BMP, TCP 5000 ────┘
            │ PFCP/N4, UDP 8805
       pfcp-inject (run in z2)
  ```

  # The station starts after the routers have converged, so everything it
  # is told at first comes from the dump. A session of a UE with an IPv6
  # address is established before that: the one IPv6 MUP route.
  Scenario: A session opens with the MUP routes of every RIB, a family at a time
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
    And show command "show bgp neighbor 192.168.50.2" in namespace "z1" should eventually contain "IPv6 MUP: advertised and received"
    When I execute "pfcp-inject --target 192.168.50.2 --port 8805 --ue-ipv6 2001:db8:5::5 --teid 0x100 --endpoint 10.0.0.1 --network-instance access" in namespace "z2"
    # What z1 holds, as its own command says it: the two segments and the
    # session of z2, and its own segment.
    Then show command "show bgp mup" in namespace "z1" should eventually contain "[ISD][65001:10][10.0.1.0/24]"
    And show command "show bgp mup" in namespace "z1" should eventually contain "[DSD][65001:20][192.168.50.2]"
    And show command "show bgp mup" in namespace "z1" should eventually contain "[ST1][65001:100][ue=2001:db8:5::/64][teid=256]"
    And show command "show bgp mup" in namespace "z1" should eventually contain "[DSD][65001:21][192.168.50.1]"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.1.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_mup.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    # z2 is a neighbor, and its OPENs say what its session carries: MUP of
    # both address families.
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2"
    And command "grep peer_up.peer=192.168.50.2 /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "rcvd_mp=1/1,1/85,2/85"
    # The OPEN nobody sent, of the Loc-RIB: the two families the one name
    # is, and that an IPv4 one may have an IPv6 next hop (capability 5).
    And command "grep peer_up.peer=0.0.0.0 /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "sent_caps=1,5,65 sent_mp=1/85,2/85"
    # What z2 sent of IPv4 MUP: its two segments.
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre family=ipv4-mup announce=[ISD][65001:10][10.0.1.0/24] as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre family=ipv4-mup announce=[DSD][65001:20][192.168.50.2] as_path=empty next_hop=192.168.50.2"
    # And of IPv6 MUP: the session, with its tunnel — the TEID, the QFI,
    # the gNB and the address of the UPF, which are no part of its key.
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre family=ipv6-mup announce=[ST1][65001:100][ue=2001:db8:5::/64] teid=256 qfi=0 endpoint=10.0.0.1 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    # No inbound policy: what was left of them is the same routes.
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=post family=ipv4-mup announce=[ISD][65001:10][10.0.1.0/24] as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=post family=ipv4-mup announce=[DSD][65001:20][192.168.50.2] as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=post family=ipv6-mup announce=[ST1][65001:100][ue=2001:db8:5::/64] teid=256 qfi=0 endpoint=10.0.0.1 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    # The unicast route is a route of another family.
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre announce=10.2.1.0/24 as_path=empty next_hop=192.168.50.2"
    # Each RIB is closed for each of the two families.
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre eor=ipv4-mup"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre eor=ipv6-mup"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=post eor=ipv4-mup"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=post eor=ipv6-mup"
    # The Loc-RIB: what z1 originates is in it under the distinguisher of
    # z1's VRF, by way of z1's controller address — an IPv6 next hop on an
    # IPv4 MUP route; what z1 learned is as it came.
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=ipv4-mup announce=[DSD][65001:21][192.168.50.1] as_path=empty next_hop=2001:db8::1"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=ipv4-mup announce=[ISD][65001:10][10.0.1.0/24] as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=ipv4-mup announce=[DSD][65001:20][192.168.50.2] as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=ipv6-mup announce=[ST1][65001:100][ue=2001:db8:5::/64] teid=256 qfi=0 endpoint=10.0.0.1 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero eor=ipv4-mup"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero eor=ipv6-mup"
    # What the station holds of z2: the MUP routes it sent and what was
    # left of them, of both families and closed for both, next to the one
    # unicast route.
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/mup routes=3 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/mup routes=3 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/mup route=[ST1][65001:100][ue=2001:db8:5::/64] teid=256 qfi=0 endpoint=10.0.0.1 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    # And of z1's Loc-RIB: the routes of four distinguishers in one table.
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup routes=4 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[DSD][65001:21][192.168.50.1],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup route=[DSD][65001:21][192.168.50.1] as_path=empty next_hop=2001:db8::1"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "type=error"
    # The router says the one name once.
    # What z2 is sent (RFC 8671): z1's Direct segment, by way of the
    # address z1 has on the session — where the Loc-RIB has z1's
    # controller address for the same route. Nothing z2 sent goes back to
    # it, and the table is closed for both families. z2 holds what the
    # station is told.
    And show command "show bgp mup" in namespace "z2" should eventually contain "[DSD][65001:21][192.168.50.1]"
    And show command "show bgp mup" in namespace "z2" should eventually contain "next-hop 192.168.50.1  weight 0"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=out family=ipv4-mup announce=[DSD][65001:21][192.168.50.1] as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=out eor=ipv4-mup"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=out eor=ipv6-mup"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/mup routes=1 eor=ipv4-mup,ipv6-mup prefixes=[DSD][65001:21][192.168.50.1]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/mup route=[DSD][65001:21][192.168.50.1] as_path=empty next_hop=192.168.50.1"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre, mup adj-rib-in-pre, mup adj-rib-in-post, mup loc-rib, mup adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 7 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 1 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 4 routes"
    # The Statistics Reports count each address family by itself.
    And command "cat /tmp/bgp_bmp_mup.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=4 loc_rib_1/85=3 loc_rib_2/85=1"
    And command "cat /tmp/bgp_bmp_mup.log.stats" in namespace "h1" should eventually contain "adj_rib_in=4 adj_rib_in_1/1=1 adj_rib_in_1/85=2 adj_rib_in_2/85=1"
    # And what z2 is sent (RFC 8671 §6.2): per family (17), and in all
    # (15).
    And command "cat /tmp/bgp_bmp_mup.log.stats" in namespace "h1" should eventually contain "adj_rib_out_post=1 adj_rib_out_post_1/1=0 adj_rib_out_post_1/85=1 adj_rib_out_post_2/85=0"

  # A session of a UE with an IPv4 address is a Type 1 Session Transformed
  # route of IPv4 MUP, told in both RIBs of z2 and in the Loc-RIB with its
  # tunnel. The key of the route is the UE: when the UE is given another
  # tunnel the same route is told again, with the new one. The controller
  # keeps one route for a UE, the tunnel of the session established last,
  # and deleting that session withdraws the route. `--delete` establishes
  # a session and deletes it: the third run establishes the second one's
  # tunnel again, which is no news to anybody, and the withdrawal is what
  # it adds. A withdrawn route is named by its key, with zero where its
  # tunnel was said, for which the station writes nothing — anything else
  # it would write as `withdraw_tunnel`.
  Scenario: A session is told with its tunnel, and again when the tunnel is another
    Given the test topology exists
    When I execute "pfcp-inject --target 192.168.50.2 --port 8805 --ue-ipv4 192.0.2.5 --teid 0x200 --endpoint 10.0.0.1 --network-instance access" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=set view=pre family=ipv4-mup announce=[ST1][65001:100][ue=192.0.2.5/32] teid=512 qfi=0 endpoint=10.0.0.1 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=ipv4-mup announce=[ST1][65001:100][ue=192.0.2.5/32] teid=512 qfi=0 endpoint=10.0.0.1 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv4-mup announce=[ST1][65001:100][ue=192.0.2.5/32] teid=512 qfi=0 endpoint=10.0.0.1 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    # The two sessions are under one distinguisher, one of each family.
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/mup routes=4 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=192.0.2.5/32],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/mup routes=4 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=192.0.2.5/32],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup routes=5 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[DSD][65001:21][192.168.50.1],[ST1][65001:100][ue=192.0.2.5/32],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.stats" in namespace "h1" should eventually contain "adj_rib_in=5 adj_rib_in_1/1=1 adj_rib_in_1/85=3 adj_rib_in_2/85=1"
    # Another tunnel for the UE: another TEID, another gNB.
    When I execute "pfcp-inject --target 192.168.50.2 --port 8805 --ue-ipv4 192.0.2.5 --teid 0x300 --endpoint 10.0.0.9 --seid 2 --network-instance access" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=ipv4-mup announce=[ST1][65001:100][ue=192.0.2.5/32] teid=768 qfi=0 endpoint=10.0.0.9 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=ipv4-mup announce=[ST1][65001:100][ue=192.0.2.5/32] teid=768 qfi=0 endpoint=10.0.0.9 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv4-mup announce=[ST1][65001:100][ue=192.0.2.5/32] teid=768 qfi=0 endpoint=10.0.0.9 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    # The same route, not a second one: the table has it with the tunnel
    # it has now.
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup route=[ST1][65001:100][ue=192.0.2.5/32] teid=768 qfi=0 endpoint=10.0.0.9 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/mup route=[ST1][65001:100][ue=192.0.2.5/32] teid=768 qfi=0 endpoint=10.0.0.9 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should not contain "table=loc_rib/mup routes=6"
    # The session is deleted.
    When I execute "pfcp-inject --target 192.168.50.2 --port 8805 --ue-ipv4 192.0.2.5 --teid 0x300 --endpoint 10.0.0.9 --seid 3 --delete --network-instance access" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=ipv4-mup withdraw=[ST1][65001:100][ue=192.0.2.5/32]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=ipv4-mup withdraw=[ST1][65001:100][ue=192.0.2.5/32]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv4-mup withdraw=[ST1][65001:100][ue=192.0.2.5/32]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/mup routes=3 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/mup routes=3 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup routes=4 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[DSD][65001:21][192.168.50.1],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "withdraw_tunnel="
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "type=error"

  # A segment is a route of the address family of its prefix: an Interwork
  # segment with an IPv6 prefix, which z2's VRF N9 is given, is an IPv6 MUP
  # route, told in the three RIBs and counted there, and withdrawn from
  # them by its key when the segment is taken away.
  Scenario: A segment announced and withdrawn is told in the family of its prefix
    Given the test topology exists
    When I apply command "set router bgp vrf N9 afi-safi mup segment interwork prefix 2001:db8:a::/48" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=ipv6-mup announce=[ISD][65001:30][2001:db8:a::/48] as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=ipv6-mup announce=[ISD][65001:30][2001:db8:a::/48] as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv6-mup announce=[ISD][65001:30][2001:db8:a::/48] as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/mup routes=4 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ISD][65001:30][2001:db8:a::/48],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup routes=5 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[DSD][65001:21][192.168.50.1],[ISD][65001:30][2001:db8:a::/48],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=5 loc_rib_1/85=3 loc_rib_2/85=2"
    And command "cat /tmp/bgp_bmp_mup.log.stats" in namespace "h1" should eventually contain "adj_rib_in=5 adj_rib_in_1/1=1 adj_rib_in_1/85=2 adj_rib_in_2/85=2"
    When I apply command "delete router bgp vrf N9 afi-safi mup segment interwork" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=ipv6-mup withdraw=[ISD][65001:30][2001:db8:a::/48]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=ipv6-mup withdraw=[ISD][65001:30][2001:db8:a::/48]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv6-mup withdraw=[ISD][65001:30][2001:db8:a::/48]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/mup routes=3 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/mup routes=3 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup routes=4 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[DSD][65001:21][192.168.50.1],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "type=error"

  # A segment of z1 itself is a route of z1's own: no neighbor sent it, so
  # it is told in the Loc-RIB, under the distinguisher of z1's VRF and by
  # way of z1's controller address, and nothing is said of it in what z2
  # sent. z1 sends it to z2 — by way of its address on the session — so
  # it is told in what z2 is sent too, and taken out of it with the
  # segment.
  Scenario: A route the router originates is told in the Loc-RIB, and in what the neighbor is sent
    Given the test topology exists
    When I apply command "set router bgp vrf N3 afi-safi mup segment interwork prefix 10.0.9.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv4-mup announce=[ISD][65001:11][10.0.9.0/24] as_path=empty next_hop=2001:db8::1"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup routes=5 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[ISD][65001:11][10.0.9.0/24],[DSD][65001:20][192.168.50.2],[DSD][65001:21][192.168.50.1],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/mup routes=3 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And show command "show bgp mup" in namespace "z2" should eventually contain "[ISD][65001:11][10.0.9.0/24]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=out family=ipv4-mup announce=[ISD][65001:11][10.0.9.0/24] as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/mup routes=2 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:11][10.0.9.0/24],[DSD][65001:21][192.168.50.1]"
    When I apply command "delete router bgp vrf N3 afi-safi mup segment interwork" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv4-mup withdraw=[ISD][65001:11][10.0.9.0/24]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=out family=ipv4-mup withdraw=[ISD][65001:11][10.0.9.0/24]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/mup routes=1 eor=ipv4-mup,ipv6-mup prefixes=[DSD][65001:21][192.168.50.1]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup routes=4 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[DSD][65001:21][192.168.50.1],[ST1][65001:100][ue=2001:db8:5::/64]"
    # Nothing was said of it in what z2 sent, before the withdrawal or
    # after.
    And command "grep view=p /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "65001:11"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "type=error"

  # z2 closes its session. A Peer Down ends both RIBs of the neighbor, the
  # MUP routes of both families with the unicast one: the station forgets
  # them without a withdrawal. The Loc-RIB is another matter — its peer
  # stays up, and each route that was z2's is withdrawn from it, in its
  # family. What z1 originates stays.
  Scenario: The MUP routes of a neighbor that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.2/"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv4-mup withdraw=[ISD][65001:10][10.0.1.0/24]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv4-mup withdraw=[DSD][65001:20][192.168.50.2]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=ipv6-mup withdraw=[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup routes=1 eor=ipv4-mup,ipv6-mup prefixes=[DSD][65001:21][192.168.50.1]"
    And command "cat /tmp/bgp_bmp_mup.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=1 loc_rib_1/85=1 loc_rib_2/85=0"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "withdraw_tunnel="
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "type=error"

  # When the session is back its routes are told as changes, and a table
  # that fills that way is closed by no End-of-RIB.
  Scenario: The MUP routes of a neighbor that comes back are told as changes
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/mup routes=3 eor=none prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/mup routes=3 eor=none prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=none prefixes=10.2.1.0/24"
    # What z2 is sent anew is told as changes too.
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/mup routes=1 eor=none prefixes=[DSD][65001:21][192.168.50.1]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/mup routes=4 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[DSD][65001:21][192.168.50.1],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=ipv6-mup announce=[ST1][65001:100][ue=2001:db8:5::/64] teid=256 qfi=0 endpoint=10.0.0.1 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "type=error"

  # BMP has no resume: a station that comes back is told everything again,
  # from the dump, and each table is closed again, for both families.
  Scenario: A station that restarts is sent every MUP RIB again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_mup.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre family=ipv6-mup announce=[ST1][65001:100][ue=2001:db8:5::/64] teid=256 qfi=0 endpoint=10.0.0.1 source=192.168.50.2 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/pre/mup routes=3 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/post/mup routes=3 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[ST1][65001:100][ue=2001:db8:5::/64]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/out/mup routes=1 eor=ipv4-mup,ipv6-mup prefixes=[DSD][65001:21][192.168.50.1]"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib/mup routes=4 eor=ipv4-mup,ipv6-mup prefixes=[ISD][65001:10][10.0.1.0/24],[DSD][65001:20][192.168.50.2],[DSD][65001:21][192.168.50.1],[ST1][65001:100][ue=2001:db8:5::/64]"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 7 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 1 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 4 routes"

  # A station cannot be told that a RIB it was promised is no longer
  # coming, so a change to what is monitored ends the session (Termination,
  # reason 0). `mup` is taken out whole, both families with the one name.
  # The next session promises nothing of MUP: the dump is the one unicast
  # route, and a segment z2 announces after that is not told — z1 has its
  # route by then, and the unicast route z2 announces after it is told.
  Scenario: MUP taken out of the configuration is no longer sent
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1 afi-safi mup" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should eventually contain "type=termination reason=0"
    And show command "show bgp bmp" in namespace "z1" should eventually not contain "mup adj-rib-in-pre"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 1 routes"
    When I apply command "set router bgp vrf N9 afi-safi mup segment interwork prefix 2001:db8:b::/48" in namespace "z2"
    Then show command "show bgp mup" in namespace "z1" should eventually contain "[ISD][65001:30][2001:db8:b::/48]"
    When I apply command "set router bgp afi-safi ipv4 network 10.2.9.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.2/pre routes=2 eor=ipv4 prefixes=10.2.1.0/24,10.2.9.0/24"
    # Nor is what z2 is sent of MUP.
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should not contain "conn=3 table=192.168.50.2/out"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "2001:db8:b::/48"
    And command "cat /tmp/bgp_bmp_mup.log.rib" in namespace "h1" should not contain "conn=3 table=loc_rib"
    And command "cat /tmp/bgp_bmp_mup.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # z1 is stopped first: the station writes its tables when a session
  # ends, and removing its log is what stops it.
  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I execute "rm -f /tmp/bgp_bmp_mup.log /tmp/bgp_bmp_mup.log.close /tmp/bgp_bmp_mup.log.rib /tmp/bgp_bmp_mup.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

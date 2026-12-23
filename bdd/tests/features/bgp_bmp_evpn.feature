@serial
@bgp_bmp_evpn
Feature: BGP Monitoring Protocol — EVPN (RFC 7854, RFC 7432)
  As a network operator
  I want the router to send a monitoring station its EVPN routes, each
  under its route distinguisher and with what its route type says,
  so that the station sees which MAC addresses, flood lists and prefixes
  every PE of an overlay announces, and what the router made of them,
  without logging in to ask.

  `router bgp bmp target <name> afi-safi evpn` shows a station the EVPN
  routes of the RIBs named under it, as `afi-safi ipv4` shows the unicast
  ones. An EVPN route is sent as a neighbor sends it (RFC 7432 §7):
  MP_REACH_NLRI of AFI 25 and SAFI 70, the next hop the address of the
  PE, and the NLRI of the route type — a MAC/IP route (type 2) with its
  label, which is the VNI where the overlay is VXLAN, an Inclusive
  Multicast route (type 3), an IP Prefix route (type 5) with the label of
  its VRF. A route the router learned has the next hop it came with; one
  the router originates is in the Loc-RIB under the router's own
  distinguisher. A withdrawal names the route, and has zero where the
  path that is gone had a label.

  `adj-rib-out-post` under `evpn` shows a station what each neighbor is
  sent of EVPN (RFC 8671), as it does for the unicast families (the
  feature bgp_bmp_adj_rib_out): the routes as they go out, under the
  neighbor's per-peer header with the O flag. The station keeps them in
  a table `<neighbor>/out/evpn`.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_evpn.log, where a message
  about an EVPN route has `family=evpn`, each route behind its
  distinguisher as `show bgp evpn` writes its key
  (`[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02]`), and an
  announcement the `label` of each route that has one. The tables a
  station would hold are in /tmp/bgp_bmp_evpn.log.rib: the EVPN routes of
  a RIB are the table named after it with `/evpn` at the end
  (`192.168.50.2/pre/evpn`, `loc_rib/evpn`), each with a summary line
  whose `prefixes=` is the sorted list of what it holds, by distinguisher
  and then by route type. A summary line matched whole therefore says
  what the table holds, no more and no less. A route of the initial dump
  has `time=zero`, a change has `time=set`.

  z1 and z2 each have a VXLAN of VNI 10 on a bridge br10, with an access
  port host0: each originates the Inclusive Multicast route of the VNI
  under `<router-id>:10`, and a MAC/IP route for every station behind
  host0 — a static FDB row, so nothing ages. z2's vrf-blue (distinguisher
  65001:22, label 24000) originates 10.2.1.0/24 as an IP Prefix route,
  and z2 announces 10.2.1.0/24 a second time as a unicast route. z1's
  inbound policy for EVPN puts AS 65099 in front of the path of every
  route: what z2 sent has an empty path, what policy left of it and what
  z1 selected has 65099.

  Test Topology:
  ```
  ┌────────────────────────────────────────────────────────────────┐
  │                              br0                               │
  └─────────┬───────────────────────┬───────────────────────┬──────┘
       ┌────┴─────┐            ┌────┴─────┐            ┌────┴────┐
       │    z2    │            │    z1    │            │   h1    │
       │ AS 65001 │◀── iBGP ──▶│  (DUT)   │            │ station │
       │ .50.2/24 │  EVPN, v4  │ AS 65001 │            │ BMP     │
       │  br10    │            │ .50.1/24 │            │ .50.3/24│
       │ vxlan10  │            │  br10    │            └────▲────┘
       │  host0   │            │ vxlan10  │                 │
       │ vrf-blue │            │  host0   │                 │
       └──────────┘            └────┬─────┘                 │
                                    └──── BMP, TCP 5000 ────┘
  ```

  # The station starts after the routers have converged, so everything it
  # is told at first comes from the dump.
  Scenario: A session opens with the EVPN routes of every RIB
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    # Each PE: a bridge with the VXLAN the configuration made, and a dummy
    # access port. A static row on the port is a station behind it.
    And I execute "ip link add br10 address 02:00:00:00:fe:01 type bridge" in namespace "z1"
    And I wait for interface "vxlan10" in namespace "z1"
    And I execute "ip link set vxlan10 master br10" in namespace "z1"
    And I execute "ip link set br10 up" in namespace "z1"
    And I execute "ip link add host0 address 02:00:00:00:0a:01 type dummy" in namespace "z1"
    And I execute "ip link set host0 master br10" in namespace "z1"
    And I execute "ip link set host0 up" in namespace "z1"
    And I execute "ip link add br10 address 02:00:00:00:fe:02 type bridge" in namespace "z2"
    And I wait for interface "vxlan10" in namespace "z2"
    And I execute "ip link set vxlan10 master br10" in namespace "z2"
    And I execute "ip link set br10 up" in namespace "z2"
    And I execute "ip link add host0 address 02:00:00:00:0a:02 type dummy" in namespace "z2"
    And I execute "ip link set host0 master br10" in namespace "z2"
    And I execute "ip link set host0 up" in namespace "z2"
    And I execute "bridge fdb add aa:bb:cc:dd:ee:01 dev host0 master static" in namespace "z1"
    And I execute "bridge fdb add aa:bb:cc:dd:ee:02 dev host0 master static" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    # What z1 holds, as its own command says it: the station and the flood
    # list of each PE, and the prefix of z2's VRF.
    And show command "show bgp evpn" in namespace "z1" should eventually contain "aa:bb:cc:dd:ee:02"
    And show command "show bgp evpn" in namespace "z1" should eventually contain "aa:bb:cc:dd:ee:01"
    And show command "show bgp evpn" in namespace "z1" should eventually contain "[3]:[0]:[32]:[192.168.50.2]"
    And show command "show bgp evpn" in namespace "z1" should eventually contain "[3]:[0]:[32]:[192.168.50.1]"
    And show command "show bgp evpn" in namespace "z1" should eventually contain "[5]:[0]:[24]:[10.2.1.0]"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.1.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_evpn.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    # z2 is a neighbor, and its OPENs say what its session carries.
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2"
    And command "grep peer_up.peer=192.168.50.2 /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "rcvd_mp=1/1,25/70"
    # The OPEN nobody sent, of the Loc-RIB: the one family the station is
    # shown of it.
    And command "grep peer_up.peer=0.0.0.0 /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "sent_caps=1,65 sent_mp=25/70"
    # What z2 sent, a route type at a time: the station behind it under the
    # VNI as its label, the flood list, which has no label, and the prefix
    # of its VRF under the VRF's distinguisher and label. The station writes
    # the three octets of the label field as one number: a VNI fills them,
    # and an MPLS label has the high-order 20 bits (RFC 9136 §3.1), so 24000
    # is 384000 (0x05dc00). Before policy the path is empty, after it 65099.
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre family=evpn announce=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02] label=10 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre family=evpn announce=[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2] as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre family=evpn announce=[65001:22][5]:[0]:[24]:[10.2.1.0] label=384000 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=post family=evpn announce=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02] label=10 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=post family=evpn announce=[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2] as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=post family=evpn announce=[65001:22][5]:[0]:[24]:[10.2.1.0] label=384000 as_path=65099 next_hop=192.168.50.2"
    # The unicast route of the prefix is a route of another family.
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre announce=10.2.1.0/24 as_path=empty next_hop=192.168.50.2"
    # Each RIB is closed for the family.
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre eor=evpn"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=post eor=evpn"
    # The Loc-RIB: what z1 originates is in it under z1's distinguisher,
    # by way of z1's own VTEP; what z1 learned is as policy left it.
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=evpn announce=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01] label=10 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=evpn announce=[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1] as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=evpn announce=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02] label=10 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=evpn announce=[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2] as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=evpn announce=[65001:22][5]:[0]:[24]:[10.2.1.0] label=384000 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero eor=evpn"
    # What the station holds of z2: the EVPN routes it sent and what policy
    # left of them, next to the one unicast route.
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/evpn route=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02] label=10 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/evpn route=[65001:22][5]:[0]:[24]:[10.2.1.0] label=384000 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/evpn route=[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2] as_path=65099 next_hop=192.168.50.2"
    # And of z1's Loc-RIB: the routes of three distinguishers in one table.
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn routes=5 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn route=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01] label=10 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "type=error"
    # What z2 is sent (RFC 8671): the two routes z1 originates, by way of
    # z1's VTEP, the MAC/IP route with the VNI. Nothing z2 sent goes back
    # to it. z2 holds what the station is told.
    And show command "show bgp evpn" in namespace "z2" should eventually contain "Route Distinguisher: 192.168.50.1:10"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "[2]:[0]:[48]:[aa:bb:cc:dd:ee:01]"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "[3]:[0]:[32]:[192.168.50.1]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=out family=evpn announce=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01] label=10 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=out eor=evpn"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/evpn routes=2 eor=evpn prefixes=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/evpn route=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01] label=10 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/evpn route=[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1] as_path=empty next_hop=192.168.50.1"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre, evpn adj-rib-in-pre, evpn adj-rib-in-post, evpn loc-rib, evpn adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 7 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 2 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 5 routes"
    # The Statistics Reports count each family of a RIB by itself.
    And command "cat /tmp/bgp_bmp_evpn.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=5 loc_rib_25/70=5"
    And command "cat /tmp/bgp_bmp_evpn.log.stats" in namespace "h1" should eventually contain "adj_rib_in=4 adj_rib_in_1/1=1 adj_rib_in_25/70=3"
    # And what z2 is sent (RFC 8671 §6.2): per family (17), and in all
    # (15).
    And command "cat /tmp/bgp_bmp_evpn.log.stats" in namespace "h1" should eventually contain "adj_rib_out_post=2 adj_rib_out_post_1/1=0 adj_rib_out_post_25/70=2"

  # A station that appears behind z2 is a MAC/IP route z2 announces: told
  # in both RIBs of z2 and in the Loc-RIB. When it goes the route is
  # withdrawn from the three, by its key: the label field of a withdrawn
  # route is zero, for which the station writes nothing — any other value
  # it would write as `withdraw_label`.
  Scenario: A MAC address announced and withdrawn is told as it happens
    Given the test topology exists
    When I execute "bridge fdb add aa:bb:cc:dd:ee:03 dev host0 master static" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=set view=pre family=evpn announce=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:03] label=10 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=evpn announce=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:03] label=10 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=evpn announce=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:03] label=10 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/evpn routes=4 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:03],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/evpn routes=4 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:03],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn routes=6 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:03],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    When I execute "bridge fdb del aa:bb:cc:dd:ee:03 dev host0 master" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=evpn withdraw=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:03]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=evpn withdraw=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:03]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=evpn withdraw=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:03]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn routes=5 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "withdraw_label="
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "type=error"

  # A station behind z1 itself is a route of z1's own: no neighbor sent it,
  # so it is told in the Loc-RIB, under z1's distinguisher and by way of
  # z1's VTEP, and what z2 sent is as it was. z1 sends it to z2, so it is
  # told in what z2 is sent too, and taken out of it when the station is
  # gone.
  Scenario: A route the router originates is told in the Loc-RIB, and in what the neighbor is sent
    Given the test topology exists
    When I execute "bridge fdb add aa:bb:cc:dd:ee:04 dev host0 master static" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=evpn announce=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:04] label=10 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn routes=6 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:04],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "[2]:[0]:[48]:[aa:bb:cc:dd:ee:04]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=out family=evpn announce=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:04] label=10 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/evpn routes=3 eor=evpn prefixes=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:04],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1]"
    When I execute "bridge fdb del aa:bb:cc:dd:ee:04 dev host0 master" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=evpn withdraw=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:04]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=out family=evpn withdraw=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:04]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/evpn routes=2 eor=evpn prefixes=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn routes=5 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "withdraw_label="
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "type=error"

  # Another route type: a second network of z2's VRF is a second IP Prefix
  # route under the VRF's distinguisher, with the VRF's label, and its
  # withdrawal names the prefix.
  Scenario: An IP Prefix route is told with the label of its VRF
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-blue afi-safi ipv4 network 10.2.2.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=evpn announce=[65001:22][5]:[0]:[24]:[10.2.2.0] label=384000 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=evpn announce=[65001:22][5]:[0]:[24]:[10.2.2.0] label=384000 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=evpn announce=[65001:22][5]:[0]:[24]:[10.2.2.0] label=384000 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/evpn routes=4 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[65001:22][5]:[0]:[24]:[10.2.2.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn routes=6 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[65001:22][5]:[0]:[24]:[10.2.2.0],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    When I apply command "delete router bgp vrf vrf-blue afi-safi ipv4 network 10.2.2.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=evpn withdraw=[65001:22][5]:[0]:[24]:[10.2.2.0]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=evpn withdraw=[65001:22][5]:[0]:[24]:[10.2.2.0]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=evpn withdraw=[65001:22][5]:[0]:[24]:[10.2.2.0]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn routes=5 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "withdraw_label="
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "type=error"

  # z2 closes its session. A Peer Down ends both RIBs of the neighbor, the
  # EVPN routes with the unicast one: the station forgets them without a
  # withdrawal. The Loc-RIB is another matter — its peer stays up, and
  # each route that was z2's is withdrawn from it. What z1 originates
  # stays.
  Scenario: The EVPN routes of a neighbor that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.2/"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=evpn withdraw=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=evpn withdraw=[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=evpn withdraw=[65001:22][5]:[0]:[24]:[10.2.1.0]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn routes=2 eor=evpn prefixes=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "type=error"

  # When the session is back its routes are told as changes, and a table
  # that fills that way is closed by no End-of-RIB.
  Scenario: The EVPN routes of a neighbor that comes back are told as changes
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/evpn routes=3 eor=none prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/evpn routes=3 eor=none prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=none prefixes=10.2.1.0/24"
    # What z2 is sent anew is told as changes too.
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/evpn routes=2 eor=none prefixes=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/evpn routes=5 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=evpn announce=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02] label=10 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "type=error"

  # BMP has no resume: a station that comes back is told everything again,
  # from the dump, and each table is closed again.
  Scenario: A station that restarts is sent every EVPN RIB again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_evpn.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre family=evpn announce=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02] label=10 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/pre/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/post/evpn routes=3 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/out/evpn routes=2 eor=evpn prefixes=[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1]"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib/evpn routes=5 eor=evpn prefixes=[65001:22][5]:[0]:[24]:[10.2.1.0],[192.168.50.1:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:01],[192.168.50.1:10][3]:[0]:[32]:[192.168.50.1],[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02],[192.168.50.2:10][3]:[0]:[32]:[192.168.50.2]"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 7 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 2 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 5 routes"

  # A station cannot be told that a RIB it was promised is no longer
  # coming, so a change to what is monitored ends the session (Termination,
  # reason 0). The next one promises nothing of EVPN: the dump is the one
  # unicast route, and a station that appears behind z2 after that is not
  # told — z1 has its route by then, and the unicast route z2 announces
  # after it is told.
  Scenario: EVPN taken out of the configuration is no longer sent
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1 afi-safi evpn" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should eventually contain "type=termination reason=0"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre"
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 1 routes"
    When I execute "bridge fdb add aa:bb:cc:dd:ee:05 dev host0 master static" in namespace "z2"
    Then show command "show bgp evpn" in namespace "z1" should eventually contain "aa:bb:cc:dd:ee:05"
    When I apply command "set router bgp afi-safi ipv4 network 10.2.9.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.2/pre routes=2 eor=ipv4 prefixes=10.2.1.0/24,10.2.9.0/24"
    # Nor is what z2 is sent of EVPN.
    And command "cat /tmp/bgp_bmp_evpn.log.rib" in namespace "h1" should not contain "conn=3 table=192.168.50.2/out"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "aa:bb:cc:dd:ee:05"
    And command "cat /tmp/bgp_bmp_evpn.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # z1 is stopped first: the station writes its tables when a session
  # ends, and removing its log is what stops it.
  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I execute "rm -f /tmp/bgp_bmp_evpn.log /tmp/bgp_bmp_evpn.log.close /tmp/bgp_bmp_evpn.log.rib /tmp/bgp_bmp_evpn.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

@serial
@bgp_bmp_vpn
Feature: BGP Monitoring Protocol — VPN-IPv4 and VPN-IPv6 (RFC 7854, RFC 4364, RFC 4659)
  As a network operator
  I want the router to send a monitoring station its VPN routes, each
  under its route distinguisher and with its label,
  so that the station sees what every VPN of a PE holds, and what a
  neighbor sent of it, without logging in to ask.

  `router bgp bmp target <name> afi-safi vpnv4` and `afi-safi vpnv6` show
  a station the VPN routes of the RIBs named under them, as `afi-safi
  ipv4` and `afi-safi ipv6` show the unicast ones. A VPN route is sent as
  a neighbor sends it (RFC 4364 §4.3.4): MP_REACH_NLRI of SAFI 128, with
  the label and the route distinguisher in front of the prefix. A route
  the router learned has the label and the next hop it came with; one a
  VRF of the router exports is in the Loc-RIB under the VRF's
  distinguisher, with the VRF's label. A withdrawal names no label.

  A VPN route is a prefix under a distinguisher: the same prefix under
  two distinguishers is two routes, and neither is the unicast route of
  that prefix.

  `adj-rib-out-post` under a VPN family shows a station what each
  neighbor is sent of it (RFC 8671), as it does for the unicast families
  (the feature bgp_bmp_adj_rib_out): the routes with the label and the
  next hop they go out with, under the neighbor's per-peer header with
  the O flag. The station keeps them in a table `<neighbor>/out/vpn`.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_vpn.log, where a message about
  a VPN route has `family=vpnv4` or `family=vpnv6`, each prefix behind its
  distinguisher (`[65001:21]10.2.1.0/24`), and an announcement the `label`
  of each prefix. The tables a station would hold are in
  /tmp/bgp_bmp_vpn.log.rib: the VPN routes of a RIB are the table named
  after it with `/vpn` at the end (`192.168.50.2/pre/vpn`, `loc_rib/vpn`),
  each with a summary line whose `prefixes=` is the sorted list of what it
  holds, by distinguisher and then by prefix. A summary line matched whole
  therefore says what the table holds, no more and no less. A route of the
  initial dump has `time=zero`, a change has `time=set`.

  z2's vrf-red (distinguisher 65001:21) exports 10.2.1.0/24, 10.2.2.0/24,
  10.2.3.0/24 and 2001:db8:2::/48; its vrf-blue (65001:22) exports
  10.2.1.0/24 again, and z2 announces 10.2.1.0/24 a third time as a
  unicast route. z1's inbound policy for VPN-IPv4 denies 10.2.2.0/24 and
  puts AS 65099 in front of the path of 10.2.3.0/24. z1's own vrf-red
  (65001:11) exports 10.1.1.0/24 and 2001:db8:1::/48. A router labels its
  VRFs in the order of their names, from 24000: on z2 vrf-blue is 24000
  and vrf-red 24001; z1 has a vrf-green between the two, so its vrf-red is
  24002. VPN-IPv6 is on a session of its own between the IPv6 addresses of
  z1 and z2: to the station that is one more neighbor, with an IPv6
  address.

  Test Topology:
  ```
  ┌────────────────────────────────────────────────────────────────┐
  │                              br0                               │
  └─────────┬───────────────────────┬───────────────────────┬──────┘
       ┌────┴─────┐            ┌────┴─────┐            ┌────┴────┐
       │    z2    │            │    z1    │            │   h1    │
       │ AS 65001 │◀── iBGP ──▶│  (DUT)   │            │ station │
       │ .50.2/24 │  VPNv4, v4 │ AS 65001 │            │ BMP     │
       │ ::2/64   │◀── iBGP ──▶│ .50.1/24 │            │ .50.3/24│
       │ vrf-red  │  VPNv6     │ ::1/64   │            └────▲────┘
       │ vrf-blue │            │ vrf-red  │                 │
       └──────────┘            │ vrf-blue │                 │
                               │ vrf-green│                 │
                               └────┬─────┘                 │
                                    └──── BMP, TCP 5000 ────┘
  ```

  # The station starts after the routers have converged, so everything it
  # is told at first comes from the dump.
  Scenario: A session opens with the VPN routes of every RIB
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I execute "ip -6 addr add 2001:db8:50::1/64 dev vz1ns nodad" in namespace "z1"
    And I execute "ip -6 addr add 2001:db8:50::2/64 dev vz2ns nodad" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:50::2" should eventually be "Established"
    # What z1 holds, as its own commands say it: the routes of both
    # distinguishers of z2, its own export, and nothing of the route policy
    # denied.
    And show command "show bgp vpnv4" in namespace "z1" should eventually contain "65001:22"
    And show command "show bgp vpnv4" in namespace "z1" should eventually contain "10.2.3.0/24"
    And show command "show bgp vpnv4" in namespace "z1" should eventually contain "10.1.1.0/24"
    And show command "show bgp vpnv6" in namespace "z1" should eventually contain "2001:db8:2::/48"
    And show command "show bgp vpnv6" in namespace "z1" should eventually contain "2001:db8:1::/48"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.1.0/24"
    And show command "show bgp vpnv4" in namespace "z1" should not contain "10.2.2.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_vpn.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    # Each session of z2 is a neighbor, and its OPENs say what it carries.
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=2001:db8:50::2 peer_type=0 as=65001 bgp_id=192.168.50.2"
    And command "grep peer_up.peer=192.168.50.2 /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "rcvd_mp=1/1,1/128"
    And command "grep peer_up.peer=2001:db8:50::2 /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "rcvd_mp=2/128"
    # The OPEN nobody sent, of the Loc-RIB: the families the station is
    # shown of it, and for the IPv4 one that a next hop may be IPv6 (5).
    And command "grep peer_up.peer=0.0.0.0 /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "sent_caps=1,5,65 sent_mp=1/128,2/128"
    # The route policy denied, as z2 sent it; the route policy changed,
    # before and after; the route of the other distinguisher, with the
    # label of the other VRF; the unicast route, which has neither.
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre family=vpnv4 announce=[65001:21]10.2.2.0/24 label=24001 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre family=vpnv4 announce=[65001:21]10.2.3.0/24 label=24001 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=post family=vpnv4 announce=[65001:21]10.2.3.0/24 label=24001 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre family=vpnv4 announce=[65001:22]10.2.1.0/24 label=24000 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=zero view=pre announce=10.2.1.0/24 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=2001:db8:50::2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre family=vpnv6 announce=[65001:21]2001:db8:2::/48 label=24001 as_path=empty next_hop=2001:db8:50::2"
    # Each RIB is closed for the VPN family its session carries.
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre eor=vpnv4"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=post eor=vpnv4"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer=2001:db8:50::2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre eor=vpnv6"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer=2001:db8:50::2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=post eor=vpnv6"
    # The Loc-RIB: what vrf-red of z1 exports is under its distinguisher,
    # with the label of the VRF — z1's, which is not the label z2 gave its
    # vrf-red; what z1 learned has the label and the next hop it came with.
    # The next hop of an exported route is what the router holds for it:
    # its router ID for VPN-IPv4, none for VPN-IPv6 — the address a
    # neighbor is told is written when the route is sent to it.
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=vpnv4 announce=[65001:11]10.1.1.0/24 label=24002 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=vpnv4 announce=[65001:21]10.2.3.0/24 label=24001 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=vpnv4 announce=[65001:22]10.2.1.0/24 label=24000 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=vpnv6 announce=[65001:11]2001:db8:1::/48 label=24002 as_path=empty next_hop=::"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero family=vpnv6 announce=[65001:21]2001:db8:2::/48 label=24001 as_path=empty next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero eor=vpnv4"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=zero eor=vpnv6"
    # What the station holds of z2: the VPN routes it sent and what policy
    # left of them, next to the one unicast route.
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/vpn routes=4 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.2.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/vpn routes=3 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/vpn route=[65001:22]10.2.1.0/24 label=24000 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/vpn route=[65001:21]10.2.3.0/24 label=24001 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/pre/vpn routes=1 eor=vpnv6 prefixes=[65001:21]2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/post/vpn routes=1 eor=vpnv6 prefixes=[65001:21]2001:db8:2::/48"
    # And of z1's Loc-RIB: the routes of three distinguishers, of both
    # families, in one table.
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=6 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]2001:db8:2::/48,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn route=[65001:11]10.1.1.0/24 label=24002 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn route=[65001:21]2001:db8:2::/48 label=24001 as_path=empty next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should not contain "type=error"
    # What z2 is sent (RFC 8671): the route z1's vrf-red exports, with
    # the label of the VRF and z1's address as its next hop — the address
    # that is written when the route is sent, which the Loc-RIB does not
    # have for VPN-IPv6. Nothing z2 sent goes back to it. z2 holds what
    # the station is told: the route under z1's distinguisher, with z1's
    # label.
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "Route Distinguisher: 65001:11"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "label=24002"
    And show command "show bgp vpnv6" in namespace "z2" should eventually contain "2001:db8:50::1"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=out family=vpnv4 announce=[65001:11]10.1.1.0/24 label=24002 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=out eor=vpnv4"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/vpn routes=1 eor=vpnv4 prefixes=[65001:11]10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/vpn route=[65001:11]10.1.1.0/24 label=24002 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/out/vpn routes=1 eor=vpnv6 prefixes=[65001:11]2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/out/vpn route=[65001:11]2001:db8:1::/48 label=24002 as_path=empty next_hop=2001:db8:50::1"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre, vpnv4 adj-rib-in-pre, vpnv4 adj-rib-in-post, vpnv4 loc-rib, vpnv4 adj-rib-out-post, vpnv6 adj-rib-in-pre, vpnv6 adj-rib-in-post, vpnv6 loc-rib, vpnv6 adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 10 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 2 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 6 routes"
    # The Statistics Reports count each family of a RIB by itself.
    And command "cat /tmp/bgp_bmp_vpn.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=6 loc_rib_1/128=4 loc_rib_2/128=2"
    And command "cat /tmp/bgp_bmp_vpn.log.stats" in namespace "h1" should eventually contain "adj_rib_in=5 adj_rib_in_1/1=1 adj_rib_in_1/128=4"
    And command "cat /tmp/bgp_bmp_vpn.log.stats" in namespace "h1" should eventually contain "adj_rib_in=1 adj_rib_in_2/128=1"
    # And what each neighbor is sent (RFC 8671 §6.2): per family (17),
    # and in all (15).
    And command "cat /tmp/bgp_bmp_vpn.log.stats" in namespace "h1" should eventually contain "adj_rib_out_post=1 adj_rib_out_post_1/1=0 adj_rib_out_post_1/128=1"
    And command "cat /tmp/bgp_bmp_vpn.log.stats" in namespace "h1" should eventually contain "adj_rib_out_post=1 adj_rib_out_post_2/128=1"

  # A new VPN route passes policy as it is: told in both RIBs of z2 and in
  # the Loc-RIB, under its distinguisher and with its label. Its withdrawal
  # takes it out of the three, and names no label: the label field of a
  # withdrawn route is 0x800000 (RFC 8277 §2.4), which the station writes
  # nothing for — any other value it would write as `withdraw_label`.
  Scenario: A VPN route announced and withdrawn is told as it happens
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-red afi-safi ipv4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=set view=pre family=vpnv4 announce=[65001:21]10.2.4.0/24 label=24001 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=vpnv4 announce=[65001:21]10.2.4.0/24 label=24001 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv4 announce=[65001:21]10.2.4.0/24 label=24001 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/vpn routes=5 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.2.0/24,[65001:21]10.2.3.0/24,[65001:21]10.2.4.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/vpn routes=4 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]10.2.4.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=7 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]10.2.4.0/24,[65001:21]2001:db8:2::/48,[65001:22]10.2.1.0/24"
    When I apply command "delete router bgp vrf vrf-red afi-safi ipv4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=vpnv4 withdraw=[65001:21]10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=vpnv4 withdraw=[65001:21]10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv4 withdraw=[65001:21]10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/vpn routes=4 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.2.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/vpn routes=3 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=6 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]2001:db8:2::/48,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should not contain "withdraw_label="
    # The same in IPv6, from the neighbor with the IPv6 address.
    When I apply command "set router bgp vrf vrf-red afi-safi ipv6 network 2001:db8:3::/48" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=2001:db8:50::2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=set view=pre family=vpnv6 announce=[65001:21]2001:db8:3::/48 label=24001 as_path=empty next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv6 announce=[65001:21]2001:db8:3::/48 label=24001 as_path=empty next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/post/vpn routes=2 eor=vpnv6 prefixes=[65001:21]2001:db8:2::/48,[65001:21]2001:db8:3::/48"
    When I apply command "delete router bgp vrf vrf-red afi-safi ipv6 network 2001:db8:3::/48" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=vpnv6 withdraw=[65001:21]2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=vpnv6 withdraw=[65001:21]2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv6 withdraw=[65001:21]2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/pre/vpn routes=1 eor=vpnv6 prefixes=[65001:21]2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=6 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]2001:db8:2::/48,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should not contain "withdraw_label="
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should not contain "type=error"

  # A network a VRF of z1 starts to export is a route of z1's own: no
  # neighbor sent it, so it is told in the Loc-RIB, under the VRF's
  # distinguisher and with the VRF's label, and what z2 sent is as it
  # was. z1 sends it to z2, so it is told in what z2 is sent too, and
  # taken out of it when z1 withdraws it.
  Scenario: A route a VRF exports is told in the Loc-RIB, and in what the neighbor is sent
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-red afi-safi ipv4 network 10.1.2.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv4 announce=[65001:11]10.1.2.0/24 label=24002 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=7 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]10.1.2.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]2001:db8:2::/48,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/vpn routes=4 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.2.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "10.1.2.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=out family=vpnv4 announce=[65001:11]10.1.2.0/24 label=24002 as_path=empty next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/vpn routes=2 eor=vpnv4 prefixes=[65001:11]10.1.1.0/24,[65001:11]10.1.2.0/24"
    When I apply command "delete router bgp vrf vrf-red afi-safi ipv4 network 10.1.2.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv4 withdraw=[65001:11]10.1.2.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=out family=vpnv4 withdraw=[65001:11]10.1.2.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/vpn routes=1 eor=vpnv4 prefixes=[65001:11]10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=6 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]2001:db8:2::/48,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should not contain "type=error"

  # 10.2.1.0/24 is three routes of z2: one under each of two
  # distinguishers, and a unicast one. z2's vrf-blue takes its route back:
  # it leaves the VPN tables, and the route of vrf-red and the unicast
  # route are as they were — each table is matched whole.
  Scenario: One prefix under two distinguishers is two routes
    Given the test topology exists
    When I apply command "delete router bgp vrf vrf-blue afi-safi ipv4 network 10.2.1.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=vpnv4 withdraw=[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv4 withdraw=[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/vpn routes=3 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.2.0/24,[65001:21]10.2.3.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/vpn routes=2 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=5 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"

  # The route of vrf-blue comes back, with the label it had: z2's vrf-blue
  # is the VRF it was.
  Scenario: The route of the second distinguisher comes back
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-blue afi-safi ipv4 network 10.2.1.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=pre family=vpnv4 announce=[65001:22]10.2.1.0/24 label=24000 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv4 announce=[65001:22]10.2.1.0/24 label=24000 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/vpn routes=4 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.2.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=6 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]2001:db8:2::/48,[65001:22]10.2.1.0/24"

  # z2 closes its IPv4 session. A Peer Down ends both RIBs of the
  # neighbor, the VPN routes with the unicast one: the station forgets
  # them without a withdrawal. The Loc-RIB is another matter — its peer
  # stays up, and each route that was z2's is withdrawn from it, under its
  # distinguisher. What z1 exports stays, and so does the session between
  # the IPv6 addresses.
  Scenario: The VPN routes of a neighbor that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.2/"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv4 withdraw=[65001:21]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=192.168.50.1 time=set family=vpnv4 withdraw=[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=3 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/pre/vpn routes=1 eor=vpnv6 prefixes=[65001:21]2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/post/vpn routes=1 eor=vpnv6 prefixes=[65001:21]2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should not contain "type=error"

  # When the session is back its routes are told as changes, and a table
  # that fills that way is closed by no End-of-RIB.
  Scenario: The VPN routes of a neighbor that comes back are told as changes
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/vpn routes=4 eor=none prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.2.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/vpn routes=3 eor=none prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=none prefixes=10.2.1.0/24"
    # What z2 is sent anew is told as changes too.
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/vpn routes=1 eor=none prefixes=[65001:11]10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/vpn routes=6 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]2001:db8:2::/48,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "bgp_id=192.168.50.2 time=set view=post family=vpnv4 announce=[65001:21]10.2.3.0/24 label=24001 as_path=65099 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should not contain "type=error"

  # BMP has no resume: a station that comes back is told everything again,
  # from the dump, and each table is closed again.
  Scenario: A station that restarts is sent every VPN RIB again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_vpn.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65001 bgp_id=192.168.50.2 time=zero view=pre family=vpnv4 announce=[65001:22]10.2.1.0/24 label=24000 as_path=empty next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/pre/vpn routes=4 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.2.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/post/vpn routes=3 eor=vpnv4 prefixes=[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:22]10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=2001:db8:50::2/pre/vpn routes=1 eor=vpnv6 prefixes=[65001:21]2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/out/vpn routes=1 eor=vpnv4 prefixes=[65001:11]10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=2001:db8:50::2/out/vpn routes=1 eor=vpnv6 prefixes=[65001:11]2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib/vpn routes=6 eor=vpnv4,vpnv6 prefixes=[65001:11]10.1.1.0/24,[65001:11]2001:db8:1::/48,[65001:21]10.2.1.0/24,[65001:21]10.2.3.0/24,[65001:21]2001:db8:2::/48,[65001:22]10.2.1.0/24"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 10 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 2 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 6 routes"

  # A station cannot be told that a RIB it was promised is no longer
  # coming, so a change to what is monitored ends the session (Termination,
  # reason 0). The next one promises nothing of VPN-IPv4: the Loc-RIB is
  # announced without the family, the dumps count the routes of the other
  # families alone, and a VPN-IPv4 route z2 announces after that is not
  # told — the VPN-IPv6 one announced after it is.
  Scenario: A VPN family taken out of the configuration is no longer sent
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1 afi-safi vpnv4" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "type=termination reason=0"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre, vpnv6 adj-rib-in-pre, vpnv6 adj-rib-in-post, vpnv6 loc-rib, vpnv6 adj-rib-out-post"
    And command "grep conn=3.type=peer_up.peer=0.0.0.0 /tmp/bgp_bmp_vpn.log" in namespace "h1" should eventually contain "sent_caps=1,65 sent_mp=2/128"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=3 table=loc_rib/vpn routes=2 eor=vpnv6 prefixes=[65001:11]2001:db8:1::/48,[65001:21]2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 3 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 1 routes"
    # What z2 is sent of VPN-IPv6 is told still; of VPN-IPv4, no more: the
    # session of the IPv6 addresses is dumped behind the other one.
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=3 table=2001:db8:50::2/out/vpn routes=1 eor=vpnv6 prefixes=[65001:11]2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should not contain "conn=3 table=192.168.50.2/out"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 2 routes"
    When I apply command "set router bgp vrf vrf-red afi-safi ipv4 network 10.2.5.0/24" in namespace "z2"
    Then show command "show bgp vpnv4" in namespace "z1" should eventually contain "10.2.5.0/24"
    When I apply command "set router bgp vrf vrf-red afi-safi ipv6 network 2001:db8:4::/48" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=3 table=2001:db8:50::2/pre/vpn routes=2 eor=vpnv6 prefixes=[65001:21]2001:db8:2::/48,[65001:21]2001:db8:4::/48"
    And command "cat /tmp/bgp_bmp_vpn.log.rib" in namespace "h1" should eventually contain "conn=3 table=loc_rib/vpn routes=3 eor=vpnv6 prefixes=[65001:11]2001:db8:1::/48,[65001:21]2001:db8:2::/48,[65001:21]2001:db8:4::/48"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should not contain "10.2.5.0/24"
    And command "cat /tmp/bgp_bmp_vpn.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # z1 is stopped first: the station writes its tables when a session
  # ends, and removing its log is what stops it.
  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I execute "rm -f /tmp/bgp_bmp_vpn.log /tmp/bgp_bmp_vpn.log.close /tmp/bgp_bmp_vpn.log.rib /tmp/bgp_bmp_vpn.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

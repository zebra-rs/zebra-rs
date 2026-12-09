@serial
@bgp_bmp_labeled
Feature: BGP Monitoring Protocol — labeled unicast (RFC 7854, RFC 8277)
  As a network operator
  I want the router to send a monitoring station its labeled-unicast
  routes, each with its label,
  so that the station sees which label a neighbor bound to a prefix, and
  which one the router forwards on, without logging in to ask.

  `router bgp bmp target <name> afi-safi label-v4` and `afi-safi label-v6`
  show a station the labeled routes of the RIBs named under them, as
  `afi-safi ipv4` and `afi-safi ipv6` show the unicast ones. A labeled
  route is sent as the neighbor sent it (RFC 8277): MP_REACH_NLRI of SAFI
  4, with the label in front of the prefix. A route the router originates
  is in its Loc-RIB with implicit null, the label it stands for; one it
  learned has the label the neighbor bound. A withdrawal names no label.

  The labeled routes of a RIB and its unicast routes are two tables: a
  prefix may be in both, and what happens to one says nothing of the
  other.

  `adj-rib-out-post` under a labeled family shows a station what each
  neighbor is sent of it (RFC 8671), as it does for the unicast families
  (the feature bgp_bmp_adj_rib_out): the routes with the label and the
  next hop they go out with, under the neighbor's per-peer header with
  the O flag. The station keeps them in a table `<neighbor>/out/label`.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_labeled.log, where a message
  about a labeled route has `family=label-v4` or `family=label-v6` and an
  announcement the `label` of each prefix. The tables a station would hold
  are in /tmp/bgp_bmp_labeled.log.rib: the labeled routes of a RIB are the
  table named after it with `/label` at the end (`192.168.50.2/pre/label`,
  `loc_rib/label`), each with a summary line whose `prefixes=` is the
  sorted list of what it holds. A summary line matched whole therefore
  says what the table holds, no more and no less. A route of the initial
  dump has `time=zero`, a change has `time=set`.

  z2 announces 10.2.1.0/24, 10.2.2.0/24 and 10.2.3.0/24 as labeled routes,
  and 10.2.1.0/24 as a unicast route too. z1's inbound policy for labeled
  unicast denies 10.2.2.0/24 and puts AS 65099 in front of the path of
  10.2.3.0/24. z3, behind z2, announces 10.3.1.0/24: z2 is in the path of
  its traffic, and sends it to z1 with a label of its own — 24000, the
  first of z2's dynamic labels — where its own routes have implicit null
  (3). IPv6 labeled unicast is on a session of its own between the IPv6
  addresses of z1 and z2: to the station that is one more neighbor, with
  an IPv6 address.

  Test Topology:
  ```
  ┌───────────────────────────────────────────────────────────────────┐
  │                               br0                                 │
  └──────┬──────────────────┬──────────────────┬──────────────────┬───┘
    ┌────┴────┐        ┌────┴────┐        ┌────┴────┐        ┌────┴────┐
    │   z3    │        │   z2    │        │   z1    │        │   h1    │
    │ AS65003 │◀─eBGP─▶│ AS65002 │◀─eBGP─▶│  (DUT)  │        │ station │
    │ .50.4/24│   LU   │ .50.2/24│ LU, v4 │ AS65001 │        │ BMP     │
    └─────────┘        │ ::2/64  │◀─eBGP─▶│ .50.1/24│        │ .50.3/24│
                       └─────────┘ LU, v6 │ ::1/64  │        └────▲────┘
                                          └────┬────┘             │
                                               └─ BMP, TCP 5000 ──┘
  ```

  # The station starts after the routers have converged, so everything it
  # is told at first comes from the dump. z2 has z3's route, and has bound
  # its label, before z1 is configured: the label is the first z2 binds.
  Scenario: A session opens with the labeled routes of every RIB
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.50.4/24" on bridge "br0"
    And I execute "ip -6 addr add 2001:db8:50::1/64 dev vz1ns nodad" in namespace "z1"
    And I execute "ip -6 addr add 2001:db8:50::2/64 dev vz2ns nodad" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z3.yaml" to namespace "z3"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z2" to "192.168.50.4" should eventually be "Established"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "10.3.1.0/24"
    When I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:50::2" should eventually be "Established"
    # What z1 holds, as its own command says it: z3's route with the label
    # z2 bound, and nothing of the route policy denied.
    And show command "show bgp labeled-unicast" in namespace "z1" should eventually contain "10.3.1.0/24"
    And show command "show bgp labeled-unicast" in namespace "z1" should eventually contain "24000"
    And show command "show bgp labeled-unicast" in namespace "z1" should eventually contain "10.2.3.0/24"
    And show command "show bgp labeled-unicast" in namespace "z1" should eventually contain "2001:db8:2::/48"
    And show command "show bgp labeled-unicast" in namespace "z1" should eventually contain "2001:db8:1::/48"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.1.0/24"
    And show command "show bgp labeled-unicast" in namespace "z1" should not contain "10.2.2.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_labeled.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    # Each session of z2 is a neighbor, and its OPENs say what it carries.
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=2001:db8:50::2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    And command "grep peer_up.peer=192.168.50.2 /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "rcvd_mp=1/1,1/4"
    And command "grep peer_up.peer=2001:db8:50::2 /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "rcvd_mp=2/4"
    # The OPEN nobody sent, of the Loc-RIB: the families the station is
    # shown of it, and for the IPv4 ones that a next hop may be IPv6 (5).
    And command "grep peer_up.peer=0.0.0.0 /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "sent_caps=1,5,65 sent_mp=1/1,1/4,2/4"
    # The route policy denied, as z2 sent it; the route policy changed,
    # before and after; z3's route with z2's label; the unicast route,
    # which has none.
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=pre family=label-v4 announce=10.2.2.0/24 label=3 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=pre family=label-v4 announce=10.2.3.0/24 label=3 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=post family=label-v4 announce=10.2.3.0/24 label=3 as_path=65099_65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=pre family=label-v4 announce=10.3.1.0/24 label=24000 as_path=65002_65003 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=zero view=pre announce=10.2.1.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=2001:db8:50::2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=pre family=label-v6 announce=2001:db8:2::/48 label=3 as_path=65002 next_hop=2001:db8:50::2"
    # Each RIB is closed for the labeled family its session carries.
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=pre eor=label-v4"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=post eor=label-v4"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer=2001:db8:50::2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=pre eor=label-v6"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer=2001:db8:50::2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=post eor=label-v6"
    # The Loc-RIB: what z1 originates has implicit null and no next hop,
    # what it learned has the label and the next hop it came with.
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1 time=zero family=label-v4 announce=10.1.1.0/24 label=3 as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=zero family=label-v4 announce=10.3.1.0/24 label=24000 as_path=65002_65003 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=zero family=label-v6 announce=2001:db8:1::/48 label=3 as_path=empty next_hop=::"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=zero eor=label-v4"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=zero eor=label-v6"
    # What the station holds of z2: the labeled routes it sent and what
    # policy left of them, next to the one unicast route.
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/label routes=4 eor=label-v4 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/label routes=3 eor=label-v4 prefixes=10.2.1.0/24,10.2.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/label route=10.3.1.0/24 label=24000 as_path=65002_65003 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/label route=10.2.3.0/24 label=3 as_path=65099_65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/pre/label routes=1 eor=label-v6 prefixes=2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/post/label routes=1 eor=label-v6 prefixes=2001:db8:2::/48"
    # And of z1's Loc-RIB: 10.2.1.0/24 twice, a unicast route and a
    # labeled one.
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label routes=6 eor=label-v4,label-v6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.3.0/24,10.3.1.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label route=10.3.1.0/24 label=24000 as_path=65002_65003 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label route=2001:db8:2::/48 label=3 as_path=65002 next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should not contain "type=error"
    # What z2 is sent (RFC 8671): the routes z1 originates, with implicit
    # null, z1's AS in the path and z1's address as the next hop — what
    # the Loc-RIB, where the route has no path and no neighbor, does not
    # say. Nothing z2 sent goes back to it. z2 holds what the station is
    # told.
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "10.1.1.0/24        192.168.50.1"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "2001:db8:1::/48    2001:db8:50::1"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=out family=label-v4 announce=10.1.1.0/24 label=3 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=out eor=label-v4"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/label routes=1 eor=label-v4 prefixes=10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/label route=10.1.1.0/24 label=3 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/out/label routes=1 eor=label-v6 prefixes=2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/out/label route=2001:db8:1::/48 label=3 as_path=65001 next_hop=2001:db8:50::1"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "label-v4 adj-rib-in-pre, label-v4 adj-rib-in-post, label-v4 loc-rib, label-v4 adj-rib-out-post, label-v6 adj-rib-in-pre, label-v6 adj-rib-in-post, label-v6 loc-rib, label-v6 adj-rib-out-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 10 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 2 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 7 routes"
    # The Statistics Reports count each family of a RIB by itself.
    And command "cat /tmp/bgp_bmp_labeled.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=7 loc_rib_1/1=1 loc_rib_1/4=4 loc_rib_2/4=2"
    And command "cat /tmp/bgp_bmp_labeled.log.stats" in namespace "h1" should eventually contain "adj_rib_in=5 adj_rib_in_1/1=1 adj_rib_in_1/4=4"
    And command "cat /tmp/bgp_bmp_labeled.log.stats" in namespace "h1" should eventually contain "adj_rib_in=1 adj_rib_in_2/4=1"
    # And what each neighbor is sent (RFC 8671 §6.2): per family (17),
    # and in all (15).
    And command "cat /tmp/bgp_bmp_labeled.log.stats" in namespace "h1" should eventually contain "adj_rib_out_post=1 adj_rib_out_post_1/1=0 adj_rib_out_post_1/4=1"
    And command "cat /tmp/bgp_bmp_labeled.log.stats" in namespace "h1" should eventually contain "adj_rib_out_post=1 adj_rib_out_post_2/4=1"

  # A new labeled route passes policy as it is: told in both RIBs of z2
  # and in the Loc-RIB, with its label. Its withdrawal takes it out of the
  # three, and names no label: the label field of a withdrawn route is
  # 0x800000 (RFC 8277 §2.4), which the station writes nothing for — any
  # other value it would write as `withdraw_label`.
  Scenario: A labeled route announced and withdrawn is told as it happens
    Given the test topology exists
    When I apply command "set router bgp afi-safi label-v4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set view=pre family=label-v4 announce=10.2.4.0/24 label=3 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post family=label-v4 announce=10.2.4.0/24 label=3 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=set family=label-v4 announce=10.2.4.0/24 label=3 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/label routes=5 eor=label-v4 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.4.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/label routes=4 eor=label-v4 prefixes=10.2.1.0/24,10.2.3.0/24,10.2.4.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label routes=7 eor=label-v4,label-v6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.3.0/24,10.2.4.0/24,10.3.1.0/24,2001:db8:1::/48,2001:db8:2::/48"
    When I apply command "delete router bgp afi-safi label-v4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre family=label-v4 withdraw=10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post family=label-v4 withdraw=10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=set family=label-v4 withdraw=10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/label routes=4 eor=label-v4 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/label routes=3 eor=label-v4 prefixes=10.2.1.0/24,10.2.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label routes=6 eor=label-v4,label-v6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.3.0/24,10.3.1.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should not contain "withdraw_label="
    # The same in IPv6, from the neighbor with the IPv6 address.
    When I apply command "set router bgp afi-safi label-v6 network 2001:db8:3::/48" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=2001:db8:50::2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set view=pre family=label-v6 announce=2001:db8:3::/48 label=3 as_path=65002 next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=set family=label-v6 announce=2001:db8:3::/48 label=3 as_path=65002 next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/post/label routes=2 eor=label-v6 prefixes=2001:db8:2::/48,2001:db8:3::/48"
    When I apply command "delete router bgp afi-safi label-v6 network 2001:db8:3::/48" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre family=label-v6 withdraw=2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post family=label-v6 withdraw=2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=set family=label-v6 withdraw=2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/pre/label routes=1 eor=label-v6 prefixes=2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label routes=6 eor=label-v4,label-v6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.3.0/24,10.3.1.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should not contain "withdraw_label="
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should not contain "type=error"

  # 10.2.1.0/24 is a unicast route of z2 and a labeled one. z2 takes the
  # unicast route back: it leaves the unicast tables, and the labeled
  # ones are as they were.
  Scenario: A unicast route and a labeled route of one prefix are two routes
    Given the test topology exists
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.1.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre withdraw=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=set withdraw=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=0 eor=ipv4 prefixes=none"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=0 eor=ipv4 prefixes=none"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/label routes=4 eor=label-v4 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label routes=6 eor=label-v4,label-v6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.3.0/24,10.3.1.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And show command "show bgp labeled-unicast" in namespace "z1" should contain "10.2.1.0/24"
    When I apply command "set router bgp afi-safi ipv4 network 10.2.1.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre announce=10.2.1.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label routes=6 eor=label-v4,label-v6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.3.0/24,10.3.1.0/24,2001:db8:1::/48,2001:db8:2::/48"

  # A labeled route z1 starts to originate is sent to z2: it is told in
  # what z2 is sent, and its withdrawal takes it out.
  Scenario: A labeled route the router originates is told in what the neighbor is sent
    Given the test topology exists
    When I apply command "set router bgp afi-safi label-v4 network 10.1.2.0/24" in namespace "z1"
    Then show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "10.1.2.0/24        192.168.50.1"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out family=label-v4 announce=10.1.2.0/24 label=3 as_path=65001 next_hop=192.168.50.1"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/label routes=2 eor=label-v4 prefixes=10.1.1.0/24,10.1.2.0/24"
    When I apply command "delete router bgp afi-safi label-v4 network 10.1.2.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=out family=label-v4 withdraw=10.1.2.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/label routes=1 eor=label-v4 prefixes=10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label routes=6 eor=label-v4,label-v6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.3.0/24,10.3.1.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually not contain "10.1.2.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should not contain "type=error"

  # z2 closes its IPv4 session. A Peer Down ends both RIBs of the
  # neighbor, the labeled routes with the unicast ones: the station
  # forgets them without a withdrawal. The Loc-RIB is another matter —
  # its peer stays up, and each route that was z2's is withdrawn from it.
  # The session between the IPv6 addresses is as it was. When the session
  # is back its routes are told as changes, and a table that fills that
  # way is closed by no End-of-RIB.
  Scenario: The labeled routes of a neighbor that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.2/"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=set family=label-v4 withdraw=10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label routes=3 eor=label-v4,label-v6 prefixes=10.1.1.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/pre/label routes=1 eor=label-v6 prefixes=2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=2001:db8:50::2/post/label routes=1 eor=label-v6 prefixes=2001:db8:2::/48"
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre/label routes=4 eor=none prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post/label routes=3 eor=none prefixes=10.2.1.0/24,10.2.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=none prefixes=10.2.1.0/24"
    # What z2 is sent anew is told as changes too.
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/out/label routes=1 eor=none prefixes=10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/label routes=6 eor=label-v4,label-v6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.3.0/24,10.3.1.0/24,2001:db8:1::/48,2001:db8:2::/48"
    # z2 never lost z3's route: it comes back with the label it had.
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre family=label-v4 announce=10.3.1.0/24 label=24000 as_path=65002_65003 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "peer_type=3 as=65001 bgp_id=1.1.1.1 time=set family=label-v4 announce=10.3.1.0/24 label=24000 as_path=65002_65003 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should not contain "type=error"

  # BMP has no resume: a station that comes back is told everything again,
  # from the dump, and each table is closed again.
  Scenario: A station that restarts is sent every labeled RIB again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_labeled.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=pre family=label-v4 announce=10.3.1.0/24 label=24000 as_path=65002_65003 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/pre/label routes=4 eor=label-v4 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/post/label routes=3 eor=label-v4 prefixes=10.2.1.0/24,10.2.3.0/24,10.3.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=2 table=2001:db8:50::2/pre/label routes=1 eor=label-v6 prefixes=2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/out/label routes=1 eor=label-v4 prefixes=10.1.1.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=2 table=2001:db8:50::2/out/label routes=1 eor=label-v6 prefixes=2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib/label routes=6 eor=label-v4,label-v6 prefixes=10.1.1.0/24,10.2.1.0/24,10.2.3.0/24,10.3.1.0/24,2001:db8:1::/48,2001:db8:2::/48"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 10 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 2 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 7 routes"

  # A station cannot be told that a RIB it was promised is no longer
  # coming, so a change to what is monitored ends the session (Termination,
  # reason 0). The next one promises nothing of IPv4 labeled unicast: the
  # Loc-RIB is announced without the family, the dumps count the routes
  # of the other families alone, and a labeled route z2 announces after
  # that is not told — the IPv6 one announced after it is.
  Scenario: A labeled family taken out of the configuration is no longer sent
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1 afi-safi label-v4" in namespace "z1"
    Then command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "type=termination reason=0"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre, ipv4 loc-rib, label-v6 adj-rib-in-pre, label-v6 adj-rib-in-post, label-v6 loc-rib, label-v6 adj-rib-out-post"
    And command "grep conn=3.type=peer_up.peer=0.0.0.0 /tmp/bgp_bmp_labeled.log" in namespace "h1" should eventually contain "sent_caps=1,5,65 sent_mp=1/1,2/4"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=3 table=loc_rib/label routes=2 eor=label-v6 prefixes=2001:db8:1::/48,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=3 table=192.168.50.2/pre routes=1 eor=ipv4 prefixes=10.2.1.0/24"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 3 routes"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-Out: initial dump complete, 1 routes"
    # What z2 is sent of IPv6 labeled unicast is told still; of IPv4, no
    # more: the session of the IPv6 addresses is dumped behind the other.
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=3 table=2001:db8:50::2/out/label routes=1 eor=label-v6 prefixes=2001:db8:1::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should not contain "conn=3 table=192.168.50.2/out"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Loc-RIB: initial dump complete, 3 routes"
    When I apply command "set router bgp afi-safi label-v4 network 10.2.5.0/24" in namespace "z2"
    Then show command "show bgp labeled-unicast" in namespace "z1" should eventually contain "10.2.5.0/24"
    When I apply command "set router bgp afi-safi label-v6 network 2001:db8:4::/48" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=3 table=2001:db8:50::2/pre/label routes=2 eor=label-v6 prefixes=2001:db8:2::/48,2001:db8:4::/48"
    And command "cat /tmp/bgp_bmp_labeled.log.rib" in namespace "h1" should eventually contain "conn=3 table=loc_rib/label routes=3 eor=label-v6 prefixes=2001:db8:1::/48,2001:db8:2::/48,2001:db8:4::/48"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should not contain "announce=10.2.5.0/24"
    And command "cat /tmp/bgp_bmp_labeled.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # z1 is stopped first: the station writes its tables when a session
  # ends, and removing its log is what stops it.
  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I execute "rm -f /tmp/bgp_bmp_labeled.log /tmp/bgp_bmp_labeled.log.close /tmp/bgp_bmp_labeled.log.rib /tmp/bgp_bmp_labeled.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

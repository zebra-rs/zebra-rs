@serial
@bgp_bmp_link_state
Feature: BGP Monitoring Protocol — BGP Link-State (RFC 7854, RFC 9069, RFC 9552)
  As a network operator
  I want the router to send a monitoring station the Link-State objects
  its neighbors send it and the ones it selected, its own among them,
  so that the station sees the topologies the router knows and where it
  has each part of them from, without logging in to ask.

  `router bgp bmp target <name> afi-safi link-state` shows a station the
  BGP Link-State objects (AFI 16388, SAFI 71) of the RIBs named under
  it, as `afi-safi ipv4` shows the unicast routes. An object — a node, a
  link, a prefix — is sent as a neighbor sends it: MP_REACH_NLRI of the
  family with the description that names the object, and what the
  object is like — the metric of a link, of a prefix — in the BGP-LS
  Attribute (type 29) among the attributes. The router has no inbound
  policy for Link-State: what a neighbor sent and what was left of it
  are the same objects, in two RIBs. The Loc-RIB has more than the
  neighbors' RIBs together: the objects the router originates, which
  IS-IS hands to BGP from its database, are in it and in no neighbor's
  RIB. They have no next hop — a station is sent `0.0.0.0` — and an AS
  path with nothing in it.

  `adj-rib-out-post` under `link-state` shows a station what each
  neighbor is sent of the family (RFC 8671), as it does for the unicast
  families (the feature bgp_bmp_adj_rib_out), under the neighbor's
  per-peer header with the O flag: the objects the router originates,
  as they go out — with the next hop the neighbor is told, which is the
  router's identifier, and the router's AS in the path. The station
  keeps them in a table `<neighbor>/out/link-state`.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_link_state.log, where a
  message about Link-State has `family=link-state`, each object as its
  kind, its protocol and its descriptors in brackets
  (`[link][isis-l2][0000.0000.0001][0000.0000.0002]`, a link by its two
  ends), and `ls_attr=` with the TLVs of the BGP-LS Attribute, each as
  its type and its value in hexadecimal (`1095:00000a` is an IGP metric
  of 10, `1155:0000000a` a prefix metric of 10) or `none`. The tables a
  station would hold are in /tmp/bgp_bmp_link_state.log.rib: the objects
  of a RIB are the table named after it with `/link-state` at the end
  (`192.168.50.4/pre/link-state`, `loc_rib/link-state`), each with a
  summary line whose `prefixes=` is the sorted list of what it holds —
  nodes, then links, then prefixes — and whose `eor=` says whether the
  table was closed. A summary line matched whole therefore says what
  the table holds, no more and no less. A route of the initial dump has
  `time=zero`, a change has `time=set`.

  ls1 is the router that is monitored. It runs IS-IS with ls2, and
  originates the objects of that topology: two nodes, the link between
  them in each direction, and the prefix of the link as each of the two
  announces it. ls3, in AS 65072, runs IS-IS with ls4 — another
  topology of the same shape — and sends ls1 its objects over BGP. ls2
  and ls4 run no BGP.

  Test Topology:
  ```
     ┌──────────┐  IS-IS  ┌──────────┐       ┌──────────┐  IS-IS  ┌──────────┐
     │   ls2    │─────────│   ls1    │       │   ls3    │─────────│   ls4    │
     │  ...0002 │ .71.0/30│  (DUT)   │       │ AS 65072 │ .72.0/30│  ...0004 │
     └──────────┘         │ AS 65071 │       │  ...0003 │         └──────────┘
                          │  ...0001 │◀─eBGP─│ .50.4/24 │
                          │ .50.1/24 │  link-└────┬─────┘
                          └────┬─────┘  state     │
  ┌────────────────────────────┴──────────────────┴──────────┬─────────────┐
  │                              br0                         │             │
  └──────────────────────────────────────────────────────────┼─────────────┘
                               BMP, TCP 5000            ┌────┴────┐
                          ls1 ─────────────────────────▶│   h1    │
                                                        │ station │
                                                        │ .50.3/24│
                                                        └─────────┘
  ```

  # The station starts after both topologies are whole in ls1's table, so
  # everything it is told at first comes from the dump.
  Scenario: A session opens with the Link-State objects of every RIB
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "ls1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "ls2"
    And I create namespace "ls3" with IP "192.168.50.4/24" on bridge "br0"
    And I create namespace "ls4"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I connect namespace "ls1" interface "ls1-ls2" to namespace "ls2" interface "ls2-ls1"
    And I connect namespace "ls3" interface "ls3-ls4" to namespace "ls4" interface "ls4-ls3"
    And I start zebra-rs in namespace "ls1"
    And I start zebra-rs in namespace "ls2"
    And I start zebra-rs in namespace "ls3"
    And I start zebra-rs in namespace "ls4"
    And I apply config "ls1.yaml" to namespace "ls1"
    And I apply config "ls2.yaml" to namespace "ls2"
    And I apply config "ls3.yaml" to namespace "ls3"
    And I apply config "ls4.yaml" to namespace "ls4"
    Then show command "show isis neighbor" in namespace "ls1" should eventually contain "ls2"
    And show command "show isis neighbor" in namespace "ls3" should eventually contain "ls4"
    And BGP session in "ls1" to "192.168.50.4" should eventually be "Established"
    # What ls1 holds, as its own command says it: its own topology, from
    # nobody, and the one ls3 sent. The far end's link and prefix are the
    # last of each to be known.
    And show command "show bgp link-state" in namespace "ls1" should eventually contain "Link proto=IsisL2 [router-id 0000.0000.0002] -> [router-id 0000.0000.0001]   from 0.0.0.0"
    And show command "show bgp link-state" in namespace "ls1" should eventually contain "IPv4-Prefix proto=IsisL2 [router-id 0000.0000.0002] 192.168.71.0/30"
    And show command "show bgp link-state" in namespace "ls1" should eventually contain "Link proto=IsisL2 [router-id 0000.0000.0004] -> [router-id 0000.0000.0003]   from 192.168.50.4"
    And show command "show bgp link-state" in namespace "ls1" should eventually contain "IPv4-Prefix proto=IsisL2 [router-id 0000.0000.0004] 192.168.72.0/30"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_link_state.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    # The neighbor, and what its OPEN says the session carries.
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3"
    And command "grep peer_up.peer=192.168.50.4 /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "rcvd_mp=1/1,16388/71"
    # The OPEN nobody sent, of the Loc-RIB: the one family.
    And command "grep peer_up.peer=0.0.0.0 /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "sent_caps=1,65 sent_mp=16388/71"
    # What ls3 sent, and what was left of it: the same. A node has no
    # attribute, a link and a prefix have their metric.
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3 time=zero view=pre family=link-state announce=[node][isis-l2][0000.0000.0003] ls_attr=none as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "bgp_id=10.72.0.3 time=zero view=pre family=link-state announce=[link][isis-l2][0000.0000.0003][0000.0000.0004] ls_attr=1095:00000a as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "bgp_id=10.72.0.3 time=zero view=pre family=link-state announce=[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30] ls_attr=1155:0000000a as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "bgp_id=10.72.0.3 time=zero view=post family=link-state announce=[link][isis-l2][0000.0000.0003][0000.0000.0004] ls_attr=1095:00000a as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3 time=zero view=pre eor=link-state"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3 time=zero view=post eor=link-state"
    # The Loc-RIB: what ls1 originates — with no next hop to say, and an
    # AS path with nothing in it — and what it selected of ls3's.
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65071 bgp_id=10.71.0.1 time=zero family=link-state announce=[node][isis-l2][0000.0000.0001] ls_attr=none as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=zero family=link-state announce=[link][isis-l2][0000.0000.0001][0000.0000.0002] ls_attr=1095:00000a as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=zero family=link-state announce=[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30] ls_attr=1155:0000000a as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=zero family=link-state announce=[link][isis-l2][0000.0000.0004][0000.0000.0003] ls_attr=1095:00000a as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=zero eor=link-state"
    # What the station holds. The neighbor's RIBs have its six objects
    # and none of ls1's own; the Loc-RIB has the twelve.
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/post/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state routes=12 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state route=[link][isis-l2][0000.0000.0002][0000.0000.0001] ls_attr=1095:00000a as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state route=[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30] ls_attr=1155:0000000a as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "type=error"
    # What ls3 is sent (RFC 8671): the six objects ls1 originates, with
    # ls1's AS in the path and ls1's identifier as the next hop — which
    # the Loc-RIB does not have for them. Nothing ls3 sent goes back to
    # it. ls3 holds what the station is told.
    And show command "show bgp link-state" in namespace "ls3" should eventually contain "Node proto=IsisL2 [router-id 0000.0000.0001]   from 192.168.50.1"
    And show command "show bgp link-state" in namespace "ls3" should eventually contain "path: origin i, as-path 65071, med 0, next-hop 10.71.0.1"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3 time=zero view=out family=link-state announce=[link][isis-l2][0000.0000.0001][0000.0000.0002] ls_attr=1095:00000a as_path=65071 next_hop=10.71.0.1"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3 time=zero view=out eor=link-state"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out/link-state route=[node][isis-l2][0000.0000.0002] ls_attr=none as_path=65071 next_hop=10.71.0.1"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out/link-state route=[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30] ls_attr=1155:0000000a as_path=65071 next_hop=10.71.0.1"
    And show command "show bgp bmp" in namespace "ls1" should eventually contain "Monitoring: link-state adj-rib-in-pre, link-state adj-rib-in-post, link-state loc-rib, link-state adj-rib-out-post"
    And show command "show bgp bmp" in namespace "ls1" should eventually contain "Adj-RIB-In: initial dump complete, 12 routes"
    And show command "show bgp bmp" in namespace "ls1" should eventually contain "Adj-RIB-Out: initial dump complete, 6 routes"
    And show command "show bgp bmp" in namespace "ls1" should eventually contain "Loc-RIB: initial dump complete, 12 routes"
    # The Statistics Reports count the objects.
    And command "cat /tmp/bgp_bmp_link_state.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=12 loc_rib_16388/71=12"
    And command "cat /tmp/bgp_bmp_link_state.log.stats" in namespace "h1" should eventually contain "adj_rib_in=6 adj_rib_in_1/1=0 adj_rib_in_16388/71=6"
    # And what ls3 is sent (RFC 8671 §6.2): per family (17), and in all
    # (15).
    And command "cat /tmp/bgp_bmp_link_state.log.stats" in namespace "h1" should eventually contain "adj_rib_out_post=6 adj_rib_out_post_1/1=0 adj_rib_out_post_16388/71=6"

  # The metric of ls1's own link changes. The link and the prefix of it
  # are the same objects, and their BGP-LS Attributes are others: each
  # is told again — in the Loc-RIB, and in what ls3 is sent, which ls1
  # sends them to again. The other end's are as they were. Nothing of
  # ls1's own is ever said in what a neighbor sent.
  Scenario: An object the router originates that changes is told again, in the Loc-RIB and in what the neighbor is sent
    Given the test topology exists
    When I apply command "set router isis interface ls1-ls2 metric 20" in namespace "ls1"
    Then command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65071 bgp_id=10.71.0.1 time=set family=link-state announce=[link][isis-l2][0000.0000.0001][0000.0000.0002] ls_attr=1095:000014 as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=set family=link-state announce=[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30] ls_attr=1155:00000014 as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state route=[link][isis-l2][0000.0000.0001][0000.0000.0002] ls_attr=1095:000014 as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state route=[link][isis-l2][0000.0000.0002][0000.0000.0001] ls_attr=1095:00000a as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state routes=12 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And show command "show bgp link-state" in namespace "ls3" should eventually contain "attr: igp-metric 20"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "bgp_id=10.72.0.3 time=set view=out family=link-state announce=[link][isis-l2][0000.0000.0001][0000.0000.0002] ls_attr=1095:000014 as_path=65071 next_hop=10.71.0.1"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "bgp_id=10.72.0.3 time=set view=out family=link-state announce=[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30] ls_attr=1155:00000014 as_path=65071 next_hop=10.71.0.1"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out/link-state route=[link][isis-l2][0000.0000.0001][0000.0000.0002] ls_attr=1095:000014 as_path=65071 next_hop=10.71.0.1"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30]"
    And command "grep view=p /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "[0000.0000.0001]"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "type=error"

  # ls3 changes the metric of its link. ls1 is sent the link and its
  # prefix again, and says each again in both RIBs of ls3 and in the
  # Loc-RIB, with the Attribute as it now is.
  Scenario: An object a neighbor sends again with another attribute is told again in every RIB
    Given the test topology exists
    When I apply command "set router isis interface ls3-ls4 metric 30" in namespace "ls3"
    Then command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3 time=set view=pre family=link-state announce=[link][isis-l2][0000.0000.0003][0000.0000.0004] ls_attr=1095:00001e as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "bgp_id=10.72.0.3 time=set view=post family=link-state announce=[link][isis-l2][0000.0000.0003][0000.0000.0004] ls_attr=1095:00001e as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=set family=link-state announce=[link][isis-l2][0000.0000.0003][0000.0000.0004] ls_attr=1095:00001e as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "bgp_id=10.72.0.3 time=set view=pre family=link-state announce=[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30] ls_attr=1155:0000001e as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=set family=link-state announce=[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30] ls_attr=1155:0000001e as_path=65072 next_hop=10.72.0.3"
    # The same objects, not more of them.
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre/link-state route=[link][isis-l2][0000.0000.0003][0000.0000.0004] ls_attr=1095:00001e as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state routes=12 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "type=error"

  # ls3 gives IS-IS its loopback: a prefix its topology did not have. It
  # is announced in both RIBs of ls3 and in the Loc-RIB, and counted.
  Scenario: An object a neighbor announces later is told as a change
    Given the test topology exists
    When I apply command "set router isis interface lo ipv4 enabled true" in namespace "ls3"
    Then command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3 time=set view=pre family=link-state announce=[prefix4][isis-l2][0000.0000.0003][10.72.0.3/32] ls_attr=1155:0000000a as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "bgp_id=10.72.0.3 time=set view=post family=link-state announce=[prefix4][isis-l2][0000.0000.0003][10.72.0.3/32] ls_attr=1155:0000000a as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=set family=link-state announce=[prefix4][isis-l2][0000.0000.0003][10.72.0.3/32] ls_attr=1155:0000000a as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre/link-state routes=7 eor=link-state"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/post/link-state routes=7 eor=link-state"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state routes=13 eor=link-state"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state route=[prefix4][isis-l2][0000.0000.0003][10.72.0.3/32] ls_attr=1155:0000000a as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=13 loc_rib_16388/71=13"
    And command "cat /tmp/bgp_bmp_link_state.log.stats" in namespace "h1" should eventually contain "adj_rib_in=7 adj_rib_in_1/1=0 adj_rib_in_16388/71=7"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "type=error"

  # ls3 takes the loopback out of IS-IS again. The prefix is withdrawn
  # from both RIBs of ls3 and from the Loc-RIB, named by its description,
  # and counted no longer.
  Scenario: A withdrawn object is withdrawn from every RIB
    Given the test topology exists
    When I apply command "delete router isis interface lo" in namespace "ls3"
    Then command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3 time=set view=pre family=link-state withdraw=[prefix4][isis-l2][0000.0000.0003][10.72.0.3/32]"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "bgp_id=10.72.0.3 time=set view=post family=link-state withdraw=[prefix4][isis-l2][0000.0000.0003][10.72.0.3/32]"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=set family=link-state withdraw=[prefix4][isis-l2][0000.0000.0003][10.72.0.3/32]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/post/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state routes=12 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=12 loc_rib_16388/71=12"
    And command "cat /tmp/bgp_bmp_link_state.log.stats" in namespace "h1" should eventually contain "adj_rib_in=6 adj_rib_in_1/1=0 adj_rib_in_16388/71=6"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "type=error"

  # ls1 ends its session with ls3. A Peer Down ends both RIBs of the
  # neighbor: the station forgets its objects without a withdrawal. The
  # Loc-RIB is another matter — its peer stays up, and each object that
  # was ls3's is withdrawn from it. What ls1 originates stays.
  Scenario: The objects of a neighbor that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.4 enabled false" in namespace "ls1"
    Then command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.4 peer_type=0"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.4/"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=set family=link-state withdraw=[node][isis-l2][0000.0000.0003]"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=set family=link-state withdraw=[link][isis-l2][0000.0000.0003][0000.0000.0004]"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "peer_type=3 as=65071 bgp_id=10.71.0.1 time=set family=link-state withdraw=[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=6 loc_rib_16388/71=6"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "type=error"

  # When the session is back its objects are told as changes, and a
  # table that fills that way is closed by no End-of-RIB.
  Scenario: The objects of a neighbor that comes back are told as changes
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.4 enabled true" in namespace "ls1"
    Then BGP session in "ls1" to "192.168.50.4" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/pre/link-state routes=6 eor=none prefixes=[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/post/link-state routes=6 eor=none prefixes=[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    # What ls3 is sent anew is told as changes too.
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.4/out/link-state routes=6 eor=none prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=1 table=loc_rib/link-state routes=12 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "type=error"

  # BMP has no resume: a station that comes back is told everything again,
  # from the dump — each object with the Attribute it now has — and each
  # table is closed again.
  Scenario: A station that restarts is sent every Link-State RIB again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_link_state.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3 time=zero view=pre family=link-state announce=[link][isis-l2][0000.0000.0003][0000.0000.0004] ls_attr=1095:00001e as_path=65072 next_hop=10.72.0.3"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65071 bgp_id=10.71.0.1 time=zero family=link-state announce=[link][isis-l2][0000.0000.0001][0000.0000.0002] ls_attr=1095:000014 as_path=empty next_hop=0.0.0.0"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.4/pre/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.4/post/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.4/out/link-state routes=6 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30]"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.4/out/link-state route=[link][isis-l2][0000.0000.0001][0000.0000.0002] ls_attr=1095:000014 as_path=65071 next_hop=10.71.0.1"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should eventually contain "conn=2 table=loc_rib/link-state routes=12 eor=link-state prefixes=[node][isis-l2][0000.0000.0001],[node][isis-l2][0000.0000.0002],[node][isis-l2][0000.0000.0003],[node][isis-l2][0000.0000.0004],[link][isis-l2][0000.0000.0001][0000.0000.0002],[link][isis-l2][0000.0000.0002][0000.0000.0001],[link][isis-l2][0000.0000.0003][0000.0000.0004],[link][isis-l2][0000.0000.0004][0000.0000.0003],[prefix4][isis-l2][0000.0000.0001][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0002][192.168.71.0/30],[prefix4][isis-l2][0000.0000.0003][192.168.72.0/30],[prefix4][isis-l2][0000.0000.0004][192.168.72.0/30]"
    And show command "show bgp bmp" in namespace "ls1" should eventually contain "Adj-RIB-In: initial dump complete, 12 routes"
    And show command "show bgp bmp" in namespace "ls1" should eventually contain "Adj-RIB-Out: initial dump complete, 6 routes"
    And show command "show bgp bmp" in namespace "ls1" should eventually contain "Loc-RIB: initial dump complete, 12 routes"

  # A station cannot be told that a RIB it was promised is no longer
  # coming, so a change to what is monitored ends the session
  # (Termination, reason 0). The next session promises no RIB: the
  # neighbor is announced, the Loc-RIB is not, and an object ls3
  # announces after that is not told — ls1 has it by then, and a
  # Statistics Report made after it counts it.
  Scenario: Link-State taken out of the configuration is no longer sent
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1 afi-safi link-state" in namespace "ls1"
    Then command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "type=termination reason=0"
    And show command "show bgp bmp" in namespace "ls1" should eventually contain "Monitoring: sessions only"
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should eventually contain "conn=3 type=peer_up peer=192.168.50.4 peer_type=0 as=65072 bgp_id=10.72.0.3"
    When I apply command "set router isis interface lo ipv4 enabled true" in namespace "ls3"
    Then show command "show bgp link-state" in namespace "ls1" should eventually contain "IPv4-Prefix proto=IsisL2 [router-id 0000.0000.0003] 10.72.0.3/32"
    And command "cat /tmp/bgp_bmp_link_state.log.stats" in namespace "h1" should eventually contain "conn=3 report=192.168.50.4 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=7 adj_rib_in_1/1=0 adj_rib_in_16388/71=7"
    And command "grep conn=3 /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "type=route_monitoring"
    And command "grep conn=3 /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "peer_type=3"
    And command "cat /tmp/bgp_bmp_link_state.log.rib" in namespace "h1" should not contain "conn=3 table="
    And command "cat /tmp/bgp_bmp_link_state.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "ls1" should contain ", 0 overruns"

  # ls1 is stopped first: the station writes its tables when a session
  # ends, and removing its log is what stops it.
  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "ls1"
    And I execute "rm -f /tmp/bgp_bmp_link_state.log /tmp/bgp_bmp_link_state.log.close /tmp/bgp_bmp_link_state.log.rib /tmp/bgp_bmp_link_state.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "ls2"
    And I stop zebra-rs in namespace "ls3"
    And I stop zebra-rs in namespace "ls4"
    And I delete namespace "ls1"
    And I delete namespace "ls2"
    And I delete namespace "ls3"
    And I delete namespace "ls4"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

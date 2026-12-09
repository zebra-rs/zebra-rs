@serial
@bgp_bmp_stats
Feature: BGP Monitoring Protocol — Statistics Reports (RFC 7854 §4.8)
  As a network operator
  I want the router to tell a monitoring station, at an interval I set, how
  many routes each of its RIBs holds and how many UPDATEs of each neighbor
  it refused,
  so that the station can chart the size of the tables and see a neighbor
  that sends looped routes without reading every route itself.

  `router bgp bmp target <name> stats-interval <seconds>` sends a Statistics
  Report for every peer of the session, each interval: one per neighbor that
  is Established, under the neighbor's own per-peer header, and one for the
  Loc-RIB when the station is shown it (RFC 9069 §5.6). A neighbor's report
  says how many of its UPDATEs were refused for a loop — AS_PATH,
  ORIGINATOR_ID, CLUSTER_LIST — or had their routes treated as withdrawn,
  counted since its session came up, and how many routes its Adj-RIBs-In
  hold, in all and per address family. The Loc-RIB's says how many routes it
  holds, in all and per family the station is shown.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes a line per message to /tmp/bgp_bmp_stats.log, and keeps the last
  report of each peer in /tmp/bgp_bmp_stats.log.stats, a line per peer. A
  report says how things are, not what changed: the log holds every value a
  number went through, the `.stats` file the one it has now. A Peer Up or a
  Peer Down of a peer takes its line away, so what the file says of a
  neighbor is of the session that is up.

  z2 announces 10.2.1.0/24, 10.2.2.0/24 and 2001:db8:2::/48, and
  10.2.9.0/24 with z1's AS put in its path by z2's outbound policy: z1
  refuses that UPDATE, and it is the AS_PATH loop the reports count. z1
  announces 10.1.1.0/24.

  Test Topology:
  ```
  ┌──────────────────────────────────────────────────────┐
  │                         br0                          │
  └──────┬──────────────────┬──────────────────┬─────────┘
    ┌────┴────┐        ┌────┴────┐        ┌────┴────┐
    │   z2    │        │   z1    │        │   h1    │
    │ AS65002 │◀─eBGP─▶│  (DUT)  │        │ station │
    │ .50.2/24│        │ AS65001 │        │ BMP     │
    └─────────┘        │ .50.1/24│        │ .50.3/24│
                       └────┬────┘        └────▲────┘
                            └── BMP, TCP 5000 ──┘
  ```

  Scenario: Every stats-interval the station is told what each RIB holds
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    # IPv6 unicast rides the IPv4 session; its next hop is an address of
    # the link.
    And I execute "ip -6 addr add 2001:db8:50::1/64 dev vz1ns" in namespace "z1"
    And I execute "ip -6 addr add 2001:db8:50::2/64 dev vz2ns" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.2.0/24"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "2001:db8:2::/48"
    # The route with z1's AS in its path was refused, and is in no table.
    And show command "show bgp ipv4" in namespace "z1" should not contain "10.2.9.0/24"
    And show command "show bgp neighbor 192.168.50.2 received-routes" in namespace "z1" should not contain "10.2.9.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_stats.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_stats.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    # The neighbor's report, under the header of its Peer Up and with the
    # time it was made: one UPDATE refused for z1's AS in its path, the
    # three routes of z2 that z1 holds, by family, and the one route z1
    # sends z2 — its own; z2's are not sent back to it (RFC 8671).
    And command "cat /tmp/bgp_bmp_stats.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set stats=11 cluster_list_loops=0 as_path_loops=1 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=2 adj_rib_in_2/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=1 adj_rib_out_post_1/1=1 adj_rib_out_post_2/1=0"
    # The Loc-RIB's: z1's own route and z2's three.
    And command "cat /tmp/bgp_bmp_stats.log" in namespace "h1" should eventually contain "conn=1 type=statistics_report peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1 time=set stats=3 loc_rib=4 loc_rib_1/1=3 loc_rib_2/1=1"
    # And again, an interval later: the same, for the second time.
    And command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=4 loc_rib_1/1=3 loc_rib_2/1=1 reports=2"
    And command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=1 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=2 adj_rib_in_2/1=1 tw_updates=0 tw_prefixes=0 adj_rib_out_post=1 adj_rib_out_post_1/1=1 adj_rib_out_post_2/1=0 reports="
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Statistics: every 2 seconds, 0 rounds skipped"
    And command "cat /tmp/bgp_bmp_stats.log" in namespace "h1" should not contain "type=error"

  # A report is read from the tables when it is made: a route more, and a
  # route less, in the neighbor's Adj-RIB-In and in the Loc-RIB.
  Scenario: A report says what the tables hold when it is made
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.2.3.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=1 originator_id_loops=0 adj_rib_in=4 adj_rib_in_1/1=3 adj_rib_in_2/1=1 tw_updates=0 tw_prefixes=0"
    And command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=5 loc_rib_1/1=4 loc_rib_2/1=1"
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.3.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=1 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=2 adj_rib_in_2/1=1 tw_updates=0 tw_prefixes=0"
    And command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=4 loc_rib_1/1=3 loc_rib_2/1=1"

  # z2 announces a second route with z1's AS in its path: the second
  # UPDATE z1 refuses. Nothing of it is in z2's Adj-RIB-In, which holds
  # what it held. When z2 takes the route back that is a withdrawal, and
  # no UPDATE to refuse: the count stays.
  Scenario: An UPDATE refused for a loop is counted, and its route is in no table
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.2.8.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=2 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=2 adj_rib_in_2/1=1 tw_updates=0 tw_prefixes=0"
    And show command "show bgp neighbor 192.168.50.2 received-routes" in namespace "z1" should not contain "10.2.8.0/24"
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.8.0/24" in namespace "z2"
    # A route z1 does take, sent after the withdrawal: once it is counted,
    # the withdrawal before it has been read.
    And I apply command "set router bgp afi-safi ipv4 network 10.2.3.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=2 originator_id_loops=0 adj_rib_in=4 adj_rib_in_1/1=3 adj_rib_in_2/1=1 tw_updates=0 tw_prefixes=0"
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.3.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=2 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=2 adj_rib_in_2/1=1 tw_updates=0 tw_prefixes=0"
    And command "cat /tmp/bgp_bmp_stats.log" in namespace "h1" should not contain "as_path_loops=3"

  # The counters are a session's. z2's session ends: its routes leave the
  # Loc-RIB, whose report says so, with zero for the family that is now
  # empty. When the session is back z2 sends its routes again, the one
  # with z1's AS in its path among them: one loop in this session, not a
  # third.
  Scenario: The counters of a neighbor start again with its session
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_stats.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=1 loc_rib_1/1=1 loc_rib_2/1=0"
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=1 originator_id_loops=0 adj_rib_in=3 adj_rib_in_1/1=2 adj_rib_in_2/1=1 tw_updates=0 tw_prefixes=0"
    And command "cat /tmp/bgp_bmp_stats.log.stats" in namespace "h1" should eventually contain "conn=1 report=loc_rib loc_rib=4 loc_rib_1/1=3 loc_rib_2/1=1"
    And command "cat /tmp/bgp_bmp_stats.log" in namespace "h1" should not contain "as_path_loops=3"

  # `stats-interval` is not what the session promised the station: it
  # changes under the session, which stays the one it was. Taken away, the
  # reports end: what the station holds of each peer is the same four
  # seconds later.
  Scenario: The interval changes without a new session, and without one the reports end
    Given the test topology exists
    When I apply command "set router bgp bmp target c1 stats-interval 1" in namespace "z1"
    Then show command "show bgp bmp" in namespace "z1" should eventually contain "Statistics: every 1 seconds, 0 rounds skipped"
    When I apply command "delete router bgp bmp target c1 stats-interval" in namespace "z1"
    Then show command "show bgp bmp" in namespace "z1" should eventually not contain "Statistics:"
    And I wait 2 seconds
    When I execute "cp /tmp/bgp_bmp_stats.log.stats /tmp/bgp_bmp_stats.log.then" in namespace "h1"
    And I wait 4 seconds
    Then command "cmp /tmp/bgp_bmp_stats.log.stats /tmp/bgp_bmp_stats.log.then" in namespace "h1" should not contain "differ"
    # One session all along.
    And command "grep -c type=initiation /tmp/bgp_bmp_stats.log" in namespace "h1" should eventually contain "1"
    And command "grep -c type=initiation /tmp/bgp_bmp_stats.log" in namespace "h1" should not contain "2"
    And command "cat /tmp/bgp_bmp_stats.log" in namespace "h1" should not contain "type=termination"
    And command "cat /tmp/bgp_bmp_stats.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp_stats.log /tmp/bgp_bmp_stats.log.close /tmp/bgp_bmp_stats.log.rib /tmp/bgp_bmp_stats.log.stats /tmp/bgp_bmp_stats.log.then" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

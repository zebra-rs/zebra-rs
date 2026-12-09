@serial
@bgp_bmp_adj_rib_in_shards
Feature: BGP Monitoring Protocol — the Adj-RIBs-In of a router with shard workers
  As a network operator
  I want a router that spreads its IPv4 routes over shard workers to send
  a monitoring station both RIBs of each neighbor, as one that does not
  spread them does,
  so that how many shards a router runs is nothing the station sees.

  With `router bgp sharding rib-sharding` above 1 the IPv4 routes of the
  neighbors are held by the workers; the main task keeps a mirror of
  what they accept.
  `adj-rib-in-post` is sent from that mirror, like at one shard.
  `adj-rib-in-pre` of IPv4 is sent from the workers: the dump asks each
  for its part of a neighbor's table, and each says what changes in its
  part as it happens. IPv6 is not spread over the workers.

  The Statistics Reports (`stats-interval`, as in @bgp_bmp_stats) count
  the IPv4 routes of a neighbor's Adj-RIB-In the same way: each worker is
  asked how many it holds, and a report says their sum. The station keeps
  the last report of each peer in /tmp/bgp_bmp_adj_rib_in_shards.log.stats.

  The station and its files are those of @bgp_bmp_adj_rib_in. z2 announces
  10.2.1.0/24, 10.2.2.0/24, 10.2.3.0/24 and 2001:db8:2::/48; z1's inbound
  policy denies 10.2.2.0/24 and puts AS 65099 in front of the path of
  10.2.3.0/24.

  Test Topology:
  ```
  ┌──────────────────────────────────────────────────────┐
  │                         br0                          │
  └──────┬──────────────────┬──────────────────┬─────────┘
    ┌────┴────┐        ┌────┴────┐        ┌────┴────┐
    │   z2    │        │   z1    │        │   h1    │
    │ AS65002 │◀─eBGP─▶│  (DUT)  │        │ station │
    │ .50.2/24│        │ 4 shards│        │ BMP     │
    └─────────┘        │ .50.1/24│        │ .50.3/24│
                       └────┬────┘        └────▲────┘
                            └── BMP, TCP 5000 ──┘
  ```

  Scenario: A session opens with both RIBs, from the workers and from the mirror
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    # IPv6 unicast rides the IPv4 session; its next hop is an address of
    # the link.
    And I execute "ip -6 addr add 2001:db8:50::1/64 dev vz1ns" in namespace "z1"
    And I execute "ip -6 addr add 2001:db8:50::2/64 dev vz2ns" in namespace "z2"
    And I start zebra-rs in namespace "z1" with 4 shards
    And I start zebra-rs in namespace "z2"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.1.0/24"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.2.3.0/24"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "2001:db8:2::/48"
    And show command "show bgp ipv4" in namespace "z1" should not contain "10.2.2.0/24"
    When I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    # What policy left of both families, with the path policy wrote, and
    # each closed.
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=3 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post route=10.2.3.0/24 as_path=65099_65002 next_hop=192.168.50.2"
    # What was received, whichever worker holds it: the route policy
    # denies is there, and the other has the path the neighbor sent.
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=4 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre route=10.2.3.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=pre announce=10.2.2.0/24 as_path=65002 next_hop=192.168.50.2"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre, ipv4 adj-rib-in-post, ipv6 adj-rib-in-pre, ipv6 adj-rib-in-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 7 routes"
    # The neighbor's report: the three IPv4 routes it sent, counted over
    # the workers that hold them, and the IPv6 route.
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.stats" in namespace "h1" should eventually contain "conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=4 adj_rib_in_1/1=3 adj_rib_in_2/1=1 tw_updates=0 tw_prefixes=0"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Statistics: every 2 seconds, 0 rounds skipped"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "type=error"

  # A worker takes a route into its part of the neighbor's Adj-RIB-In and
  # says so with its answer; the station is told from there, before it is
  # told what policy left. The route that is denied is received all the
  # same; the one that is accepted comes after it, so the denied one was
  # not on its way to the other RIB.
  Scenario: A change is told in both RIBs, as the workers report it
    Given the test topology exists
    When I apply command "set prefix-set Z2-DENIED prefixes 10.2.5.0/24" in namespace "z1"
    And I apply command "set router bgp afi-safi ipv4 network 10.2.5.0/24" in namespace "z2"
    And I apply command "set router bgp afi-safi ipv4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set view=post announce=10.2.4.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set view=pre announce=10.2.4.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre announce=10.2.5.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=4 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,10.2.4.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=6 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.4.0/24,10.2.5.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "view=post announce=10.2.5.0/24"
    # Told once: the worker that holds the route is the one that notes it.
    And command "grep -c time=set.view=pre.announce=10.2.4.0/24 /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "1"
    And command "grep -c time=set.view=pre.announce=10.2.4.0/24 /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "2"
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre withdraw=10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post withdraw=10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=3 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=5 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.5.0/24,2001:db8:2::/48"
    # IPv6 is the main task's own: told as received, and after policy.
    When I apply command "set router bgp afi-safi ipv6 network 2001:db8:3::/48" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre announce=2001:db8:3::/48 as_path=65002 next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post announce=2001:db8:3::/48 as_path=65002 next_hop=2001:db8:50::2"
    # The reports follow: one IPv4 route more than at first, the one
    # policy denies, and the second IPv6 route.
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.stats" in namespace "h1" should eventually contain "conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=6 adj_rib_in_1/1=4 adj_rib_in_2/1=2 tw_updates=0 tw_prefixes=0"

  # BMP has no resume: a station that comes back is told everything again.
  # The workers are asked for their parts of the neighbor's table as it is
  # now, the route that came after the first session among them.
  Scenario: A station that restarts is sent both RIBs again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_adj_rib_in_shards.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=2 type=initiation"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=zero view=pre announce=10.2.5.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/pre routes=6 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.5.0/24,2001:db8:2::/48,2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/post routes=4 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,2001:db8:2::/48,2001:db8:3::/48"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 10 routes"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.stats" in namespace "h1" should eventually contain "conn=2 report=192.168.50.2 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=6 adj_rib_in_1/1=4 adj_rib_in_2/1=2 tw_updates=0 tw_prefixes=0"

  # The session ends: one Peer Down. The workers sweep the neighbor's
  # routes and report each as gone a moment later; none of that is sent,
  # the Peer Down took the routes with it (RFC 7854 §4.9). When the
  # session is back its routes are told as the workers take them: as
  # received, and as accepted.
  Scenario: The routes of a neighbor that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=192.168.50.2 peer_type=0"
    # The station keeps the tables of its first connection as they were
    # when it closed; the ones that go are those of this one.
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually not contain "conn=2 table=192.168.50.2/"
    And show command "show bgp ipv4" in namespace "z1" should eventually not contain "10.2.1.0/24"
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/post routes=4 eor=none prefixes=10.2.1.0/24,10.2.3.0/24,2001:db8:2::/48,2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=2 table=192.168.50.2/pre routes=6 eor=none prefixes=10.2.1.0/24,10.2.2.0/24,10.2.3.0/24,10.2.5.0/24,2001:db8:2::/48,2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set view=post announce=10.2.1.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=2 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set view=pre announce=10.2.2.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "withdraw=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "withdraw=10.2.3.0/24"
    # The station dropped the neighbor's last report with its Peer Down:
    # this one is of the new session, which the workers count under the
    # Peer Up they were told of it.
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.stats" in namespace "h1" should eventually contain "conn=2 report=192.168.50.2 cluster_list_loops=0 as_path_loops=0 originator_id_loops=0 adj_rib_in=6 adj_rib_in_1/1=4 adj_rib_in_2/1=2 tw_updates=0 tw_prefixes=0"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp_adj_rib_in_shards.log /tmp/bgp_bmp_adj_rib_in_shards.log.close /tmp/bgp_bmp_adj_rib_in_shards.log.rib /tmp/bgp_bmp_adj_rib_in_shards.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

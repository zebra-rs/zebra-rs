@serial
@bgp_bmp_adj_rib_in_shards
Feature: BGP Monitoring Protocol — the Adj-RIBs-In of a router with shard workers
  As a network operator
  I want a router that spreads its IPv4 routes over shard workers to send
  a monitoring station what its inbound policy left of each neighbor's
  routes, and to say what it does not send,
  so that I can monitor such a router and know what the station lacks.

  With `router bgp shards` above 1 the IPv4 routes of the neighbors are
  held by the workers; the main task keeps a mirror of what they accept.
  `adj-rib-in-post` is sent from that mirror, like at one shard: in the
  dump, and as it changes. `adj-rib-in-pre` of IPv4 is not sent — the
  routes as received are with the workers — and `show bgp bmp` says so.
  IPv6 is not spread over the workers, and both of its RIBs are sent.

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

  Scenario: A session opens with what policy left, and says what is not sent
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
    # What was received: IPv6 alone, and no End-of-RIB for a table of IPv4
    # that is not coming.
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/pre routes=1 eor=ipv6 prefixes=2001:db8:2::/48"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Monitoring: ipv4 adj-rib-in-pre, ipv4 adj-rib-in-post, ipv6 adj-rib-in-pre, ipv6 adj-rib-in-post"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Not sent: ipv4 adj-rib-in-pre (router bgp shards is above 1)"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Adj-RIB-In: initial dump complete, 4 routes"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "type=error"

  # The workers accept a route and say so to the main task; the station
  # is told from there. The route that is accepted comes after the one
  # that is denied, so the denied one was not on its way.
  Scenario: A change is told after policy, as the workers report it
    Given the test topology exists
    When I apply command "set prefix-set Z2-DENIED prefixes 10.2.5.0/24" in namespace "z1"
    And I apply command "set router bgp afi-safi ipv4 network 10.2.5.0/24" in namespace "z2"
    And I apply command "set router bgp afi-safi ipv4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set view=post announce=10.2.4.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=4 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,10.2.4.0/24,2001:db8:2::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "announce=10.2.5.0/24"
    # Nothing of IPv4 as received, in the dump or after it.
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "view=pre announce=10."
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.4.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post withdraw=10.2.4.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=3 eor=ipv4,ipv6 prefixes=10.2.1.0/24,10.2.3.0/24,2001:db8:2::/48"
    # IPv6 is the main task's own: told as received, and after policy.
    When I apply command "set router bgp afi-safi ipv6 network 2001:db8:3::/48" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=pre announce=2001:db8:3::/48 as_path=65002 next_hop=2001:db8:50::2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post announce=2001:db8:3::/48 as_path=65002 next_hop=2001:db8:50::2"

  # The session ends: one Peer Down. The workers sweep the neighbor's
  # routes and report each as gone a moment later; none of that is sent,
  # the Peer Down took the routes with it (RFC 7854 §4.9). When the
  # session is back its routes are told as the workers accept them.
  Scenario: The routes of a neighbor that goes away go with its Peer Down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually not contain "table=192.168.50.2/"
    And show command "show bgp ipv4" in namespace "z1" should eventually not contain "10.2.1.0/24"
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1" should eventually contain "conn=1 table=192.168.50.2/post routes=4 eor=none prefixes=10.2.1.0/24,10.2.3.0/24,2001:db8:2::/48,2001:db8:3::/48"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set view=post announce=10.2.1.0/24 as_path=65002 next_hop=192.168.50.2"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "withdraw=10.2.1.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "withdraw=10.2.3.0/24"
    And command "cat /tmp/bgp_bmp_adj_rib_in_shards.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should contain ", 0 overruns"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp_adj_rib_in_shards.log /tmp/bgp_bmp_adj_rib_in_shards.log.close /tmp/bgp_bmp_adj_rib_in_shards.log.rib" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

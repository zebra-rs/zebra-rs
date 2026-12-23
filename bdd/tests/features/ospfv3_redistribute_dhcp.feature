@serial
@ospfv3_redistribute_dhcp
Feature: OSPFv3 redistribute dhcp

  `router ospfv3 redistribute dhcp` originates an AS-External LSA for each
  route a DHCP lease gave, `D` in `show ipv6 route`: those of zebra-rs's own
  client, and those another program's client installed (`proto dhcp`).

  Test Topology:
  ```
    a (10.0.0.1) ──── b (ASBR, 10.0.0.2) ──── s1 (DHCP server)
                      redistribute dhcp metric 20
                      redistribute static metric 40
  ```

  DHCP routes in b:

  | Route | From |
  |-------|------|
  | 2001:db8:100::/56 | the lease: a delegated prefix, an unreachable route |
  | 2001:db8:71:2::/64, ::/0 | `ip -6 route add ... proto dhcp` |

  The prefix that changes source is the delegated one. The default route of
  an IPv6 lease is the router advertisement's, `A` and not `D`, so the one
  here is another program's.

  The kernel route 2001:db8:71:9::/64 is there to tell the two sources apart. The
  metric on a says which source is announced. Requires python3 on the host.

  Configuration files:
  - b.yaml: the lease, `redistribute dhcp` and `redistribute static`.
  - b-static.yaml: b.yaml with a static route to 2001:db8:100::/56.
  - b-policy.yaml: b.yaml with a route-map that denies the default route,
    and metric 50.

  Scenario: The routes of both clients are announced, and a kernel route is not
    Given a clean test environment
    When I create namespace "a"
    And I create namespace "b"
    And I create namespace "s1"
    And I connect namespace "a" interface "ethb" to namespace "b" interface "etha"
    And I connect namespace "s1" interface "srv0" to namespace "b" interface "wan0"
    And I execute "ip addr add fe80::1/64 dev srv0 nodad" in namespace "s1"
    And I execute "sysctl -q -w net.ipv6.conf.all.forwarding=1" in namespace "s1"
    And I execute "tests/scripts/dhcpv6_server.py ospfv3_redistribute_dhcp start srv0 --address 2001:db8:1::100 --pd 1=2001:db8:100::/56" in namespace "s1"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    Then show command "show dhcpv6 client leases" in namespace "b" should eventually contain "State:        bound"
    And show command "show ospfv3 neighbor" in namespace "a" should eventually contain "Full"
    When I execute "ip -6 route add 2001:db8:71:9::/64 via 2001:db8:12::1" in namespace "b"
    And I execute "ip -6 route add 2001:db8:71:2::/64 via 2001:db8:12::1 proto dhcp" in namespace "b"
    And I execute "ip -6 route add default via 2001:db8:12::1 metric 1 proto dhcp" in namespace "b"
    Then show command "show ipv6 route" in namespace "a" should eventually contain "::/0 [110/20]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:100::/56 [110/20]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:71:2::/64 [110/20]"
    And show command "show ipv6 route" in namespace "b" should contain "K  *> 2001:db8:71:9::/64"
    And show command "show ipv6 route" in namespace "a" should not contain "2001:db8:71:9::/64"

  Scenario: A static route takes the prefix over
    Given the test topology exists
    When I apply config "b-static.yaml" to namespace "b"
    Then show command "show ipv6 route" in namespace "b" should eventually contain "S  *> 2001:db8:100::/56"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:100::/56 [110/40]"
    # A flush with the old source's route would reach a some seconds later.
    And I wait 15 seconds
    And show command "show ipv6 route" in namespace "a" should contain "2001:db8:100::/56 [110/40]"

  Scenario: The DHCP route takes it back
    Given the test topology exists
    When I apply config "b.yaml" to namespace "b"
    Then show command "show ipv6 route" in namespace "b" should eventually contain "D  *> 2001:db8:100::/56"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:100::/56 [110/20]"
    And I wait 15 seconds
    And show command "show ipv6 route" in namespace "a" should contain "2001:db8:100::/56 [110/20]"

  Scenario: The route-map keeps the default route in and the metric applies
    Given the test topology exists
    When I apply config "b-policy.yaml" to namespace "b"
    Then show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:100::/56 [110/50]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:71:2::/64 [110/50]"
    And show command "show ipv6 route" in namespace "a" should eventually not contain "::/0"
    And show command "show ipv6 route" in namespace "b" should contain "D  *> ::/0"

  Scenario: Without the route-map it is announced again
    Given the test topology exists
    When I apply config "b.yaml" to namespace "b"
    Then show command "show ipv6 route" in namespace "a" should eventually contain "::/0 [110/20]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:100::/56 [110/20]"

  Scenario: A released lease withdraws its routes only
    Given the test topology exists
    Then show command "release dhcpv6 interface wan0" in namespace "b" should contain "Released"
    And show command "show ipv6 route" in namespace "a" should eventually not contain "2001:db8:100::/56"
    And show command "show ipv6 route" in namespace "a" should contain "2001:db8:71:2::/64 [110/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I execute "tests/scripts/dhcpv6_server.py ospfv3_redistribute_dhcp stop" in namespace "s1"
    And I delete namespace "a"
    And I delete namespace "b"
    And I delete namespace "s1"
    Then the test environment should be clean

@serial
@bgp_redistribute_source_change
Feature: A redistributed prefix that changes source is not withdrawn

  A prefix can move from one redistributed source to another: a kernel route
  goes, and the static or OSPF route behind it takes over. The RIB tells BGP
  of both routes. For some moves it told of the one that went first: z1
  withdrew the prefix from its neighbors, which had no route for as long
  as the advertisement interval. Which moves these were depended on nothing
  but the order the RIB keeps its sources in: kernel, static, OSPF.

  Test Topology:
  ```
  z0 ── OSPF ── z1 (AS65001) ──┬── z2 (AS65002)
                               └── z3 (AS65003)
  ```
  All are on bridge br0: 192.168.0.N/24 and 2001:db8:60::N/64, with .9 for
  z0. z1 has an advertisement interval of 5 seconds, which holds back
  announcements but not withdrawals.

  z3 has ADD-PATH: each source is a path of its own there. The path that
  goes was withdrawn at once, and the one that takes over waited. The
  second one goes out first now, for this prefix alone.

  The routes of z1, the best one first:

  | Prefix | Source | Metric |
  |--------|--------|--------|
  | 10.61.1.0/24 | kernel | 7 |
  | 10.61.1.0/24 | static | 0 |
  | 10.61.1.0/24 | OSPF, from z0 | 20 |
  | 2001:db8:61:1::/64 | kernel | 7 |
  | 2001:db8:61:1::/64 | static | 0 |

  Configuration files:
  - z0.yaml: `redistribute static` in OSPF.
  - z1.yaml: BGP `redistribute` of kernel, static and OSPF.
  - z2.yaml: AS 65002.
  - z3.yaml: AS 65003, `add-path: receive`.

  Scenario: Setup topology and announce the kernel routes
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z0" with IP "192.168.0.9/24" on bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.0.3/24" on bridge "br0"
    And I execute "ip -6 addr add 2001:db8:60::1/64 dev vz1ns nodad" in namespace "z1"
    And I execute "ip -6 addr add 2001:db8:60::2/64 dev vz2ns nodad" in namespace "z2"
    And I execute "ip -6 addr add 2001:db8:60::3/64 dev vz3ns nodad" in namespace "z3"
    And I start zebra-rs in namespace "z0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z0.yaml" to namespace "z0"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    And I execute "ip route add 10.61.1.0/24 via 192.168.0.252 metric 7" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:61:1::/64 via 2001:db8:60::252 metric 7" in namespace "z1"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "192.168.0.3" should eventually be "Established"
    And show command "show ip route" in namespace "z1" should eventually contain "O     10.61.1.0/24"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z2" should eventually contain "metric 7"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z3" should eventually contain "metric 7"
    And show command "show bgp ipv6 2001:db8:61:1::/64" in namespace "z2" should eventually contain "metric 7"
    And show command "show bgp ipv6 2001:db8:61:1::/64" in namespace "z3" should eventually contain "metric 7"

  Scenario: From kernel to static
    Given the test topology exists
    When I execute "ip route del 10.61.1.0/24 via 192.168.0.252 metric 7" in namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually contain "S  *> 10.61.1.0/24"
    And I wait 2 seconds
    And BGP route in "z2" has "10.61.1.0/24"
    And BGP route in "z3" has "10.61.1.0/24"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z2" should eventually not contain "metric 7"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z3" should eventually not contain "metric 7"

  Scenario: From static to OSPF
    Given the test topology exists
    When I apply command "delete router static ipv4" in namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually contain "O  *> 10.61.1.0/24"
    And I wait 2 seconds
    And BGP route in "z2" has "10.61.1.0/24"
    And BGP route in "z3" has "10.61.1.0/24"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z2" should eventually contain "metric 20"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z3" should eventually contain "metric 20"

  Scenario: From OSPF to kernel
    Given the test topology exists
    When I execute "ip route add 10.61.1.0/24 via 192.168.0.252 metric 7" in namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually contain "K  *> 10.61.1.0/24"
    And I wait 2 seconds
    And BGP route in "z2" has "10.61.1.0/24"
    And BGP route in "z3" has "10.61.1.0/24"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z2" should eventually contain "metric 7"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z3" should eventually contain "metric 7"

  Scenario: From kernel to OSPF
    Given the test topology exists
    When I execute "ip route del 10.61.1.0/24 via 192.168.0.252 metric 7" in namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually contain "O  *> 10.61.1.0/24"
    And I wait 2 seconds
    And BGP route in "z2" has "10.61.1.0/24"
    And BGP route in "z3" has "10.61.1.0/24"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z2" should eventually contain "metric 20"
    And show command "show bgp ipv4 10.61.1.0/24" in namespace "z3" should eventually contain "metric 20"

  Scenario: From kernel to static, IPv6
    Given the test topology exists
    When I execute "ip -6 route del 2001:db8:61:1::/64 via 2001:db8:60::252 metric 7" in namespace "z1"
    Then show command "show ipv6 route" in namespace "z1" should eventually contain "S  *> 2001:db8:61:1::/64"
    And I wait 2 seconds
    And BGP route in "z2" has "2001:db8:61:1::/64"
    And BGP route in "z3" has "2001:db8:61:1::/64"
    And show command "show bgp ipv6 2001:db8:61:1::/64" in namespace "z2" should eventually not contain "metric 7"
    And show command "show bgp ipv6 2001:db8:61:1::/64" in namespace "z3" should eventually not contain "metric 7"

  Scenario: A prefix whose last source goes is withdrawn
    Given the test topology exists
    When I apply command "delete router static" in namespace "z0"
    And I apply command "delete router static" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.61.1.0/24"
    And BGP route in "z3" should eventually not have "10.61.1.0/24"
    And BGP route in "z2" should eventually not have "2001:db8:61:1::/64"
    And BGP route in "z3" should eventually not have "2001:db8:61:1::/64"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z0"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z0"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete bridge "br0"
    Then the test environment should be clean

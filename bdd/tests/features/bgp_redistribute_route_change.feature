@serial
@bgp_redistribute_route_change
Feature: A redistributed route that changes is not withdrawn

  When a route that BGP redistributes gets another metric or next hop, it is
  still there. z1 used to withdraw the prefix from its neighbors and then
  announce it again, so for as long as the advertisement interval they had no
  route. Now it announces the new form alone.

  Test Topology:
  ```
  z1 (AS65001) ──┬── z2 (AS65002)
                 └── z3 (AS65003)
  ```
  All are on bridge br0: 192.168.0.N/24 and 2001:db8:60::N/64. z1 has an
  advertisement interval of 5 seconds, which holds back announcements but not
  withdrawals. z3 has ADD-PATH for IPv6, which is served in another way.

  Routes added with `ip route add` in z1:

  | Route | Metric |
  |-------|--------|
  | 10.60.1.0/24 | 70, then 60 |
  | 2001:db8:60:1::/64 | 70, then 60 |

  Configuration files:
  - z1.yaml: `redistribute kernel` for IPv4 and IPv6.
  - z2.yaml: AS 65002.
  - z3.yaml: AS 65003, `add-path receive`.

  Scenario: Setup topology and announce the routes
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.0.3/24" on bridge "br0"
    And I execute "ip -6 addr add 2001:db8:60::1/64 dev vz1ns nodad" in namespace "z1"
    And I execute "ip -6 addr add 2001:db8:60::2/64 dev vz2ns nodad" in namespace "z2"
    And I execute "ip -6 addr add 2001:db8:60::3/64 dev vz3ns nodad" in namespace "z3"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    And I execute "ip route add 10.60.1.0/24 via 192.168.0.254 metric 70" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:60:1::/64 via 2001:db8:60::254 metric 70" in namespace "z1"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "192.168.0.3" should eventually be "Established"
    And show command "show bgp ipv4 10.60.1.0/24" in namespace "z2" should eventually contain "metric 70"
    And show command "show bgp ipv6 2001:db8:60:1::/64" in namespace "z2" should eventually contain "metric 70"
    And show command "show bgp ipv6 2001:db8:60:1::/64" in namespace "z3" should eventually contain "metric 70"

  Scenario: Another metric does not withdraw an IPv4 route
    Given the test topology exists
    When I execute "ip route add 10.60.1.0/24 via 192.168.0.254 metric 60" in namespace "z1"
    Then show command "show bgp ipv4 10.60.1.0/24" in namespace "z1" should eventually contain "metric 60"
    And BGP route in "z2" has "10.60.1.0/24"
    And show command "show bgp ipv4 10.60.1.0/24" in namespace "z2" should eventually contain "metric 60"

  Scenario: Another metric does not withdraw an IPv6 route
    Given the test topology exists
    When I execute "ip -6 route add 2001:db8:60:1::/64 via 2001:db8:60::254 metric 60" in namespace "z1"
    Then show command "show bgp ipv6 2001:db8:60:1::/64" in namespace "z1" should eventually contain "metric 60"
    And BGP route in "z2" has "2001:db8:60:1::/64"
    And BGP route in "z3" has "2001:db8:60:1::/64"
    And show command "show bgp ipv6 2001:db8:60:1::/64" in namespace "z2" should eventually contain "metric 60"
    And show command "show bgp ipv6 2001:db8:60:1::/64" in namespace "z3" should eventually contain "metric 60"

  Scenario: Another next hop does not withdraw a route
    Given the test topology exists
    When I execute "ip route replace 10.60.1.0/24 via 192.168.0.253 metric 60" in namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually contain "via 192.168.0.253"
    And BGP route in "z2" has "10.60.1.0/24"

  Scenario: A route that goes is withdrawn
    Given the test topology exists
    When I execute "ip route flush 10.60.1.0/24" in namespace "z1"
    And I execute "ip -6 route flush 2001:db8:60:1::/64" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.60.1.0/24"
    And BGP route in "z2" should eventually not have "2001:db8:60:1::/64"
    And BGP route in "z3" should eventually not have "2001:db8:60:1::/64"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete bridge "br0"
    Then the test environment should be clean

@serial
@bgp_redistribute_kernel
Feature: BGP redistribute kernel in the default instance

  `router bgp afi-safi <af> redistribute kernel` originates the routes
  other programs put in the main table (`ip route add`, a CNI,
  keepalived), with the `policy` and `metric` of the other sources. Only a
  VRF had the source before (issue 2919).

  What is not a kernel route stays out: a route under `proto dhcp`, a
  static route of zebra-rs itself, and a route under `proto bgp`, whoever
  installed it. All of them are in z1's RIB the whole time.

  Test Topology:
  ```
  z1 (AS65001) ──────────────── z2 (AS65002)
   192.168.0.1/24                192.168.0.2/24
   2001:db8:60::1/64             2001:db8:60::2/64
  ```
  Both on bridge br0; one session per family.

  Routes in z1, `10.60.N.0/24` and `2001:db8:60:N::/64`:

  | N | Installed with | Goes out |
  |---|----------------|----------|
  | 1 | `ip route add`, before zebra-rs starts | yes |
  | 2 | `ip route add ... proto static`, while it runs | yes |
  | 5 | zebra-rs, `router static` | no |
  | 7 | `ip route add ... proto dhcp` | no |
  | 8 | `ip route add ... proto bgp`, while it runs | no |
  | 9 | `ip route add ... proto bgp`, before zebra-rs starts | no |

  Configuration files:
  - z1.yaml: `redistribute kernel` in both families, and the static routes.
  - z1-policy.yaml: the same with a policy that denies N = 2, and metric 0.
  - z1-none.yaml: no `redistribute`.
  - z2.yaml: AS 65002.

  Scenario: Setup topology and establish the sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I add address "2001:db8:60::1/64" to interface "vz1ns" in namespace "z1"
    And I add address "2001:db8:60::2/64" to interface "vz2ns" in namespace "z2"
    And I execute "ip route add 10.60.1.0/24 via 192.168.0.254" in namespace "z1"
    And I execute "ip route add 10.60.9.0/24 via 192.168.0.254 proto bgp" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:60:1::/64 via 2001:db8:60::254" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:60:9::/64 via 2001:db8:60::254 proto bgp" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::2" should eventually be "Established"

  Scenario: A kernel route found at startup and one added later go out
    Given the test topology exists
    # The ones that must stay out go in first, so that a route that does go
    # out says they have been looked at.
    When I execute "ip route add 10.60.7.0/24 via 192.168.0.254 proto dhcp" in namespace "z1"
    And I execute "ip route add 10.60.8.0/24 via 192.168.0.254 proto bgp" in namespace "z1"
    And I execute "ip route add 10.60.2.0/24 via 192.168.0.254 proto static" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:60:7::/64 via 2001:db8:60::254 proto dhcp" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:60:8::/64 via 2001:db8:60::254 proto bgp" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:60:2::/64 via 2001:db8:60::254 proto static" in namespace "z1"
    Then BGP route in "z2" should eventually have "10.60.1.0/24"
    And BGP route in "z2" should eventually have "10.60.2.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:60:1::/64"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:60:2::/64"
    # The MED is the kernel's metric: IPv6 routes get 1024 by default.
    And show command "show bgp ipv6 2001:db8:60:2::/64" in namespace "z2" should contain "metric 1024"

  Scenario: Routes that are no kernel routes stay out
    Given the test topology exists
    # z1 has them all, selected.
    Then show command "show ip route" in namespace "z1" should contain "S  *> 10.60.5.0/24"
    And show command "show ip route" in namespace "z1" should contain "D  *> 10.60.7.0/24"
    And show command "show ip route" in namespace "z1" should contain "K  *> 10.60.8.0/24"
    And show command "show ip route" in namespace "z1" should contain "K  *> 10.60.9.0/24"
    And show command "show ipv6 route" in namespace "z1" should contain "S  *> 2001:db8:60:5::/64"
    And show command "show ipv6 route" in namespace "z1" should contain "D  *> 2001:db8:60:7::/64"
    And show command "show ipv6 route" in namespace "z1" should contain "K  *> 2001:db8:60:8::/64"
    And show command "show ipv6 route" in namespace "z1" should contain "K  *> 2001:db8:60:9::/64"
    And BGP route in "z2" does not have "10.60.5.0/24"
    And BGP route in "z2" does not have "10.60.7.0/24"
    And BGP route in "z2" does not have "10.60.8.0/24"
    And BGP route in "z2" does not have "10.60.9.0/24"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:60:5::/64"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:60:7::/64"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:60:8::/64"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:60:9::/64"

  Scenario: A kernel route that is deleted is withdrawn
    Given the test topology exists
    When I execute "ip route del 10.60.1.0/24" in namespace "z1"
    And I execute "ip -6 route del 2001:db8:60:1::/64" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.60.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:60:1::/64"
    And BGP route in "z2" has "10.60.2.0/24"
    And show command "show bgp ipv6" in namespace "z2" should contain "2001:db8:60:2::/64"

  Scenario: The policy and the metric of the row apply
    Given the test topology exists
    When I execute "ip route add 10.60.1.0/24 via 192.168.0.254 metric 70" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:60:1::/64 via 2001:db8:60::254 metric 70" in namespace "z1"
    Then show command "show bgp ipv4 10.60.1.0/24" in namespace "z2" should eventually contain "metric 70"
    And show command "show bgp ipv6 2001:db8:60:1::/64" in namespace "z2" should eventually contain "metric 70"
    When I apply config "z1-policy.yaml" to namespace "z1"
    Then show command "show bgp ipv4 10.60.1.0/24" in namespace "z2" should eventually contain "metric 0"
    And show command "show bgp ipv6 2001:db8:60:1::/64" in namespace "z2" should eventually contain "metric 0"
    And BGP route in "z2" should eventually not have "10.60.2.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:60:2::/64"

  Scenario: Without redistribute kernel nothing is left
    Given the test topology exists
    When I apply config "z1-none.yaml" to namespace "z1"
    Then BGP route in "z2" should eventually not have "10.60.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:60:1::/64"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

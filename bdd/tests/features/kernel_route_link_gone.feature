@serial
@kernel_route_link_gone
Feature: A kernel route goes with its interface

  Linux takes the IPv4 routes out of an interface away when it is set down
  or deleted, or loses its last address, and reports none of them (it does
  report the IPv6 ones). A route another program had added stayed in the
  RIB, and `redistribute kernel` went on announcing it: a container's
  address, long after the container and its interface were gone.

  The RIB now drops the routes the kernel dropped. Those the kernel keeps
  stay: when only the carrier goes, and a multipath route while one of its
  legs is alive.

  Test Topology:
  ```
  h1 ──── lxc0  z1 (AS65001) ──────────────── z2 (AS65002)
     ──── up1     vz1ns 192.168.0.1/24          192.168.0.2/24
     ──── up2
  ```
  z1 and z2 are on bridge br0. z1's up1 has 10.1.1.1/24 and up2 10.1.2.1/24;
  its lxc0 has no address.

  Routes added with `ip route add` in z1:

  | Route | Through |
  |-------|---------|
  | 10.244.0.11 | dev lxc0 |
  | 10.245.1.0/24 | 10.1.1.2 (up1) |
  | 10.245.2.0/24 | 10.1.1.2 (up1) and 10.1.2.2 (up2) |
  | 10.245.3.0/24 | 10.1.1.2 (up1) |

  Configuration files:
  - z1.yaml: `redistribute kernel`, and a static route to 10.245.3.0/24
    through up2, which the kernel route is preferred to.
  - z2.yaml: AS 65002.

  Scenario: Setup topology and announce the kernel routes
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "h1"
    And I connect namespace "z1" interface "lxc0" to namespace "h1" interface "eth0"
    And I connect namespace "z1" interface "up1" to namespace "h1" interface "eth1"
    And I connect namespace "z1" interface "up2" to namespace "h1" interface "eth2"
    And I execute "ip addr add 10.1.1.1/24 dev up1" in namespace "z1"
    And I execute "ip addr add 10.1.2.1/24 dev up2" in namespace "z1"
    And I execute "ip route add 10.244.0.11 dev lxc0" in namespace "z1"
    And I execute "ip route add 10.245.3.0/24 via 10.1.1.2" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I execute "ip route add 10.245.1.0/24 via 10.1.1.2" in namespace "z1"
    And I execute "ip route add 10.245.2.0/24 nexthop via 10.1.1.2 nexthop via 10.1.2.2" in namespace "z1"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP route in "z2" should eventually have "10.244.0.11/32"
    And BGP route in "z2" should eventually have "10.245.1.0/24"
    And BGP route in "z2" should eventually have "10.245.2.0/24"
    And BGP route in "z2" should eventually have "10.245.3.0/24"

  Scenario: The routes stay when only the carrier goes
    Given the test topology exists
    When I execute "ip link set eth1 down" in namespace "h1"
    Then command "ip route show 10.245.1.0/24" in namespace "z1" should eventually contain "linkdown"
    When I wait 5 seconds
    Then BGP route in "z2" has "10.245.1.0/24"
    And BGP route in "z2" has "10.245.2.0/24"
    And BGP route in "z2" has "10.245.3.0/24"
    When I execute "ip link set eth1 up" in namespace "h1"
    Then command "ip route show 10.245.1.0/24" in namespace "z1" should eventually not contain "linkdown"

  Scenario: An interface set down takes its routes along
    Given the test topology exists
    When I execute "ip link set up1 down" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.245.1.0/24"
    And BGP route in "z2" should eventually not have "10.245.3.0/24"
    # One leg of this one is on up2.
    And BGP route in "z2" has "10.245.2.0/24"
    And show command "show ip route" in namespace "z1" should not contain "K  *> 10.245.1.0/24"

  Scenario: A route of zebra-rs takes the place of the one that went
    Given the test topology exists
    Then show command "show ip route" in namespace "z1" should eventually contain "S  *> 10.245.3.0/24 [1/0] via 10.1.2.2, up2"
    And command "ip route show 10.245.3.0/24" in namespace "z1" should eventually contain "via 10.1.2.2 dev up2"

  Scenario: A route that is added again is announced again
    Given the test topology exists
    When I execute "ip link set up1 up" in namespace "z1"
    And I execute "ip route add 10.245.1.0/24 via 10.1.1.2" in namespace "z1"
    Then BGP route in "z2" should eventually have "10.245.1.0/24"

  Scenario: The last address of an interface takes its routes along
    Given the test topology exists
    When I execute "ip addr del 10.1.1.1/24 dev up1" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.245.1.0/24"
    And BGP route in "z2" has "10.245.2.0/24"

  Scenario: A deleted interface takes its routes along
    Given the test topology exists
    Then BGP route in "z2" has "10.244.0.11/32"
    When I execute "ip link del lxc0" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.244.0.11/32"
    And show command "show ip route" in namespace "z1" should not contain "10.244.0.11/32"

  Scenario: A deleted interface takes a multipath route whole
    Given the test topology exists
    Then BGP route in "z2" has "10.245.2.0/24"
    When I execute "ip link del up1" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.245.2.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

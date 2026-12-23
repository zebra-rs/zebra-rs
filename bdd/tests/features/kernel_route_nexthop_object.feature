@serial
@kernel_route_nexthop_object
Feature: A kernel route goes with its next-hop object

  A program can make a next hop an object of its own (`ip nexthop add`) and
  send routes through it (`ip route add ... nhid`). When the object is
  deleted Linux takes its routes away, and reports the object but not the
  IPv4 routes. They stayed in the RIB, and `redistribute kernel` went on
  announcing them.

  A group of objects goes on without a member that is gone. The objects on an
  interface go when it is set down, and unlike its other next hops they do
  not come back with it.

  Test Topology:
  ```
  h1 ──── up1   z1 (AS65001) ──────────────── z2 (AS65002)
     ──── up2     vz1ns 192.168.0.1/24          192.168.0.2/24
  ```
  z1 and z2 are on bridge br0. z1's up1 has 10.1.1.1/24 and up2 10.1.2.1/24.

  | Object | Next hop |
  |--------|----------|
  | 501, 511 | 10.1.1.2 (up1) |
  | 502, 512 | 10.1.2.2 (up2) |
  | 503 | group of 501 and 502 |
  | 513 | group of 511 and 512 |

  Routes added with `ip route add` in z1:

  | Route | Object |
  |-------|--------|
  | 10.246.1.0/24 | 501 |
  | 10.246.2.0/24 | 502 |
  | 10.246.3.0/24 | 503 |
  | 10.246.4.0/24 | 513 |

  Configuration files:
  - z1.yaml: `redistribute kernel`.
  - z2.yaml: AS 65002.

  Scenario: Setup topology and announce the kernel routes
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "h1"
    And I connect namespace "z1" interface "up1" to namespace "h1" interface "eth1"
    And I connect namespace "z1" interface "up2" to namespace "h1" interface "eth2"
    And I execute "ip addr add 10.1.1.1/24 dev up1" in namespace "z1"
    And I execute "ip addr add 10.1.2.1/24 dev up2" in namespace "z1"
    # Two of the objects and a route are there when zebra-rs starts.
    And I execute "ip nexthop add id 501 via 10.1.1.2 dev up1" in namespace "z1"
    And I execute "ip nexthop add id 502 via 10.1.2.2 dev up2" in namespace "z1"
    And I execute "ip route add 10.246.1.0/24 nhid 501" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I execute "ip nexthop add id 503 group 501/502" in namespace "z1"
    And I execute "ip nexthop add id 511 via 10.1.1.2 dev up1" in namespace "z1"
    And I execute "ip nexthop add id 512 via 10.1.2.2 dev up2" in namespace "z1"
    And I execute "ip nexthop add id 513 group 511/512" in namespace "z1"
    And I execute "ip route add 10.246.2.0/24 nhid 502" in namespace "z1"
    And I execute "ip route add 10.246.3.0/24 nhid 503" in namespace "z1"
    And I execute "ip route add 10.246.4.0/24 nhid 513" in namespace "z1"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP route in "z2" should eventually have "10.246.1.0/24"
    And BGP route in "z2" should eventually have "10.246.2.0/24"
    And BGP route in "z2" should eventually have "10.246.3.0/24"
    And BGP route in "z2" should eventually have "10.246.4.0/24"

  Scenario: A deleted object takes its routes along
    Given the test topology exists
    When I execute "ip nexthop del id 501" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.246.1.0/24"
    And show command "show ip route" in namespace "z1" should not contain "10.246.1.0/24"
    And BGP route in "z2" has "10.246.2.0/24"

  Scenario: A group goes on without the member
    Given the test topology exists
    Then show command "show ip route" in namespace "z1" should eventually contain "K  *> 10.246.3.0/24 [0/0] via 10.1.2.2, up2"
    And BGP route in "z2" has "10.246.3.0/24"

  Scenario: A group goes with its last member
    Given the test topology exists
    When I execute "ip nexthop del id 502" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.246.3.0/24"
    And BGP route in "z2" should eventually not have "10.246.2.0/24"
    And BGP route in "z2" has "10.246.4.0/24"

  Scenario: An object does not come back with its interface
    Given the test topology exists
    When I execute "ip link set up1 down" in namespace "z1"
    And I execute "ip link set up1 up" in namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually contain "C  *> 10.1.1.0/24 is directly connected, up1"
    And BGP route in "z2" has "10.246.4.0/24"
    When I execute "ip link set up2 down" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.246.4.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

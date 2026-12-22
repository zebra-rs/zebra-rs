@serial
@ospfv2_redistribute_kernel
Feature: OSPFv2 redistribute kernel leaves out the routes BGP installed

  `redistribute kernel` originates an AS-External LSA for a route another
  program put in the main table, and none for one under `proto bgp`: it is
  another BGP daemon's, or was left by an earlier run of zebra-rs.

  b has two of each, one from before zebra-rs starts and one from after.

  Test Topology:
  ```
    a (10.0.0.1) ──── b (ASBR, 10.0.0.2)
                      redistribute kernel
  ```

  Scenario: The kernel routes are external routes on the neighbor, those of BGP are not
    Given a clean test environment
    When I create namespace "a"
    And I create namespace "b"
    And I connect namespace "a" interface "ethb" to namespace "b" interface "etha"
    And I add address "10.0.12.2/30" to interface "etha" in namespace "b"
    And I execute "ip route add 10.62.9.0/24 via 10.0.12.1 proto bgp" in namespace "b"
    And I execute "ip route add 10.62.1.0/24 via 10.0.12.1" in namespace "b"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    Then show command "show ospf neighbor" in namespace "a" should eventually contain "Full"
    And show command "show ospf route" in namespace "a" should eventually contain "10.62.1.0/24"
    When I execute "ip route add 10.62.8.0/24 via 10.0.12.1 proto bgp" in namespace "b"
    And I execute "ip route add 10.62.2.0/24 via 10.0.12.1" in namespace "b"
    Then show command "show ospf route" in namespace "a" should eventually contain "10.62.2.0/24"
    And show command "show ip route" in namespace "b" should contain "K  *> 10.62.8.0/24"
    And show command "show ip route" in namespace "b" should contain "K  *> 10.62.9.0/24"
    And show command "show ospf route" in namespace "a" should not contain "10.62.8.0/24"
    And show command "show ospf route" in namespace "a" should not contain "10.62.9.0/24"

  Scenario: Teardown topology
    When I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I delete namespace "a"
    And I delete namespace "b"
    Then the test environment should be clean

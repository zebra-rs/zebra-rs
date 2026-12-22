@serial
@ospfv3_redistribute_kernel
Feature: OSPFv3 redistribute kernel leaves out the routes BGP installed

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
    And I add address "2001:db8:12::2/64" to interface "etha" in namespace "b"
    And I execute "ip -6 route add 2001:db8:62:9::/64 via 2001:db8:12::1 proto bgp" in namespace "b"
    And I execute "ip -6 route add 2001:db8:62:1::/64 via 2001:db8:12::1" in namespace "b"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    Then show command "show ospfv3 neighbor" in namespace "a" should eventually contain "Full"
    And show command "show ospfv3 route" in namespace "a" should eventually contain "2001:db8:62:1::/64"
    When I execute "ip -6 route add 2001:db8:62:8::/64 via 2001:db8:12::1 proto bgp" in namespace "b"
    And I execute "ip -6 route add 2001:db8:62:2::/64 via 2001:db8:12::1" in namespace "b"
    Then show command "show ospfv3 route" in namespace "a" should eventually contain "2001:db8:62:2::/64"
    And show command "show ipv6 route" in namespace "b" should contain "K  *> 2001:db8:62:8::/64"
    And show command "show ipv6 route" in namespace "b" should contain "K  *> 2001:db8:62:9::/64"
    And show command "show ospfv3 route" in namespace "a" should not contain "2001:db8:62:8::/64"
    And show command "show ospfv3 route" in namespace "a" should not contain "2001:db8:62:9::/64"

  Scenario: Teardown topology
    When I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I delete namespace "a"
    And I delete namespace "b"
    Then the test environment should be clean

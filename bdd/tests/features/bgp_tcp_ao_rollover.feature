@bgp_tcp_ao_rollover
Feature: Change of the TCP-AO key inside a BGP session (RFC 5925 RNextKeyID)
  As a network operator
  I want to take a key out of a key chain on one router after the other
  and have the sessions go over to the next key without a reset.

  Test Topology:
  ```
    z2 (AS 65002) -- 10.0.12.0/30 -- z1 (AS 65001) -- vrf red, 10.0.13.0/30 -- z3 (AS 65003)
  ```

  Config files:
  - z1.yaml, z2.yaml, z3.yaml: the key chain KEYS with key 1 (IDs 101)
    and key 2 (IDs 102), and the sessions under it. The key with the
    lowest key ID is used.

  Scenario: The sessions are made under the first key
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I create namespace "z3"
    And I connect namespace "z1" interface "eth2" to namespace "z2" interface "eth0"
    And I connect namespace "z1" interface "eth3" to namespace "z3" interface "eth0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    Then BGP session in "z2" to "10.0.12.1" should eventually be "Established"
    And BGP session in "z3" to "10.0.13.1" should eventually be "Established"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should contain "send-id 101, recv-id 101"
    And show command "show bgp vrf red neighbor" in namespace "z1" should contain "send-id 101, recv-id 101"

  # The neighbors use the old key: z1 asks for the new one and goes on
  # under the old one until they ask for it too.
  Scenario: One end is to use the second key and the other is not yet
    Given the test topology exists
    When I apply command "delete key-chains key-chain KEYS key 1" in namespace "z1"
    Then show command "show bgp neighbor 10.0.12.2" in namespace "z1" should eventually contain "send-id 102, recv-id 102"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should eventually contain "TCP-AO key change: still under send-id 101, recv-id 101"
    And show command "show bgp vrf red neighbor" in namespace "z1" should eventually contain "TCP-AO key change: still under send-id 101, recv-id 101"
    When I wait 15 seconds
    Then BGP session in "z2" to "10.0.12.1" should be "Established"
    And BGP session in "z3" to "10.0.13.1" should be "Established"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should contain "TCP-AO key change"

  Scenario: The other ends follow and the sessions are not reset
    Given the test topology exists
    When I apply command "delete key-chains key-chain KEYS key 1" in namespace "z2"
    And I apply command "delete key-chains key-chain KEYS key 1" in namespace "z3"
    Then show command "show bgp neighbor 10.0.12.1" in namespace "z2" should eventually contain "send-id 102, recv-id 102"
    And show command "show bgp neighbor 10.0.13.1" in namespace "z3" should eventually contain "send-id 102, recv-id 102"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should eventually not contain "TCP-AO key change"
    And show command "show bgp vrf red neighbor" in namespace "z1" should eventually not contain "TCP-AO key change"
    And show command "show bgp neighbor 10.0.12.1" in namespace "z2" should eventually not contain "TCP-AO key change"
    And show command "show bgp neighbor 10.0.13.1" in namespace "z3" should eventually not contain "TCP-AO key change"
    And daemon log in namespace "z1" should eventually contain "changed to the tcp-ao key (send-id 102, recv-id 102)"
    When I wait 15 seconds
    Then BGP session in "z2" to "10.0.12.1" should be "Established"
    And BGP session in "z3" to "10.0.13.1" should be "Established"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should not contain "Last reset"
    And show command "show bgp vrf red neighbor" in namespace "z1" should not contain "Last reset"
    And show command "show bgp neighbor 10.0.12.1" in namespace "z2" should not contain "Last reset"
    And show command "show bgp neighbor 10.0.13.1" in namespace "z3" should not contain "Last reset"

  # The old key is off the connections, and they work.
  Scenario: Routes pass under the second key
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 203.0.113.2/32" in namespace "z2"
    Then show command "show bgp" in namespace "z1" should eventually contain "203.0.113.2/32"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    Then the test environment should be clean

@serial
@bgp_vrf_neighbors_multihop
Feature: Every neighbor of a VRF comes up with ebgp-multihop
  As a network operator
  I want each neighbor of a VRF to start, whatever it is configured with
  So that a VRF configured in one commit has all of its sessions.

  `ebgp-multihop`, like `ttl-security`, `port`, `disable-connected-check`
  and `ip-transparent`, starts the neighbor it is set on. In a VRF that
  came before the neighbor had its number: the first neighbor was started
  over and over, and the others stayed Idle and refused the connections of
  their CEs.

  Test Topology:
  ```
   pe (AS 65001, VRF cust)
     to-ce1 10.1.1.1/30 ───── to-pe 10.1.1.2/30  ce1 (AS 65011)
     to-ce2 10.1.2.1/30 ───── to-pe 10.1.2.2/30  ce2 (AS 65012)
  ```

  Scenario: Both sessions come up
    Given a clean test environment
    When I create namespace "pe"
    And I create namespace "ce1"
    And I create namespace "ce2"
    And I connect namespace "pe" interface "to-ce1" to namespace "ce1" interface "to-pe"
    And I connect namespace "pe" interface "to-ce2" to namespace "ce2" interface "to-pe"
    And I start zebra-rs in namespace "pe"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "ce2"
    And I apply config "pe.yaml" to namespace "pe"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "ce2.yaml" to namespace "ce2"
    Then BGP session in "ce1" to "10.1.1.1" should eventually be "Established"
    And BGP session in "ce2" to "10.1.2.1" should eventually be "Established"
    And command "ip route show vrf cust" in namespace "pe" should eventually contain "10.99.1.0/24"
    And command "ip route show vrf cust" in namespace "pe" should eventually contain "10.99.2.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe"
    And I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "ce2"
    And I delete namespace "pe"
    And I delete namespace "ce1"
    And I delete namespace "ce2"
    Then the test environment should be clean

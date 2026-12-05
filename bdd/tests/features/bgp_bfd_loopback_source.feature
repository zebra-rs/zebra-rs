@serial
@bgp_bfd_loopback_source
Feature: BFD beside an eBGP session between loopbacks
  As a network operator
  I want the single-hop BFD session of an eBGP session sourced from a
  loopback address to stay up
  So that an interface address change does not take the BGP session down.

  Test Topology:
  ```
  ┌─────────────────────────────────────────┐
  │                   br0                    │
  └─────────────┬───────────────┬───────────┘
                │               │
           ┌────┴────┐     ┌────┴────┐
           │   z1    │     │   z2    │
           │ AS65001 │     │ AS65002 │
           │ 10.0.0. │     │ 10.0.0. │
           │  1/24   │     │  2/24   │
           │ lo .255 │     │ lo .255 │
           │  .0.1/32│     │  .0.2/32│
           └─────────┘     └─────────┘
  ```

  z1 and z2 peer eBGP between their loopbacks (10.255.0.1 and
  10.255.0.2) with `disable-connected-check`, each loopback reached by a
  static route over br0, and run BFD beside the session. The neighbor is
  on no connected subnet and the session is sourced from a loopback, so
  the BFD session is on no interface: its packets go where the route to
  the neighbor goes.

  The interface of a single-hop BFD session is worked out again at every
  interface address change. It used to come out as `lo` then, the
  interface the session's local address is on: BFD was sent and expected
  on the loopback, went down, and took the BGP session with it.

  Config files:
  - z{1,2}.yaml: loopback peering, `disable-connected-check`, `bfd enabled true`.

  Scenario: Setup topology, BGP and BFD come up
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "10.0.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "10.0.0.2/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "10.255.0.2" should eventually be "Established"
    And BGP session in "z2" to "10.255.0.1" should eventually be "Established"
    And show command "show bfd peers" in namespace "z1" should eventually contain "Status: up"
    And show command "show bfd peers" in namespace "z2" should eventually contain "Status: up"
    And show command "show bfd peers" in namespace "z1" should contain "Interface: -"
    And show command "show bfd peers" in namespace "z2" should contain "Interface: -"

  Scenario: An address change leaves the BFD session where it is
    Given the test topology exists
    # Any address on any interface: every BFD key is worked out again.
    When I add address "192.0.2.1/32" to interface "lo" in namespace "z1"
    And I add address "192.0.2.2/32" to interface "lo" in namespace "z2"
    # Longer than the detection time (900 ms) and the redial after a reset.
    And I wait 10 seconds
    Then show command "show bfd peers" in namespace "z1" should not contain "Interface: lo"
    And show command "show bfd peers" in namespace "z2" should not contain "Interface: lo"
    And show command "show bfd peers" in namespace "z1" should contain "Status: up"
    And show command "show bfd peers" in namespace "z2" should contain "Status: up"
    And BGP session in "z1" to "10.255.0.2" should be "Established"
    And BGP session in "z2" to "10.255.0.1" should be "Established"
    # A session that was never reset shows no such line.
    And show command "show bgp neighbor 10.255.0.2" in namespace "z1" should not contain "Last reset"
    And show command "show bgp neighbor 10.255.0.1" in namespace "z2" should not contain "Last reset"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

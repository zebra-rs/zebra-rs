@serial
@bgp_bfd_key_at_established
Feature: The BFD session moves to the session's interface at Established
  As a network operator
  I want the single-hop BFD session of a neighbor that is on no connected
  subnet to be put on the interface of its BGP session when that session
  establishes
  So that it does not move, and reset the session, at some later time.

  Test Topology:
  ```
  ┌──────────────┐                ┌──────────────────┐
  │      z1      │ i1          i1 │        z2        │
  │   AS65001    ├────────────────┤     AS65002      │
  │ 10.0.0.1/24  │                │ 10.0.0.2/24      │
  │              │                │ lo 10.255.0.2/32 │
  └──────────────┘                └──────────────────┘
  ```

  z1 peers with z2's loopback under `disable-connected-check`, from its
  own link address. Nothing in z1's configuration says which interface
  that neighbor is on, so its BFD session starts on none. The BGP
  session's local address says it: i1.

  The BFD session used to stay where it was until the next interface
  address change, however much later. It is now put on i1 when the BGP
  session establishes, and it is moved there in place: it keeps its
  discriminators and its state, so z2 sees no change, and the BGP session
  that has just come up is not reset. Replacing the BFD session, as was
  done before, is seen by the neighbor as BFD going down: z2 reset the
  BGP session once, 7 seconds after start.

  Config files:
  - z1.yaml: neighbor 10.255.0.2, `disable-connected-check`, `bfd enabled true`.
  - z2.yaml: neighbor 10.0.0.1, `update-source 10.255.0.2`, `bfd enabled true`.

  Scenario: Setup topology, the first Established puts BFD on the link
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I connect namespace "z2" interface "i1" to namespace "z1" interface "i1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    # No address is added and no configuration changes after this.
    Then show command "show bfd peers" in namespace "z1" should eventually contain "Interface: i1"
    And show command "show bfd peers" in namespace "z2" should contain "Interface: i1"

  Scenario: The move resets nobody
    Given the test topology exists
    # Longer than the BFD detection time (900 ms): a neighbor that took
    # the move for BFD going down has reset the session by now.
    When I wait 5 seconds
    Then BGP session in "z1" to "10.255.0.2" should be "Established"
    And BGP session in "z2" to "10.0.0.1" should be "Established"
    # A session that was never reset shows no such line.
    And show command "show bgp neighbor 10.255.0.2" in namespace "z1" should not contain "Last reset"
    And show command "show bgp neighbor 10.0.0.1" in namespace "z2" should not contain "Last reset"
    And show command "show bfd peers" in namespace "z1" should contain "Status: up"
    And show command "show bfd peers" in namespace "z2" should contain "Status: up"
    And show command "show bfd peers" in namespace "z1" should contain "Interface: i1"
    And show command "show bfd peers" in namespace "z1" should not contain "Interface: -"

  Scenario: It stays there
    Given the test topology exists
    When I wait 15 seconds
    Then BGP session in "z1" to "10.255.0.2" should be "Established"
    And BGP session in "z2" to "10.0.0.1" should be "Established"
    And show command "show bgp neighbor 10.255.0.2" in namespace "z1" should not contain "Last reset"
    And show command "show bgp neighbor 10.0.0.1" in namespace "z2" should not contain "Last reset"
    And show command "show bfd peers" in namespace "z1" should contain "Status: up"
    And show command "show bfd peers" in namespace "z1" should contain "Interface: i1"
    And show command "show bfd peers" in namespace "z2" should contain "Status: up"

  # Pure P2P topology (no bridge): deleting each namespace destroys the
  # veth pair ends it holds, so only daemons and namespaces need teardown.
  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    Then the test environment should be clean

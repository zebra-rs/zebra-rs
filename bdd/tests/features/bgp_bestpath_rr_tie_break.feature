@serial
@bgp_bestpath_rr_tie_break
Feature: Best-path ties between reflected copies: CLUSTER_LIST length, then peer address
  As a network operator with redundant route reflectors
  I want two reflected copies of one route decided as RFC 4456 §9 and
  RFC 4271 §9.1.2.2 (g) say: the copy that crossed fewer reflectors,
  then the copy from the neighbor with the lower address
  So that the best path does not depend on the order the neighbors were
  configured in.

  Reflected copies of one route carry the same ORIGINATOR_ID, so they tie
  on the BGP Identifier (step f). RFC 4456 §9 then prefers the shorter
  CLUSTER_LIST, and step (g) the lower peer address. zebra-rs had neither:
  it went from step (f) to the neighbor's internal slot number, which
  follows the order neighbors were configured in. Each node below
  configures the neighbor that should LOSE first, so the slot order and
  the RFC order disagree.

  Test Topology (one bridge, all AS 65001, z2 and z3 are reflectors):
  ```
  ┌──────────────────────────────────────────────────────────┐
  │                           br0                            │
  └──────┬───────────────┬───────────────┬───────────────┬───┘
     ┌───┴───┐       ┌───┴───┐       ┌───┴───┐       ┌───┴───┐
     │  z1   │       │  z2   │       │  z3   │       │  z4   │
     │origin.│       │  RR   │       │  RR   │       │receiv.│
     └───────┘       └───────┘       └───────┘       └───────┘
  ```
  Router-ids are 10.51.0.N; session addresses are 192.168.51.N.

  - z1 sends 10.51.1.0/24 to z2 and z3.
  - z2 and z3 are reflectors, each a client of the other; z1 and z4 are
    clients of both.
  - z2 hears the route from z1 (no CLUSTER_LIST) and from z3 (CLUSTER_LIST
    10.51.0.3). z3 is configured first, so it has the lower slot.
  - z4 hears it from z2 (CLUSTER_LIST 10.51.0.2) and from z3 (CLUSTER_LIST
    10.51.0.3). z3 is configured first, so it has the lower slot.

  Config files:
  - z1.yaml: the originator.
  - z2-first.yaml / z2.yaml: reflector; z3 alone first, then everyone.
  - z3.yaml: reflector.
  - z4-first.yaml / z4.yaml: receiver; z3 alone first, then both.

  Scenario: Setup topology and establish every session
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.51.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.51.2/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.51.3/24" on bridge "br0"
    And I create namespace "z4" with IP "192.168.51.4/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I start zebra-rs in namespace "z4"
    # The losing neighbor first, so it takes the lower slot.
    And I apply config "z2-first.yaml" to namespace "z2"
    And I apply config "z4-first.yaml" to namespace "z4"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z4.yaml" to namespace "z4"
    And I apply config "z3.yaml" to namespace "z3"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z2" to "192.168.51.1" should eventually be "Established"
    And BGP session in "z2" to "192.168.51.3" should eventually be "Established"
    And BGP session in "z2" to "192.168.51.4" should eventually be "Established"
    And BGP session in "z3" to "192.168.51.1" should eventually be "Established"
    And BGP session in "z3" to "192.168.51.4" should eventually be "Established"

  Scenario: A reflector prefers the copy with the shorter CLUSTER_LIST
    Given the test topology exists
    # Both copies first, so the best path below is chosen between two.
    Then show command "show bgp 10.51.1.0/24" in namespace "z2" should eventually contain "Paths: (2 available)"
    And show command "show bgp 10.51.1.0/24" in namespace "z2" should eventually contain "Cluster list: 10.51.0.3"
    # The copy straight from z1 (no CLUSTER_LIST) beats the one through
    # z3 (one cluster id), although z3 has the lower slot.
    And show command "show bgp 10.51.1.0/24" in namespace "z2" should eventually contain "(internal best) from 192.168.51.1"
    And show command "show bgp 10.51.1.0/24" in namespace "z2" should contain "Reason: shorter CLUSTER_LIST"

  Scenario: The receiver prefers the copy from the reflector with the lower address
    Given the test topology exists
    Then show command "show bgp 10.51.1.0/24" in namespace "z4" should eventually contain "Paths: (2 available)"
    And show command "show bgp 10.51.1.0/24" in namespace "z4" should eventually contain "Cluster list: 10.51.0.2"
    And show command "show bgp 10.51.1.0/24" in namespace "z4" should eventually contain "Cluster list: 10.51.0.3"
    # Same ORIGINATOR_ID, one cluster id each: z2 (192.168.51.2) beats
    # z3 (192.168.51.3), although z3 has the lower slot.
    And show command "show bgp 10.51.1.0/24" in namespace "z4" should eventually contain "(internal best) from 192.168.51.2"
    And show command "show bgp 10.51.1.0/24" in namespace "z4" should contain "Reason: lowest peer address"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I stop zebra-rs in namespace "z4"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete namespace "z4"
    And I delete bridge "br0"
    Then the test environment should be clean

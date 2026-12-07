@isis_flood_new_neighbor
@isis
Feature: IS-IS gives a new neighbor the LSP that lists it, at once
  A router that gains a neighbor on a point-to-point link sends it the
  LSPs it holds, its own among them, and builds a new version of its
  own that lists the neighbor. A router that has originated nothing for
  ten seconds builds it 50 ms later: the neighbor is sent two versions
  of one LSP, 50 ms apart, and needs the second to use the link.

    n1 ------ n2
        p2p

  n1 is configured and left alone for twelve seconds; then n2 is. Once
  n2 has the adjacency it must hold, within six seconds, the LSP of n1
  that lists n2 as a neighbor. Nothing else carries that line: n2's own
  LSP lists n1.

  Two things stood in the way. LSPs marked for a circuit left a second
  later, so that the two versions left as one: that hid the other. And
  a router dropped a new version of an LSP that arrived within 100 ms
  of the one before, `min-lsp-arrival-time`, on by default: with LSPs
  sent 33 ms after they are marked, the second version was dropped, and
  n2 held the first until n1 read n2's next CSNP, ten seconds later.
  The limit is off now unless it is configured.

  Config files: n1.yaml  n2.yaml

  Scenario: n1 alone on the link
    Given a clean test environment
    When I create namespace "n1"
    And I create namespace "n2"
    And I connect namespace "n1" interface "n1-n2" to namespace "n2" interface "n2-n1"
    And I start zebra-rs in namespace "n1"
    And I start zebra-rs in namespace "n2"
    And I apply config "n1.yaml" to namespace "n1"
    Then show command "show isis database detail" in namespace "n1" should eventually contain "n1.00-00"
    And show command "show isis database detail" in namespace "n1" should not contain "Neighbor ID: 0000.0000.0002.00"

  Scenario: n2 joins and holds the LSP that lists it within seconds
    Given the test topology exists
    When I wait 12 seconds
    And I apply config "n2.yaml" to namespace "n2"
    Then isis neighbor in namespace "n2" at level 2 on interface "n2-n1" should be up
    And show command "show isis database detail" in namespace "n2" should contain "Neighbor ID: 0000.0000.0002.00" within 6 seconds
    # What both ends compute once each LSP lists the other.
    And show command "show ip route" in namespace "n2" should eventually contain "10.0.96.1/32 [115/20]"
    And show command "show ip route" in namespace "n1" should eventually contain "10.0.96.2/32 [115/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "n1"
    And I stop zebra-rs in namespace "n2"
    And I delete namespace "n1"
    And I delete namespace "n2"
    Then the test environment should be clean

@isis_spf_lost_adjacency
Feature: IS-IS routes around an adjacency it lost before its LSP is rebuilt
  SPF runs as soon as an adjacency is lost, and the router's own LSP is
  rebuilt `lsp-gen-interval` later. The first hops of SPF are the
  router's adjacencies as they are, not as its LSP last listed them.

  SPF used to read them from the LSP alone. Until the LSP was rebuilt,
  the path through the lost neighbour was the shortest, it had no
  interface to leave by, and the routes behind it were gone, though
  another way to them was up: for 50 ms to 200 ms by default, and for up
  to five seconds deep in a burst.

         10     10.0.12.0/24    10     10.0.24.0/24
     ┌─────(i2)──────────(i1) r2 (i4)──────────(i2)─────┐
    r1                                                  r4  lo 10.255.0.4/32
     └─────(i3)──────────(i1) r3 (i4)──────────(i3)─────┘
         50     10.0.13.0/24    10     10.0.34.0/24

  r1 reaches r4 through r2 at 30, or through r3 at 70. Its LSP is built
  ten seconds after a change that follows a quiet spell, so the gap is
  wide enough to see. IS-IS is taken off r1's link to r2: r1 ends the
  adjacency at once, and r2, which hears nothing amiss for its hold
  time, goes on listing r1. r1's route to r4 must move to r3 within
  three seconds, well before its LSP stops listing r2.

  Config files: r1.yaml  r2.yaml  r3.yaml  r4.yaml

  Scenario: Four routers, two ways from r1 to r4
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r3"
    And I create namespace "r4"
    And I connect namespace "r1" interface "i2" to namespace "r2" interface "i1"
    And I connect namespace "r1" interface "i3" to namespace "r3" interface "i1"
    And I connect namespace "r2" interface "i4" to namespace "r4" interface "i2"
    And I connect namespace "r3" interface "i4" to namespace "r4" interface "i3"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I start zebra-rs in namespace "r3"
    And I start zebra-rs in namespace "r4"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r3.yaml" to namespace "r3"
    And I apply config "r4.yaml" to namespace "r4"
    Then isis neighbor in namespace "r1" at level 2 on interface "i2" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i3" should be up
    And show command "show ip route" in namespace "r1" should eventually contain "10.255.0.4/32 [115/30]"

  Scenario: The route moves to r3 at once, before r1's LSP is rebuilt
    Given the test topology exists
    When I apply command "set router isis lsp-gen-interval initial-wait 10000" in namespace "r1"
    And I apply command "set router isis lsp-gen-interval secondary-wait 10000" in namespace "r1"
    And I apply command "set router isis lsp-gen-interval maximum-wait 10000" in namespace "r1"
    # A burst ends when no LSP was built for twice the maximum wait: the
    # next change is then in an LSP the initial wait, ten seconds, later.
    And I wait 22 seconds
    And I apply command "delete router isis interface i2 ipv4 enabled" in namespace "r1"
    Then show command "show ip route" in namespace "r1" should contain "10.255.0.4/32 [115/70]" within 3 seconds
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r3"
    And I stop zebra-rs in namespace "r4"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r3"
    And I delete namespace "r4"
    Then the test environment should be clean

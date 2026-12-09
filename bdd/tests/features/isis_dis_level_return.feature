@isis_dis_level_return
@isis
Feature: A DIS that leaves a level and comes back originates its pseudonode LSP again
  The designated router of a LAN originates the LAN's pseudonode LSP,
  and every path across the LAN goes through that LSP. `is-type` takes
  a level from the whole router: its LSPs of that level are purged, the
  pseudonode LSP with them. Its neighbours keep the adjacency until the
  hold time of its last Hello runs out, and so does the router itself.

  When `is-type` gave the level back before then, nothing had changed
  on the LAN: the adjacencies were up, the router was the designated
  router still, and no election ran. The router originated its own LSP
  again and not the pseudonode LSP, which an election is what asks for.
  The level had no path across the LAN, for as long as nothing made the
  LAN elect again.

  r1 and r2 are in one area at both levels. A point-to-point link
  (metric 10) runs level 2 only, a LAN (metric 30) both levels, and r1
  is the designated router of the LAN (priority 100). Level 1 reaches
  the other router's loopback across the LAN at 40, level 2 over the
  point-to-point link at 20: a route at 40 says that level 1 crosses
  the LAN. The hold time is 60 seconds, so r1 is back long before any
  adjacency is given up.

  ```
     10.0.1.1/24     metric 10, level 2, p2p     10.0.1.2/24
        (i1)──────────────────────────────────────(i1)
    ┌────┴────┐                                ┌────┴────┐
    │ r1 (DIS)│                                │   r2    │
    └────┬────┘                                └────┬────┘
        (i2)──────────────────────────────────────(i2)
     10.0.2.1/24    metric 30, both levels, LAN   10.0.2.2/24
   lo 10.255.0.1/32                           lo 10.255.0.2/32
  ```

  Config files: r1.yaml  r2.yaml

  Scenario: Level 1 crosses the LAN through r1's pseudonode LSP
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I connect namespace "r1" interface "i1" to namespace "r2" interface "i1"
    And I connect namespace "r1" interface "i2" to namespace "r2" interface "i2"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    Then isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 1 on interface "i2" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i2" should be up
    # r1 is the designated router of the LAN at both levels.
    And show command "show isis interface" in namespace "r2" should eventually contain "0000.0000.0001."
    # The route at 40 is the level-1 route across the LAN, and it is the
    # one in use.
    And show command "show isis route" in namespace "r2" should eventually contain "10.255.0.1/32      40"
    And show command "show ip route" in namespace "r2" should eventually contain "10.255.0.1/32 [115/40] via 10.0.2.1, i2"
    And show command "show ip route" in namespace "r1" should eventually contain "10.255.0.2/32 [115/40] via 10.0.2.2, i2"

  Scenario: r1 leaves level 1, and level 2 is used
    Given the test topology exists
    When I apply command "set router isis is-type level-2-only" in namespace "r1"
    Then show command "show isis route" in namespace "r2" should not contain "10.255.0.1/32      40" within 20 seconds
    And show command "show ip route" in namespace "r2" should contain "10.255.0.1/32 [115/20] via 10.0.1.1, i1" within 5 seconds

  Scenario: r1 is back at level 1 within the hold time, and level 1 crosses the LAN again
    Given the test topology exists
    When I apply command "set router isis is-type level-1-2" in namespace "r1"
    # No adjacency was given up, so no election will ask for the
    # pseudonode LSP: r1 has to originate it because it has the level
    # again.
    Then show command "show isis route" in namespace "r2" should contain "10.255.0.1/32      40" within 30 seconds
    And show command "show ip route" in namespace "r2" should contain "10.255.0.1/32 [115/40] via 10.0.2.1, i2" within 10 seconds
    And show command "show ip route" in namespace "r1" should contain "10.255.0.2/32 [115/40] via 10.0.2.2, i2" within 10 seconds

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

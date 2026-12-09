@isis_circuit_level_leave
@isis
Feature: A level taken off a circuit ends its adjacencies there
  `circuit-type` says which levels a circuit runs. Taking a level off a
  circuit that had an adjacency at it changed what the router sent and
  nothing else: the adjacency stayed, with the neighbour in the LSP and
  routes over the circuit at a level the circuit was no longer in,
  until the hold time of the neighbour's last Hello had run out. The
  neighbour kept its own for as long.

  Now the adjacencies of that level end on the circuit when the level
  is taken off it, and on a point-to-point link the neighbour ends its
  own when it reads the new circuit type in the next Hello, which is
  sent at once. On a LAN the neighbour is told nothing: the Hellos of
  that level stop, and it waits for the hold time as it does for a
  router that is gone.

  r1 and r2 are in one area at both levels, on a point-to-point link
  (metric 10) and on a LAN (metric 30). The hold time is 60 seconds
  (Hello every second, multiplier 60): an adjacency that is gone within
  ten seconds of the change did not wait for it.

  ```
     10.0.1.1/24        P2P, metric 10       10.0.1.2/24
        (i1)──────────────────────────────────(i1)
    ┌────┴────┐                            ┌────┴────┐
    │   r1    │                            │   r2    │
    └────┬────┘                            └────┬────┘
        (i2)──────────────────────────────────(i2)
     10.0.2.1/24        LAN, metric 30       10.0.2.2/24
   lo 10.255.0.1/32                       lo 10.255.0.2/32
  ```

  Scenario: Two circuits, and an adjacency at each level on each
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I connect namespace "r1" interface "i1" to namespace "r2" interface "i1"
    And I connect namespace "r1" interface "i2" to namespace "r2" interface "i2"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    Then isis neighbor in namespace "r1" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 1 on interface "i2" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i2" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i2" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i2" should be up
    # The level-1 route to r2 is over the point-to-point link.
    And show command "show ip route" in namespace "r1" should eventually contain "10.255.0.2/32 [115/20] via 10.0.1.2, i1"

  Scenario: Level 1 is taken off the point-to-point circuit
    Given the test topology exists
    When I apply command "set router isis interface i1 circuit-type level-2-only" in namespace "r1"
    # r1 ends the adjacency itself, and r2 on the Hello that says level 2
    # only.
    Then isis neighbor in namespace "r1" at level 1 on interface "i1" should not be up
    And isis neighbor in namespace "r2" at level 1 on interface "i1" should not be up
    # Level 1 reaches r2 over the LAN now. The route follows the new
    # LSP, which waits for `lsp-gen-interval` this soon after the last
    # one: 200 ms, twice as long for each further LSP of the burst the
    # adjacencies coming up started, up to 5 seconds.
    And show command "show ip route" in namespace "r1" should contain "10.255.0.2/32 [115/40] via 10.0.2.2, i2" within 20 seconds
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 1 on interface "i2" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i2" should be up

  Scenario: Level 1 is back on the point-to-point circuit
    Given the test topology exists
    When I apply command "set router isis interface i1 circuit-type level-1-2" in namespace "r1"
    Then isis neighbor in namespace "r1" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i1" should be up
    And show command "show ip route" in namespace "r1" should eventually contain "10.255.0.2/32 [115/20] via 10.0.1.2, i1"

  Scenario: Level 1 is taken off the LAN circuit
    Given the test topology exists
    When I apply command "set router isis interface i2 circuit-type level-2-only" in namespace "r1"
    Then isis neighbor in namespace "r1" at level 1 on interface "i2" should not be up
    And isis neighbor in namespace "r1" at level 2 on interface "i2" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i2" should be up
    And isis neighbor in namespace "r1" at level 1 on interface "i1" should be up

  Scenario: The neighbour takes level 1 off the LAN circuit too
    Given the test topology exists
    # r2 has heard no level-1 Hello from r1 since, and holds the adjacency
    # for the hold time. It ends when r2 leaves the level itself.
    When I apply command "set router isis interface i2 circuit-type level-2-only" in namespace "r2"
    Then isis neighbor in namespace "r2" at level 1 on interface "i2" should not be up
    And isis neighbor in namespace "r2" at level 2 on interface "i2" should be up

  Scenario: Level 1 is back on the LAN circuit of both
    Given the test topology exists
    # Neither sends a level-1 Hello on the LAN by now: each has to start
    # again for the other to hear one.
    When I apply command "set router isis interface i2 circuit-type level-1-2" in namespace "r1"
    And I apply command "set router isis interface i2 circuit-type level-1-2" in namespace "r2"
    Then isis neighbor in namespace "r1" at level 1 on interface "i2" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i2" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i2" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i2" should be up

  Scenario: The neighbour on the point-to-point link hears of an is-type as well
    Given the test topology exists
    # r1 leaves level 1 altogether. Its Hello on the point-to-point link
    # says level 2 only from now on, and r2 ends its level-1 adjacency
    # there on the next one.
    When I apply command "set router isis is-type level-2-only" in namespace "r1"
    Then isis neighbor in namespace "r2" at level 1 on interface "i1" should not be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up

  Scenario: Level 1 is back on the router
    Given the test topology exists
    When I apply command "set router isis is-type level-1-2" in namespace "r1"
    Then isis neighbor in namespace "r1" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 1 on interface "i2" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i2" should be up
    And show command "show ip route" in namespace "r1" should eventually contain "10.255.0.2/32 [115/20] via 10.0.1.2, i1"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

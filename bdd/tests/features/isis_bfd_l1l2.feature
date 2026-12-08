@isis_bfd_l1l2
@isis
@bfd
Feature: One BFD session protects both adjacencies of a level-1-2 circuit
  Two routers that run level 1 and level 2 on one circuit have two
  adjacencies there and one path between them, and so one BFD session:
  a session is between two addresses on an interface, and both
  adjacencies have the same two. What the session says about the path
  is true of both, and it is there for as long as either is.

  It was the session of whichever adjacency was looked at first:

  - When the session failed, the level-1 adjacency was taken down and
    held down, and the level-2 adjacency stayed up, over a path BFD had
    just reported gone. Its routes stayed with it until its hold timer
    ran out, which is what BFD is configured to not wait for; and while
    the neighbour's Hellos went on, as they do when it is the IP path
    alone that failed, the hold timer did not run out at all.
  - When one of the two adjacencies ended, the neighbour having left
    that level, the session was given back with it. The other adjacency
    stayed up with BFD configured and no session, and nothing asked for
    one again.

  Now a failure takes down every adjacency the session is for and
  holds each down until the session is up again, and the session is
  given back when the last adjacency that uses it is gone.

  r1 and r2 are on one point-to-point link, in one area, at both
  levels, with BFD and a hold time of 10 seconds (Hello every 2
  seconds, multiplier 5). BFD is made to fail by dropping its packets
  as r2 receives them: the link stays up and the Hellos go on.

  A scenario that takes something away is followed by one that puts it
  back, so each starts from two adjacencies that are up whatever became
  of the one before.

  ```
     10.0.1.1/24                             10.0.1.2/24
        (i1)                                   (i1)
    ┌────┴────┐        P2P, L1 and L2      ┌────┴────┐
    │   r1    │────────────────────────────│   r2    │
    └─────────┘                            └─────────┘
   lo 10.255.0.1/32                       lo 10.255.0.2/32
  ```

  Scenario: Two adjacencies and one BFD session
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I connect namespace "r1" interface "i1" to namespace "r2" interface "i1"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    Then isis neighbor in namespace "r1" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    And bfd session in namespace "r1" on interface "i1" should be up
    And bfd session in namespace "r2" on interface "i1" should be up
    And show command "show bfd peers" in namespace "r1" should contain "peer 10.0.1.2"

  Scenario: A BFD failure takes both adjacencies down
    Given the test topology exists
    When I drop bfd control packets in namespace "r2"
    Then bfd session in namespace "r1" on interface "i1" should be down
    And isis neighbor in namespace "r1" at level 1 on interface "i1" should not be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should not be up
    And isis neighbor in namespace "r2" at level 1 on interface "i1" should not be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should not be up
    # Both are held down for as long as the session is: longer than the
    # hold time, with Hellos, neither has come back.
    When I wait 12 seconds
    Then isis neighbor in namespace "r1" at level 1 on interface "i1" should not be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should not be up
    And show command "show bfd peers" in namespace "r1" should contain "peer 10.0.1.2"

  Scenario: The session comes back, and both adjacencies with it
    Given the test topology exists
    When I restore bfd control packets in namespace "r2"
    Then bfd session in namespace "r1" on interface "i1" should be up
    And bfd session in namespace "r2" on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up

  Scenario: The neighbour leaves level 1, and the session stays with the level-2 adjacency
    Given the test topology exists
    When I apply command "set router isis interface i1 circuit-type level-2-only" in namespace "r2"
    # The level-1 adjacency ends when its hold time has passed without a
    # Hello for that level, on both routers.
    And I wait 5 seconds
    Then isis neighbor in namespace "r1" at level 1 on interface "i1" should not be up
    And isis neighbor in namespace "r2" at level 1 on interface "i1" should not be up
    # Long enough for a session that was given back to be seen gone.
    When I wait 5 seconds
    Then show command "show bfd peers" in namespace "r1" should contain "peer 10.0.1.2"
    And show command "show bfd peers" in namespace "r2" should contain "peer 10.0.1.1"
    And bfd session in namespace "r1" on interface "i1" should be up
    And bfd session in namespace "r2" on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up

  Scenario: The neighbour is back at level 1
    Given the test topology exists
    When I apply command "set router isis interface i1 circuit-type level-1-2" in namespace "r2"
    Then isis neighbor in namespace "r1" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    And bfd session in namespace "r1" on interface "i1" should be up
    And bfd session in namespace "r2" on interface "i1" should be up

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

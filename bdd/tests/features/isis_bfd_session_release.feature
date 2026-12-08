@isis_bfd_session_release
@isis
@bfd
Feature: IS-IS gives a BFD session back when its neighbour is gone
  IS-IS asks BFD for a session when an adjacency comes up, and the
  session is the adjacency's from then on. Three ways of losing the
  neighbour left the session behind, asked for and probing, for as long
  as the daemon ran:

  - The link went down. The adjacencies were dropped with their hold
    timers, and a hold timer running out was what released a session.
  - The neighbour went away under BFD. The BFD failure takes the
    adjacency down and keeps the session, to see the neighbour come
    back (RFC 5882), and holds the neighbour down meanwhile. A neighbour
    that sent no Hello again had no entry and no timer: nothing was left
    to give it up.
  - The session failed, the neighbour went on sending Hellos, and then
    stopped. Its hold timer ran out and lifted the hold-down, and the
    session stayed, the neighbour not having been Up.

  Now a link that goes down releases what its adjacencies held, and a
  neighbour held down is given the hold time it last asked for: without
  a Hello in that time its session is given back.

  Taking BFD off the link (`bfd enabled` deleted) gave back the sessions
  of the neighbours that were Up, and left the one kept for a neighbour
  held down, which is not. It is given back with them now and the
  hold-down lifted: without BFD the adjacency is the Hellos' alone.

  r1 and r2 are on one point-to-point link, with BFD and a hold time of
  10 seconds (Hello every 2 seconds, multiplier 5). The link is a veth
  pair, so taking one end down takes the carrier from the other: both
  ends see the link go down.

  A scenario that takes something away is followed by one that puts it
  back, so each starts from an adjacency that is up whatever became of
  the one before.

  ```
     10.0.1.1/24                             10.0.1.2/24
        (i1)                                   (i1)
    ┌────┴────┐                            ┌────┴────┐
    │   r1    │────────── P2P ─────────────│   r2    │
    └─────────┘                            └─────────┘
   lo 10.255.0.1/32                       lo 10.255.0.2/32
  ```

  Scenario: An adjacency with a BFD session
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I connect namespace "r1" interface "i1" to namespace "r2" interface "i1"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    Then isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And bfd session in namespace "r1" on interface "i1" should be up
    And bfd session in namespace "r2" on interface "i1" should be up
    And show command "show bfd peers" in namespace "r1" should contain "peer 10.0.1.2"

  Scenario: A link that goes down takes its session with it
    Given the test topology exists
    When I make namespace "r1" interface "i1" down
    Then show command "show bfd peers" in namespace "r1" should contain "No BFD sessions" within 8 seconds
    And show command "show bfd peers" in namespace "r2" should contain "No BFD sessions" within 8 seconds
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should not be up

  Scenario: The link comes back, and the adjacency asks for its session again
    Given the test topology exists
    When I make namespace "r1" interface "i1" up
    Then isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    And bfd session in namespace "r1" on interface "i1" should be up
    And bfd session in namespace "r2" on interface "i1" should be up

  Scenario: A neighbour that goes away under BFD is given up after its hold time
    Given the test topology exists
    When I stop zebra-rs in namespace "r2"
    # The failure itself keeps the session: that is the hold-down.
    Then bfd session in namespace "r1" on interface "i1" should be down
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should not be up
    And show command "show bfd peers" in namespace "r1" should contain "peer 10.0.1.2"
    # No Hello for the hold time: the neighbour is gone, and its session.
    And show command "show bfd peers" in namespace "r1" should contain "No BFD sessions" within 25 seconds

  Scenario: The neighbour comes back
    Given the test topology exists
    When I start zebra-rs in namespace "r2"
    And I apply config "r2.yaml" to namespace "r2"
    Then isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    And bfd session in namespace "r1" on interface "i1" should be up
    And bfd session in namespace "r2" on interface "i1" should be up

  Scenario: BFD is taken off the link while its neighbour is held down
    Given the test topology exists
    When I drop bfd control packets in namespace "r2"
    Then bfd session in namespace "r1" on interface "i1" should be down
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should not be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should not be up
    When I apply command "delete router isis interface i1 bfd enabled" in namespace "r1"
    And I apply command "delete router isis interface i1 bfd enabled" in namespace "r2"
    Then show command "show bfd peers" in namespace "r1" should contain "No BFD sessions" within 8 seconds
    And show command "show bfd peers" in namespace "r2" should contain "No BFD sessions" within 8 seconds
    # Nothing holds the adjacency down now: it is back on Hellos alone.
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up

  Scenario: BFD is put back on the link
    Given the test topology exists
    When I restore bfd control packets in namespace "r2"
    And I apply command "set router isis interface i1 bfd enabled true" in namespace "r1"
    And I apply command "set router isis interface i1 bfd enabled true" in namespace "r2"
    Then bfd session in namespace "r1" on interface "i1" should be up
    And bfd session in namespace "r2" on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up

  Scenario: A neighbour held down whose Hellos then stop is given up
    Given the test topology exists
    # BFD fails and the Hellos go on: r2 is held down at Init on r1.
    When I drop bfd control packets in namespace "r2"
    Then bfd session in namespace "r1" on interface "i1" should be down
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should not be up
    And show command "show isis neighbor" in namespace "r1" should eventually contain "Init"
    # Longer than the hold time, with Hellos: the session is kept. (The
    # session goes from Down to Init and back while r2 answers without
    # hearing, and each failure drops the entry until the next Hello:
    # hence "eventually".)
    When I wait 15 seconds
    Then show command "show bfd peers" in namespace "r1" should contain "peer 10.0.1.2"
    And show command "show isis neighbor" in namespace "r1" should eventually contain "Init"
    # The Hellos stop.
    When I stop zebra-rs in namespace "r2"
    Then show command "show bfd peers" in namespace "r1" should contain "No BFD sessions" within 25 seconds
    And show command "show isis neighbor" in namespace "r1" should not contain "Init"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

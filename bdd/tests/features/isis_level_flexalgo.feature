@isis_level_flexalgo
@isis
Feature: IS-IS has one route for a Flex-Algo locator that both levels reach
  A level-1-2 router computes each Flexible Algorithm twice, once from
  each level's LSPs, and both levels can reach the same SRv6 locator of
  the algorithm. One of the two routes is used, the one that would be
  used of two routes of the base topology: level 1's before level 2's.

  zebra-rs sent each level's algorithm routes to the RIB as that level
  computed them, and the RIB keeps one IS-IS route for a prefix. The
  route was the one of the level that had changed last, and a level
  that lost the locator took the route away although the other level
  still reached it: the locator was not reachable until that other
  level's route changed.

  r1 and r2 are in one area at both levels, on two point-to-point
  links. The first link (metric 10) runs level 2 only, the second
  (metric 30) both levels. Each has an SRv6 locator for algorithm 128.
  Level 1 reaches the other router's locator over the second link at
  30 and level 2 over the first at 10: the link and the cost of a route
  say which level it is from.

  ```
     2001:db8:1::1/64     metric 10, level 2     2001:db8:1::2/64
        (i1)──────────────────────────────────────(i1)
    ┌────┴────┐                                ┌────┴────┐
    │   r1    │                                │   r2    │
    └────┬────┘                                └────┬────┘
        (i2)──────────────────────────────────────(i2)
     2001:db8:2::1/64   metric 30, both levels   2001:db8:2::2/64
   algorithm 128: 2001:db8:a128::/48        algorithm 128: 2001:db8:b128::/48
  ```

  Config files: r1.yaml  r2.yaml

  Scenario: Both levels reach the locator, and the level-1 route is in use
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
    # Each level has its route to the other router's locator: level 1
    # at 30, level 2 at 10.
    And show command "show isis flex-algo route algorithm 128" in namespace "r1" should eventually contain "2001:db8:b128::/48                       30"
    And show command "show isis flex-algo route algorithm 128" in namespace "r1" should eventually contain "2001:db8:b128::/48                       10"
    And show command "show isis flex-algo route algorithm 128" in namespace "r2" should eventually contain "2001:db8:a128::/48                       30"
    And show command "show isis flex-algo route algorithm 128" in namespace "r2" should eventually contain "2001:db8:a128::/48                       10"
    # The level-1 route is the one in use, on both routers.
    And show command "show ipv6 route" in namespace "r1" should contain "L1 *> 2001:db8:b128::/48 [115/30]" within 10 seconds
    And show command "show ipv6 route" in namespace "r2" should contain "L1 *> 2001:db8:a128::/48 [115/30]" within 10 seconds
    And command "ip -6 route show 2001:db8:b128::/48" in namespace "r1" should eventually contain "dev i2 proto isis metric 30"
    And command "ip -6 route show 2001:db8:a128::/48" in namespace "r2" should eventually contain "dev i2 proto isis metric 30"

  Scenario: Level 1 loses the locator, and the level-2 route is in use
    Given the test topology exists
    # r1 leaves level 1: it computes nothing there any more, and r2's
    # level 1 no longer reaches it.
    When I apply command "set router isis is-type level-2-only" in namespace "r1"
    Then show command "show isis flex-algo route algorithm 128" in namespace "r1" should not contain "Level-1 Algorithm 128" within 20 seconds
    And show command "show isis flex-algo route algorithm 128" in namespace "r2" should not contain "2001:db8:a128::/48                       30" within 20 seconds
    # Level 2 still reaches the locator.
    And show command "show isis flex-algo route algorithm 128" in namespace "r1" should eventually contain "2001:db8:b128::/48                       10"
    And show command "show ipv6 route" in namespace "r1" should contain "L2 *> 2001:db8:b128::/48 [115/10]" within 10 seconds
    And show command "show ipv6 route" in namespace "r2" should contain "L2 *> 2001:db8:a128::/48 [115/10]" within 10 seconds
    And command "ip -6 route show 2001:db8:b128::/48" in namespace "r1" should eventually contain "dev i1 proto isis metric 10"
    And command "ip -6 route show 2001:db8:a128::/48" in namespace "r2" should eventually contain "dev i1 proto isis metric 10"

  Scenario: Level 1 reaches the locator again, and its route is in use again
    Given the test topology exists
    When I apply command "set router isis is-type level-1-2" in namespace "r1"
    Then isis neighbor in namespace "r1" at level 1 on interface "i2" should be up
    And show command "show ipv6 route" in namespace "r1" should contain "L1 *> 2001:db8:b128::/48 [115/30]" within 30 seconds
    And show command "show ipv6 route" in namespace "r2" should contain "L1 *> 2001:db8:a128::/48 [115/30]" within 30 seconds
    And command "ip -6 route show 2001:db8:b128::/48" in namespace "r1" should eventually contain "dev i2 proto isis metric 30"
    And command "ip -6 route show 2001:db8:a128::/48" in namespace "r2" should eventually contain "dev i2 proto isis metric 30"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

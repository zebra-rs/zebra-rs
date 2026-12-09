@isis_level_preference
@isis
Feature: IS-IS has one route to a prefix that both levels reach
  A level-1-2 router computes its routes twice, once from each level's
  LSPs, and a prefix can be in both results. One of the two routes is
  used, and which one is not a matter of cost: the level-1 route is,
  whatever the two cost (RFC 5302 section 3.2, RFC 5308 section 5). The
  level-2 route is used when level 1 has none, and the level-1 route
  again when level 1 has one again.

  zebra-rs sent each level's routes to the RIB as that level computed
  them, and the RIB keeps one IS-IS route for a prefix. The route was
  the one of the level that had changed last, and a level that lost the
  prefix took the route away although the other level still had one: no
  route was left until that other level's route changed. A router that
  left a level kept that level's routes as they were, so that they were
  not sent again when it came back to the level.

  r1 and r2 are in one area at both levels, on two point-to-point
  links. The first (metric 10) runs level 2 only, the second (metric
  30) both levels. So level 1 reaches the other router's loopback over
  the second link at 40, and level 2 over the first at 20: the route in
  use says which level it is from.

  ```
     10.0.1.1/24        metric 10, level 2        10.0.1.2/24
        (i1)──────────────────────────────────────(i1)
    ┌────┴────┐                                ┌────┴────┐
    │   r1    │                                │   r2    │
    └────┬────┘                                └────┬────┘
        (i2)──────────────────────────────────────(i2)
     10.0.2.1/24      metric 30, both levels      10.0.2.2/24
   lo 10.255.0.1/32                           lo 10.255.0.2/32
      2001:db8::1/128                            2001:db8::2/128
  ```

  Config files: r1.yaml  r2.yaml

  Scenario: Both levels reach the other router, and the level-1 route is used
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
    # Each level has its own route to r2's loopback.
    And show command "show isis route" in namespace "r1" should eventually contain "10.255.0.2/32      40"
    And show command "show isis route" in namespace "r1" should eventually contain "10.255.0.2/32      20"
    # The level-1 route is the one in use, at twice the cost.
    And show command "show ip route" in namespace "r1" should eventually contain "10.255.0.2/32 [115/40] via 10.0.2.2, i2"
    And show command "show ipv6 route" in namespace "r1" should eventually contain "2001:db8::2/128 [115/40]"
    And show command "show ip route" in namespace "r2" should eventually contain "10.255.0.1/32 [115/40] via 10.0.2.1, i2"

  Scenario: A change at level 2 leaves the level-1 route in use
    Given the test topology exists
    # Only level 2 runs on i1: its route to r2 is the one that changes,
    # from 20 to 25. It is in level 2's own table when level 2 has
    # computed it.
    When I apply command "set router isis interface i1 metric 15" in namespace "r1"
    Then show command "show isis route" in namespace "r1" should eventually contain "10.255.0.2/32      25"
    And show command "show ip route" in namespace "r1" should contain "10.255.0.2/32 [115/40] via 10.0.2.2, i2"
    And show command "show ipv6 route" in namespace "r1" should contain "2001:db8::2/128 [115/40]"
    And show command "show ip route" in namespace "r1" should not contain "10.255.0.2/32 [115/25]"

  Scenario: Level 1 loses the prefix, and the level-2 route is used
    Given the test topology exists
    # r1 leaves level 1, and r2's level 1 no longer reaches it.
    When I apply command "set router isis is-type level-2-only" in namespace "r1"
    Then show command "show isis route" in namespace "r2" should not contain "10.255.0.1/32      40" within 20 seconds
    # r2's level 2 still does, and its route is in use.
    And show command "show ip route" in namespace "r2" should contain "10.255.0.1/32 [115/20] via 10.0.1.1, i1" within 5 seconds
    And show command "show ipv6 route" in namespace "r2" should contain "2001:db8::1/128 [115/20]" within 5 seconds

  Scenario: The router that left level 1 has no level-1 route
    Given the test topology exists
    # r1 computes nothing at level 1 any more, and what it had computed
    # is gone: a level-1 route left behind would stay the one in use.
    Then show command "show isis route" in namespace "r1" should not contain "IS-IS L1 IPv4 routing table" within 20 seconds
    And show command "show ip route" in namespace "r1" should contain "10.255.0.2/32 [115/25] via 10.0.1.2, i1" within 5 seconds
    And show command "show ipv6 route" in namespace "r1" should contain "2001:db8::2/128 [115/25]" within 5 seconds

  Scenario: Level 1 has the prefix again, and its route is used again
    Given the test topology exists
    When I apply command "set router isis is-type level-1-2" in namespace "r1"
    Then isis neighbor in namespace "r1" at level 1 on interface "i2" should be up
    And show command "show ip route" in namespace "r1" should contain "10.255.0.2/32 [115/40] via 10.0.2.2, i2" within 30 seconds
    And show command "show ipv6 route" in namespace "r1" should contain "2001:db8::2/128 [115/40]" within 30 seconds
    And show command "show ip route" in namespace "r2" should contain "10.255.0.1/32 [115/40] via 10.0.2.1, i2" within 30 seconds
    And show command "show ipv6 route" in namespace "r2" should contain "2001:db8::1/128 [115/40]" within 30 seconds

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

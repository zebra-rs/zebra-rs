@isis_level_label
@isis
Feature: IS-IS has one entry for a label that both levels have
  The label of a Prefix-SID is the same at both levels. A level-1-2
  router computes its routes twice, once from each level's LSPs, and
  each level forwards the label along its own route to the prefix. One
  of the two entries is used: the one of the level whose route is in
  use, so that a labelled packet and a plain one to the prefix leave by
  the same link.

  zebra-rs sent each level's label entries to the RIB as that level
  computed them, and the RIB keeps one IS-IS entry for a label. The
  entry was the one of the level that had changed last, which could be
  the other level than the route's. A level that lost the prefix took
  the entry away although the other level still had one, and the label
  was not forwarded at all until that other level's entry changed.

  r1 and r2 are in one area at both levels, on two point-to-point
  links, with Segment Routing over MPLS. The first link (metric 10)
  runs level 2 only, the second (metric 30) both levels. So level 1
  reaches the other router's loopback over the second link and level 2
  over the first: the link a label leaves by says which level its entry
  is from. r1's Prefix-SID is index 1 (label 16001), r2's index 2
  (label 16002).

  ```
     10.0.1.1/24        metric 10, level 2        10.0.1.2/24
        (i1)──────────────────────────────────────(i1)
    ┌────┴────┐                                ┌────┴────┐
    │   r1    │                                │   r2    │
    └────┬────┘                                └────┬────┘
        (i2)──────────────────────────────────────(i2)
     10.0.2.1/24      metric 30, both levels      10.0.2.2/24
   lo 10.255.0.1/32  index 1                  lo 10.255.0.2/32  index 2
  ```

  Config files: r1.yaml  r2.yaml

  Scenario: Both levels have the label, and it leaves the way the level-1 route does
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
    # Each level has its route: level 1 at 40, level 2 at 20. The
    # level-1 route is in use.
    And show command "show isis route" in namespace "r1" should eventually contain "10.255.0.2/32      40"
    And show command "show isis route" in namespace "r1" should eventually contain "10.255.0.2/32      20"
    And show command "show isis route" in namespace "r2" should eventually contain "10.255.0.1/32      40"
    And show command "show isis route" in namespace "r2" should eventually contain "10.255.0.1/32      20"
    And show command "show ip route" in namespace "r1" should eventually contain "10.255.0.2/32 [115/40] via 10.0.2.2, i2"
    And show command "show ip route" in namespace "r2" should eventually contain "10.255.0.1/32 [115/40] via 10.0.2.1, i2"
    # The label leaves by the link of the level-1 route, on both routers.
    And show command "show mpls ilm" in namespace "r1" should contain "SR Pfx (idx 2  )   i2" within 10 seconds
    And show command "show mpls ilm" in namespace "r2" should contain "SR Pfx (idx 1  )   i2" within 10 seconds
    And command "ip -f mpls route show" in namespace "r1" should eventually contain "16002 via inet 10.0.2.2 dev i2"
    And command "ip -f mpls route show" in namespace "r2" should eventually contain "16001 via inet 10.0.2.1 dev i2"

  Scenario: Level 1 loses the prefix, and the label leaves the way the level-2 route does
    Given the test topology exists
    # r1 leaves level 1: it computes nothing there any more, and r2's
    # level 1 no longer reaches it.
    When I apply command "set router isis is-type level-2-only" in namespace "r1"
    Then show command "show isis route" in namespace "r1" should not contain "IS-IS L1 IPv4 routing table" within 20 seconds
    And show command "show isis route" in namespace "r2" should not contain "10.255.0.1/32      40" within 20 seconds
    # Level 2 still reaches the other router, and has the label.
    And show command "show mpls ilm" in namespace "r1" should contain "SR Pfx (idx 2  )   i1" within 10 seconds
    And show command "show mpls ilm" in namespace "r2" should contain "SR Pfx (idx 1  )   i1" within 10 seconds
    And command "ip -f mpls route show" in namespace "r1" should eventually contain "16002 via inet 10.0.1.2 dev i1"
    And command "ip -f mpls route show" in namespace "r2" should eventually contain "16001 via inet 10.0.1.1 dev i1"

  Scenario: Level 1 has the prefix again, and the label follows its route again
    Given the test topology exists
    When I apply command "set router isis is-type level-1-2" in namespace "r1"
    Then isis neighbor in namespace "r1" at level 1 on interface "i2" should be up
    And show command "show ip route" in namespace "r1" should contain "10.255.0.2/32 [115/40] via 10.0.2.2, i2" within 30 seconds
    And show command "show ip route" in namespace "r2" should contain "10.255.0.1/32 [115/40] via 10.0.2.1, i2" within 30 seconds
    And show command "show mpls ilm" in namespace "r1" should contain "SR Pfx (idx 2  )   i2" within 10 seconds
    And show command "show mpls ilm" in namespace "r2" should contain "SR Pfx (idx 1  )   i2" within 10 seconds
    And command "ip -f mpls route show" in namespace "r1" should eventually contain "16002 via inet 10.0.2.2 dev i2"
    And command "ip -f mpls route show" in namespace "r2" should eventually contain "16001 via inet 10.0.2.1 dev i2"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

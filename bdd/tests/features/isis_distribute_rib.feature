@isis_distribute_rib
@isis
Feature: IS-IS distribute rib takes the routes out of the routing table and puts them back
  `router isis distribute rib false` keeps IS-IS's routes out of the
  routing table: the router still forms adjacencies, floods and
  computes, and `show isis route` shows what it computed, but nothing is
  installed. `true`, the default, installs them.

  zebra-rs read the setting only when a computation changed a route.
  Turning distribution off left every route that was installed where it
  was, and from then on at the value it had: a route that changed or
  went away while distribution was off stayed as it had been. Turning
  it on sent nothing: a route computed while distribution was off was
  not installed until it changed again.

  r1 and r2 are in one area at both levels, on two point-to-point
  links, with Segment Routing over MPLS. The first link (metric 10)
  runs level 2 only, the second (metric 30) both levels: r1's route to
  r2's loopback is level 1's, over the second link, at metric 40. r2's
  Prefix-SID is index 2 (label 16002).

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

  Scenario: The routes and the labels are installed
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
    And show command "show isis route" in namespace "r1" should eventually contain "10.255.0.2/32      40"
    And show command "show ip route" in namespace "r1" should eventually contain "10.255.0.2/32 [115/40] via 10.0.2.2, i2"
    And show command "show ip route" in namespace "r2" should eventually contain "10.255.0.1/32 [115/40] via 10.0.2.1, i2"
    And show command "show mpls ilm" in namespace "r1" should contain "SR Pfx (idx 2  )   i2" within 10 seconds
    And kernel route "10.255.0.2/32" in namespace "r1" should eventually contain "via 10.0.2.2"
    And command "ip -f mpls route show" in namespace "r1" should eventually contain "16002 via inet 10.0.2.2 dev i2"

  Scenario: Distribution is turned off, and the routes leave the routing table
    Given the test topology exists
    When I apply command "set router isis distribute rib false" in namespace "r1"
    # IS-IS goes on computing, and r2 is not told anything else.
    Then show command "show isis route" in namespace "r1" should eventually contain "10.255.0.2/32      40"
    And show command "show ip route" in namespace "r1" should not contain "10.255.0.2/32" within 10 seconds
    And kernel route "10.255.0.2/32" in namespace "r1" should eventually be gone
    And show command "show mpls ilm" in namespace "r1" should not contain "SR Pfx (idx 2  )" within 10 seconds
    And command "ip -f mpls route show" in namespace "r1" should eventually not contain "16002"
    And show command "show ip route" in namespace "r2" should eventually contain "10.255.0.1/32 [115/40] via 10.0.2.1, i2"

  Scenario: A route that changes while distribution is off stays out
    Given the test topology exists
    When I apply command "set router isis interface i2 metric 20" in namespace "r1"
    Then show command "show isis route" in namespace "r1" should eventually contain "10.255.0.2/32      30"
    And show command "show ip route" in namespace "r1" should not contain "10.255.0.2/32" within 5 seconds
    And command "ip -f mpls route show" in namespace "r1" should not contain "16002"

  Scenario: Distribution is turned on, and the routes are installed as they are computed now
    Given the test topology exists
    When I apply command "set router isis distribute rib true" in namespace "r1"
    Then show command "show ip route" in namespace "r1" should contain "10.255.0.2/32 [115/30] via 10.0.2.2, i2" within 10 seconds
    And kernel route "10.255.0.2/32" in namespace "r1" should eventually contain "via 10.0.2.2"
    And show command "show mpls ilm" in namespace "r1" should contain "SR Pfx (idx 2  )   i2" within 10 seconds
    And command "ip -f mpls route show" in namespace "r1" should eventually contain "16002 via inet 10.0.2.2 dev i2"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

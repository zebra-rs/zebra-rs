@isis_flex_srv6_mt2
@isis
Feature: IS-IS Flexible Algorithm over SRv6 in the IPv6 multi-topology (MT 2)
  As a network operator
  I want an SRv6 locator of a Flexible Algorithm that is advertised in
  MT 2 to be routed by the algorithm's paths in MT 2, so that its traffic
  keeps to the links and the metrics of the IPv6 topology (RFC 9350
  section 14.2: "the paths to the locator prefix MUST be calculated using
  the specified Flex-Algorithm in the associated topology").

  Test Topology (algorithm 128 locator fcbb:bbbb:1X::/48):
  ```
        s (1) ----- 1 ----- d (4)
          |                   |
          1                   1
          |                   |
        a (2) --- 1000 ---- b (3)
  ```

  The 1000 is the MT 2 metric of a-b; its base metric is 1. In the base
  topology s has two equal paths to b, by a and by d. In MT 2 it has one,
  by d, and the repair for the loss of d crosses a-b.

  Scenario: Build the topology and confirm IPv6 reachability in MT 2
    Given a clean test environment
    When I create namespace "s"
    And I create namespace "a"
    And I create namespace "b"
    And I create namespace "d"
    And I connect namespace "s" interface "s-d" to namespace "d" interface "d-s"
    And I connect namespace "s" interface "s-a" to namespace "a" interface "a-s"
    And I connect namespace "a" interface "a-b" to namespace "b" interface "b-a"
    And I connect namespace "b" interface "b-d" to namespace "d" interface "d-b"
    And I start zebra-rs in namespace "s"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I start zebra-rs in namespace "d"
    And I apply config "s.yaml" to namespace "s"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    And I apply config "d.yaml" to namespace "d"
    Then ping from "s" to "2001:db8::3" should eventually succeed
    And show command "show isis flex-algo" in namespace "s" should eventually contain "algo 128 locator fcbb:bbbb:13::/48 end-sid fcbb:bbbb:13:: mtid 2"

  Scenario: The algorithm is computed in both topologies
    Given the test topology exists
    Then show command "show isis flex-algo 128 spf" in namespace "s" should eventually contain "(algorithm 128)"
    And show command "show isis flex-algo 128 spf" in namespace "s" should eventually contain "(algorithm 128, MT 2 / IPv6 unicast)"

  Scenario: The locator of b is routed by the MT 2 path with a repair
    Given the test topology exists
    # Its first hop is d alone. By the base topology's two equal paths the
    # route had a nexthop out of each interface and no repair.
    Then kernel route "fcbb:bbbb:13::/48" in namespace "s" should eventually contain "dev s-d"
    And show command "show isis flex-algo 128 repair-list" in namespace "s" should eventually contain "fcbb:bbbb:13::/48"
    And show command "show isis flex-algo 128 repair-list" in namespace "s" should eventually contain "fcbb:bbbb:12:"

  Scenario: The repair forwards on the algorithm's SIDs
    Given the test topology exists
    # `backup-as-primary` puts the traffic on the repair while every link
    # is up.
    When I apply command "set router isis fast-reroute backup-as-primary" in namespace "s"
    And I run "clear isis spf" in namespace "s"
    Then kernel route "fcbb:bbbb:13::/48" in namespace "s" should eventually contain "mode inline"
    And kernel route "fcbb:bbbb:13::/48" in namespace "s" should eventually contain "dev s-a"
    And kernel route "fcbb:bbbb:13::/48" in namespace "s" should eventually contain "fcbb:bbbb:12:"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "s"
    And I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I stop zebra-rs in namespace "d"
    And I delete namespace "s"
    And I delete namespace "a"
    And I delete namespace "b"
    And I delete namespace "d"
    Then the test environment should be clean

@isis_flood_delay
@isis
Feature: IS-IS sends an LSP on within milliseconds, at every hop
  A router that originates a new LSP, or receives one, marks it for its
  circuits and sends what is marked a moment later, so that what is
  marked together goes out together. That moment is paid at every hop on
  the way: a change is known at the far end of a network that many
  moments after it was made.

  The moment is 33 ms, the interval ISO 10589 gives between two LSPs on
  a LAN. It was a second: the timer was armed with zero seconds, and a
  timer of whole seconds makes zero one.

    f1 ------ f2 ====== f3 ------ f4 ====== f5
        p2p       LAN       p2p       LAN

  Five routers in a line, four hops: two point-to-point links and two
  LANs of two routers each. f1 gives its link to f2 the metric 77, and
  f5 its link to f4 the metric 66; nothing else in the network has
  either. The router at the other end must hold the LSP that says so
  within two seconds. At a second a hop it took four.

  The routers are left alone for twelve seconds first. The LSP
  generation throttle answers a change in 50 ms when the router has
  originated nothing for ten seconds, and in 200 ms or more, up to five
  seconds, when it has: the two seconds measure the flooding, not the
  throttle.

  Config files: f1.yaml  f2.yaml  f3.yaml  f4.yaml  f5.yaml

  Scenario: Five routers in a line
    Given a clean test environment
    When I create namespace "f1"
    And I create namespace "f2"
    And I create namespace "f3"
    And I create namespace "f4"
    And I create namespace "f5"
    And I connect namespace "f1" interface "f1-f2" to namespace "f2" interface "f2-f1"
    And I connect namespace "f2" interface "f2-f3" to namespace "f3" interface "f3-f2"
    And I connect namespace "f3" interface "f3-f4" to namespace "f4" interface "f4-f3"
    And I connect namespace "f4" interface "f4-f5" to namespace "f5" interface "f5-f4"
    And I start zebra-rs in namespace "f1"
    And I start zebra-rs in namespace "f2"
    And I start zebra-rs in namespace "f3"
    And I start zebra-rs in namespace "f4"
    And I start zebra-rs in namespace "f5"
    And I apply config "f1.yaml" to namespace "f1"
    And I apply config "f2.yaml" to namespace "f2"
    And I apply config "f3.yaml" to namespace "f3"
    And I apply config "f4.yaml" to namespace "f4"
    And I apply config "f5.yaml" to namespace "f5"
    Then show command "show ip route" in namespace "f5" should eventually contain "10.0.95.1/32 [115/50]"
    And show command "show ip route" in namespace "f1" should eventually contain "10.0.95.5/32 [115/50]"
    And show command "show isis database detail" in namespace "f5" should eventually contain "Neighbor ID: 0000.0000.0002.00, Metric: 10"
    And show command "show isis database detail" in namespace "f5" should not contain "Metric: 77"
    And show command "show isis database detail" in namespace "f1" should not contain "Metric: 66"

  Scenario: A change crosses four hops within two seconds, in either direction
    Given the test topology exists
    When I wait 12 seconds
    And I apply command "set router isis interface f1-f2 metric 77" in namespace "f1"
    Then show command "show isis database detail" in namespace "f5" should contain "Neighbor ID: 0000.0000.0002.00, Metric: 77" within 2 seconds
    When I apply command "set router isis interface f5-f4 metric 66" in namespace "f5"
    Then show command "show isis database detail" in namespace "f1" should contain "Metric: 66" within 2 seconds
    # What the far end computes from it: f1 is 77 from f2 now, f5 66 from
    # the LAN it shares with f4.
    And show command "show ip route" in namespace "f1" should eventually contain "10.0.95.5/32 [115/117]"
    And show command "show ip route" in namespace "f5" should eventually contain "10.0.95.1/32 [115/106]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "f1"
    And I stop zebra-rs in namespace "f2"
    And I stop zebra-rs in namespace "f3"
    And I stop zebra-rs in namespace "f4"
    And I stop zebra-rs in namespace "f5"
    And I delete namespace "f1"
    And I delete namespace "f2"
    And I delete namespace "f3"
    And I delete namespace "f4"
    And I delete namespace "f5"
    Then the test environment should be clean

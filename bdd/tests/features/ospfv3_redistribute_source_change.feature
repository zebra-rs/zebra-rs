@serial
@ospfv3_redistribute_source_change
Feature: OSPFv3 keeps the external LSA of a route that changes source

  A prefix that two redistributed sources have in turn is announced the
  whole time. The RIB tells OSPF of the new source's route before it takes
  the old one's back, and there is one AS-External LSA for both: OSPF
  flushed it with the old source's route, when that source sorts after the
  new one (static after kernel), and announced nothing until the route
  changed again.

  Test Topology:
  ```
    a (10.0.0.1) ──── b (ASBR, 10.0.0.2)
                      redistribute static metric 20
                      redistribute kernel metric 30
  ```

  b has a static route to 2001:db8:99::/64. The kernel route that `ip route
  add` puts beside it wins, by its distance of 0. The metric on a says
  which of the two is announced.

  Scenario: The static route is announced
    Given a clean test environment
    When I create namespace "a"
    And I create namespace "b"
    And I connect namespace "a" interface "ethb" to namespace "b" interface "etha"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    Then show command "show ospfv3 neighbor" in namespace "a" should eventually contain "Full"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:99::/64 [110/20]"

  Scenario: A kernel route takes the prefix over
    Given the test topology exists
    When I execute "ip -6 route add 2001:db8:99::/64 via 2001:db8:12::1 metric 5" in namespace "b"
    Then show command "show ipv6 route" in namespace "b" should eventually contain "K  *> 2001:db8:99::/64"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:99::/64 [110/30]"
    # The flush, when there was one, reached a some seconds later.
    And I wait 15 seconds
    And show command "show ipv6 route" in namespace "a" should contain "2001:db8:99::/64 [110/30]"

  Scenario: The static route takes it back
    Given the test topology exists
    When I execute "ip -6 route del 2001:db8:99::/64 via 2001:db8:12::1 metric 5" in namespace "b"
    Then show command "show ipv6 route" in namespace "b" should eventually contain "S  *> 2001:db8:99::/64"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:99::/64 [110/20]"
    And I wait 15 seconds
    And show command "show ipv6 route" in namespace "a" should contain "2001:db8:99::/64 [110/20]"

  Scenario: The route is withdrawn with the last source
    Given the test topology exists
    When I apply command "delete router static" in namespace "b"
    Then show command "show ipv6 route" in namespace "a" should eventually not contain "2001:db8:99::/64"

  Scenario: Teardown topology
    When I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I delete namespace "a"
    And I delete namespace "b"
    Then the test environment should be clean

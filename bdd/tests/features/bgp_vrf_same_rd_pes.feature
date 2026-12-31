@serial
@bgp_vrf_same_rd_pes
Feature: Two PEs send a prefix with the same RD
  As an operator of L3VPNs
  I want the VRF to forward to the PE whose path is the best, by the next
  hop of that path, whatever happens to the next hop of the other PE
  So that a change on the way to one PE does not take the traffic of the
  other to the wrong place, or drop it.

  Test Topology:
  ```
              ┌──────────────── pe2   10.255.0.2, the best path
  pe1 ────────┤
  10.255.0.1  └─────(2 links)── pe3   10.255.0.3, the backup
  ```
  All are in AS 65000. pe2 and pe3 send 10.1.0.0/24 and 2001:db8:a::/64 as
  VPNv4 and VPNv6 routes (VRF red), and 10.2.0.0/24 and 2001:db8:b::/64 as
  EVPN Type-5 routes (VRF green), with the same RD each. The next hops are
  the loopbacks, for which pe1 has static routes. That of the Type-5 routes
  is the IPv6 one, which both address families can be forwarded to.

  Config files (in `bdd/tests/configs/bgp_vrf_same_rd_pes/`):
  - pe1.yaml, pe2.yaml, pe3.yaml

  Scenario: The VRFs forward to pe2
    Given a clean test environment
    When I create namespace "pe1"
    And I create namespace "pe2"
    And I create namespace "pe3"
    And I connect namespace "pe1" interface "pe2" to namespace "pe2" interface "pe1"
    And I connect namespace "pe1" interface "pe3" to namespace "pe3" interface "pe1"
    And I connect namespace "pe1" interface "pe3b" to namespace "pe3" interface "pe1b"
    And I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I start zebra-rs in namespace "pe3"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pe2.yaml" to namespace "pe2"
    And I apply config "pe3.yaml" to namespace "pe3"
    Then command "ip -4 route show vrf red 10.1.0.0/24" in namespace "pe1" should eventually contain "via 10.0.12.2 "
    And command "ip -6 route show vrf red 2001:db8:a::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "
    And command "ip -4 route show vrf green 10.2.0.0/24" in namespace "pe1" should eventually contain "via inet6 2001:db8:12::2 "
    And command "ip -6 route show vrf green 2001:db8:b::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "
    # Both paths of each are there: the tests below are on the choice.
    And BGP session in "pe1" to "10.255.0.3" should eventually be "Established"
    And BGP session in "pe1" to "2001:db8:ff::3" should eventually be "Established"

  Scenario: The way to the backup PE moves to its other link
    Given the test topology exists
    When I apply command "set router static ipv4 route 10.255.0.3/32 nexthop 10.0.23.3" in namespace "pe1"
    And I apply command "delete router static ipv4 route 10.255.0.3/32 nexthop 10.0.13.3" in namespace "pe1"
    And I apply command "set router static ipv6 route 2001:db8:ff::3/128 nexthop 2001:db8:23::3" in namespace "pe1"
    And I apply command "delete router static ipv6 route 2001:db8:ff::3/128 nexthop 2001:db8:13::3" in namespace "pe1"
    And I wait 5 seconds
    Then command "ip -4 route show vrf red 10.1.0.0/24" in namespace "pe1" should eventually contain "via 10.0.12.2 "
    And command "ip -6 route show vrf red 2001:db8:a::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "
    And command "ip -4 route show vrf green 10.2.0.0/24" in namespace "pe1" should eventually contain "via inet6 2001:db8:12::2 "
    And command "ip -6 route show vrf green 2001:db8:b::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "

  Scenario: The next hop of the backup PE is lost
    Given the test topology exists
    When I apply command "delete router static ipv4 route 10.255.0.3/32" in namespace "pe1"
    And I apply command "delete router static ipv6 route 2001:db8:ff::3/128" in namespace "pe1"
    And I wait 5 seconds
    Then command "ip -4 route show vrf red 10.1.0.0/24" in namespace "pe1" should eventually contain "via 10.0.12.2 "
    And command "ip -6 route show vrf red 2001:db8:a::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "
    And command "ip -4 route show vrf green 10.2.0.0/24" in namespace "pe1" should eventually contain "via inet6 2001:db8:12::2 "
    And command "ip -6 route show vrf green 2001:db8:b::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "

  Scenario: The next hop of the backup PE is back
    Given the test topology exists
    When I apply command "set router static ipv4 route 10.255.0.3/32 nexthop 10.0.23.3" in namespace "pe1"
    And I apply command "set router static ipv6 route 2001:db8:ff::3/128 nexthop 2001:db8:23::3" in namespace "pe1"
    And I wait 5 seconds
    Then command "ip -4 route show vrf red 10.1.0.0/24" in namespace "pe1" should eventually contain "via 10.0.12.2 "
    And command "ip -6 route show vrf red 2001:db8:a::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "
    And command "ip -4 route show vrf green 10.2.0.0/24" in namespace "pe1" should eventually contain "via inet6 2001:db8:12::2 "
    And command "ip -6 route show vrf green 2001:db8:b::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "

  Scenario: The next hop of the best path is lost, and the backup PE takes over
    Given the test topology exists
    When I apply command "delete router static ipv4 route 10.255.0.2/32" in namespace "pe1"
    And I apply command "delete router static ipv6 route 2001:db8:ff::2/128" in namespace "pe1"
    Then command "ip -4 route show vrf red 10.1.0.0/24" in namespace "pe1" should eventually contain "via 10.0.23.3 "
    And command "ip -6 route show vrf red 2001:db8:a::/64" in namespace "pe1" should eventually contain "via 2001:db8:23::3 "
    And command "ip -4 route show vrf green 10.2.0.0/24" in namespace "pe1" should eventually contain "via inet6 2001:db8:23::3 "
    And command "ip -6 route show vrf green 2001:db8:b::/64" in namespace "pe1" should eventually contain "via 2001:db8:23::3 "

  Scenario: The next hop of the best path is back
    Given the test topology exists
    When I apply command "set router static ipv4 route 10.255.0.2/32 nexthop 10.0.12.2" in namespace "pe1"
    And I apply command "set router static ipv6 route 2001:db8:ff::2/128 nexthop 2001:db8:12::2" in namespace "pe1"
    Then command "ip -4 route show vrf red 10.1.0.0/24" in namespace "pe1" should eventually contain "via 10.0.12.2 "
    And command "ip -6 route show vrf red 2001:db8:a::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "
    And command "ip -4 route show vrf green 10.2.0.0/24" in namespace "pe1" should eventually contain "via inet6 2001:db8:12::2 "
    And command "ip -6 route show vrf green 2001:db8:b::/64" in namespace "pe1" should eventually contain "via 2001:db8:12::2 "

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I stop zebra-rs in namespace "pe3"
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    And I delete namespace "pe3"
    Then the test environment should be clean

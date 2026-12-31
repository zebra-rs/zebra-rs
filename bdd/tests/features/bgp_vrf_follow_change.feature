@serial
@bgp_vrf_follow_change
Feature: VRFs follow a route whose policy or route-target changes
  As an operator of L3VPNs
  I want a VRF to have the routes that my policies and route-targets give it
  now, not the ones they gave it when the routes came in
  So that a change takes a route out of a VRF as surely as it puts one in.

  Test Topology:
  ```
  ce ──────────── pe1 ──────────── pe2
  AS 65001      AS 65000         AS 65000
  10.1.0.0/24   vrf red          vrf red   imports 65000:1
  2001:db8:a::  exports 65000:1  vrf blue  imports 65000:2
  ```
  ce has a session for each family to the VRF red of pe1, with the inbound
  policies CE4 and CE6. pe1 and pe2 have one for VPNv4 and one for VPNv6,
  with the inbound policy PE1 on pe2.

  Config files (in `bdd/tests/configs/bgp_vrf_follow_change/`):
  - ce.yaml, pe1.yaml, pe2.yaml

  Scenario: The routes of the CE are in the VRF red of both PEs
    Given a clean test environment
    When I create namespace "ce"
    And I create namespace "pe1"
    And I create namespace "pe2"
    And I connect namespace "ce" interface "pe1" to namespace "pe1" interface "ce"
    And I connect namespace "pe1" interface "pe2" to namespace "pe2" interface "pe1"
    And I start zebra-rs in namespace "ce"
    And I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I apply config "ce.yaml" to namespace "ce"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pe2.yaml" to namespace "pe2"
    Then show command "show bgp vrf red" in namespace "pe2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf red ipv6" in namespace "pe2" should eventually contain "2001:db8:a::/64"
    And show command "show bgp vrf blue" in namespace "pe2" should not contain "10.1.0.0/24"
    And show command "show bgp vrf blue ipv6" in namespace "pe2" should not contain "2001:db8:a::/64"

  Scenario: The policy of the CE session denies the IPv4 route
    Given the test topology exists
    When I apply command "set policy CE4 entry 10 action deny" in namespace "pe1"
    Then show command "show bgp vrf red" in namespace "pe1" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vrf red" in namespace "pe2" should eventually not contain "10.1.0.0/24"

  Scenario: Permitted again, the IPv4 route is exported again
    Given the test topology exists
    When I apply command "set policy CE4 entry 10 action permit" in namespace "pe1"
    Then show command "show bgp vrf red" in namespace "pe1" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf red" in namespace "pe2" should eventually contain "10.1.0.0/24"

  Scenario: The policy of the CE session denies the IPv6 route
    Given the test topology exists
    When I apply command "set policy CE6 entry 10 action deny" in namespace "pe1"
    Then show command "show bgp vrf red ipv6" in namespace "pe1" should eventually not contain "2001:db8:a::/64"
    And show command "show bgp vrf red ipv6" in namespace "pe2" should eventually not contain "2001:db8:a::/64"

  Scenario: Permitted again, the IPv6 route is exported again
    Given the test topology exists
    When I apply command "set policy CE6 entry 10 action permit" in namespace "pe1"
    Then show command "show bgp vrf red ipv6" in namespace "pe1" should eventually contain "2001:db8:a::/64"
    And show command "show bgp vrf red ipv6" in namespace "pe2" should eventually contain "2001:db8:a::/64"

  Scenario: The policy of the CE session gives the IPv4 route a MED
    Given the test topology exists
    When I apply command "set policy CE4 entry 10 set med set 4242" in namespace "pe1"
    Then show command "show bgp vrf red" in namespace "pe1" should eventually contain "4242"
    And show command "show bgp vrf red" in namespace "pe2" should eventually contain "4242"

  Scenario: The policy of the CE session gives the IPv6 route a MED
    Given the test topology exists
    When I apply command "set policy CE6 entry 10 set med set 4242" in namespace "pe1"
    Then show command "show bgp vrf red ipv6" in namespace "pe1" should eventually contain "4242"
    And show command "show bgp vrf red ipv6" in namespace "pe2" should eventually contain "4242"

  Scenario: The PE that sends the routes gives them another route-target
    Given the test topology exists
    When I apply command "set vrf red ipv4 route-target export 65000:2" in namespace "pe1"
    And I apply command "set vrf red ipv6 route-target export 65000:2" in namespace "pe1"
    And I apply command "delete vrf red ipv4 route-target export 65000:1" in namespace "pe1"
    And I apply command "delete vrf red ipv6 route-target export 65000:1" in namespace "pe1"
    Then show command "show bgp vrf blue" in namespace "pe2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf blue ipv6" in namespace "pe2" should eventually contain "2001:db8:a::/64"
    And show command "show bgp vrf red" in namespace "pe2" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vrf red ipv6" in namespace "pe2" should eventually not contain "2001:db8:a::/64"

  Scenario: And gives them the first one again
    Given the test topology exists
    When I apply command "set vrf red ipv4 route-target export 65000:1" in namespace "pe1"
    And I apply command "set vrf red ipv6 route-target export 65000:1" in namespace "pe1"
    And I apply command "delete vrf red ipv4 route-target export 65000:2" in namespace "pe1"
    And I apply command "delete vrf red ipv6 route-target export 65000:2" in namespace "pe1"
    Then show command "show bgp vrf red" in namespace "pe2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf red ipv6" in namespace "pe2" should eventually contain "2001:db8:a::/64"
    And show command "show bgp vrf blue" in namespace "pe2" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vrf blue ipv6" in namespace "pe2" should eventually not contain "2001:db8:a::/64"

  Scenario: A policy on the remote PE moves the routes to the other VRF
    Given the test topology exists
    When I apply command "set policy PE1 entry 10 set ext-community name RT2" in namespace "pe2"
    Then show command "show bgp vrf blue" in namespace "pe2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf blue ipv6" in namespace "pe2" should eventually contain "2001:db8:a::/64"
    And show command "show bgp vrf red" in namespace "pe2" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vrf red ipv6" in namespace "pe2" should eventually not contain "2001:db8:a::/64"

  Scenario: That policy denies them, by a route-target they did not come with
    Given the test topology exists
    When I apply command "set policy PE1 entry 10 action deny" in namespace "pe2"
    Then show command "show bgp vrf blue" in namespace "pe2" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vrf blue ipv6" in namespace "pe2" should eventually not contain "2001:db8:a::/64"

  Scenario: Without that policy they are in the VRF red again
    Given the test topology exists
    When I apply config "pe2.yaml" to namespace "pe2"
    Then show command "show bgp vrf red" in namespace "pe2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf red ipv6" in namespace "pe2" should eventually contain "2001:db8:a::/64"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "ce"
    And I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I delete namespace "ce"
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    Then the test environment should be clean

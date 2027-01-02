@serial
@bgp_vrf_ce_srv6_sid
Feature: A customer does not choose the SRv6 SID a PE sends to
  As a network operator
  I want the SRv6 service SID on a route from a VRF's neighbor ignored
  So that a customer cannot have its traffic delivered into another VPN

  A route with an SRv6 service SID (RFC 9252) is installed with an SRv6
  encapsulation toward that SID. In a VRF the route can come from a
  customer, and the SID could be that of any VPN at any PE. The SID is
  therefore left out, and the route goes by its next hop, unless the
  neighbor has `afi-safi ipv6 encapsulation-type`.

      ce (AS 65010) ce-z1 --- z1-ce [vrf cust] z1 (AS 65001)

  ce announces 2001:db8:ce::1/128 with a SID of its locator
  fcbb:bbbb:77::/48.

  Config files:
  - z1.yaml: the PE.
  - z1-srv6.yaml: z1.yaml with `encapsulation-type srv6-relax` for ce.
  - ce.yaml: the customer.

  Scenario: Setup a PE and a customer
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "ce"
    And I connect namespace "z1" interface "z1-ce" to namespace "ce" interface "ce-z1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "ce"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "ce.yaml" to namespace "ce"

  Scenario: The customer's route is installed without its SID
    Given the test topology exists
    Then command "ip -6 route show vrf cust" in namespace "z1" should eventually contain "2001:db8:ce::1 "
    And command "ip -6 route show vrf cust" in namespace "z1" should not contain "encap seg6"
    And show command "show bgp vrf cust ipv6" in namespace "z1" should eventually contain "2001:db8:ce::1/128"

  # The same route, with its SID this time: ce did send one.
  Scenario: A neighbor configured for SRv6 is sent to by its SID
    Given the test topology exists
    When I apply config "z1-srv6.yaml" to namespace "z1"
    Then command "ip -6 route show vrf cust" in namespace "z1" should eventually contain "encap seg6 mode encap segs 1 [ fcbb:bbbb:77:"

  # The SID was received while it was wanted: it goes with the setting.
  Scenario: The neighbor is no longer configured for SRv6
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then command "ip -6 route show vrf cust" in namespace "z1" should eventually not contain "encap seg6"
    And command "ip -6 route show vrf cust" in namespace "z1" should eventually contain "2001:db8:ce::1 "
    And command "ip -6 route show vrf cust" in namespace "z1" should not contain "encap seg6"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "ce"
    And I delete namespace "z1"
    And I delete namespace "ce"
    Then the test environment should be clean

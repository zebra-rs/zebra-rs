@serial
@bgp_unnumbered_srv6_vpn
Feature: SRv6 L3VPN routes over IPv6 unnumbered sessions
  As an operator of a fabric whose links have no addresses
  I want my gateways to exchange the routes of a VRF over the unnumbered
  sessions they have, through exits that only relay them.

  Over an unnumbered session the next hop of a VPN route is the link-local
  of the sender, as FRR does it. It names a router on that link and nowhere
  else, so a relay puts its own address there; what the packets are sent
  to is the SID, and a relay leaves that alone, with the label that holds
  a part of it.

  ```
   10.1.0.0/24                                            10.2.0.0/24
   2001:db8:1::/64    red (SRv6, function 4011 = 0xfab)   2001:db8:2::/64
   2001:db8:10::/64   blue (MPLS)                         2001:db8:20::/64
      gw1 ────────── exit1 ═══════════ exit2 ────────── gw2
     65001  fe80::   65101  2001:db8:ffff::/64 65102  fe80::  65002
   fcbb:bbbb:1::/48                                    fcbb:bbbb:2::/48
  ```

  Each gateway has one global address outside of its VRFs, on its loopback:
  the source of its SRv6 packets.

  Scenario: Setup two gateways and two exits
    Given a clean test environment
    When I create namespace "gw1"
    And I create namespace "exit1"
    And I create namespace "exit2"
    And I create namespace "gw2"
    And I connect namespace "gw1" interface "exit" to namespace "exit1" interface "gw"
    And I connect namespace "exit1" interface "core" to namespace "exit2" interface "core"
    And I connect namespace "gw2" interface "exit" to namespace "exit2" interface "gw"
    And I create dummy interface "red0" with address "10.1.0.1/24" in namespace "gw1"
    And I create dummy interface "blue0" with address "2001:db8:10::1/64" in namespace "gw1"
    And I create dummy interface "red0" with address "10.2.0.1/24" in namespace "gw2"
    And I create dummy interface "blue0" with address "2001:db8:20::1/64" in namespace "gw2"
    And I start zebra-rs in namespace "gw1"
    And I start zebra-rs in namespace "exit1"
    And I start zebra-rs in namespace "exit2"
    And I start zebra-rs in namespace "gw2"
    And I apply config "gw1-base.yaml" to namespace "gw1"
    And I apply config "exit1-base.yaml" to namespace "exit1"
    And I apply config "exit2-base.yaml" to namespace "exit2"
    And I apply config "gw2-base.yaml" to namespace "gw2"
    And I wait 2 seconds
    And I apply config "gw1.yaml" to namespace "gw1"
    And I apply config "exit1.yaml" to namespace "exit1"
    And I apply config "exit2.yaml" to namespace "exit2"
    And I apply config "gw2.yaml" to namespace "gw2"
    Then BGP session in namespace "gw1" should eventually be "Established"
    And BGP session in namespace "gw2" should eventually be "Established"
    And BGP session in "exit1" to "2001:db8:ffff::2" should eventually be "Established"

  Scenario: The exit is sent the link-local of the gateway
    Given the test topology exists
    Then show command "show bgp vpnv4" in namespace "exit1" should eventually contain "10.1.0.0/24        fe80::"
    And show command "show bgp vpnv6" in namespace "exit1" should eventually contain "2001:db8:1::/64    fe80::"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "exit1" should eventually contain "Remote SID: fcbb:bbbb:1:fab:: (End.DT46, transposed)"

  Scenario: Each exit sends its own address and leaves the SID alone
    Given the test topology exists
    Then show command "show bgp vpnv4" in namespace "exit2" should eventually contain "10.1.0.0/24        2001:db8:ffff::1"
    And show command "show bgp vpnv6" in namespace "exit2" should eventually contain "2001:db8:1::/64    2001:db8:ffff::1"
    And show command "show bgp vpnv4" in namespace "gw2" should eventually contain "10.1.0.0/24        fe80::"
    And show command "show bgp vpnv6" in namespace "gw2" should eventually contain "2001:db8:1::/64    fe80::"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "gw2" should eventually contain "Remote SID: fcbb:bbbb:1:fab:: (End.DT46, transposed)"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "gw2" should eventually contain "Remote SID: fcbb:bbbb:1:fab:: (End.DT46, transposed)"

  Scenario: The gateways reach each other's red network through the SID
    Given the test topology exists
    Then command "ip route show vrf red 10.1.0.0/24" in namespace "gw2" should eventually contain "fcbb:bbbb:1:fab::"
    And command "ip -6 route show vrf red 2001:db8:1::/64" in namespace "gw2" should eventually contain "fcbb:bbbb:1:fab::"
    And command "ip route show vrf red 10.2.0.0/24" in namespace "gw1" should eventually contain "fcbb:bbbb:2:fab::"
    And command "ping -c 1 -W 1 -I red 10.1.0.1" in namespace "gw2" should eventually contain "1 received"
    And command "ping -c 1 -W 1 -I red 2001:db8:1::1" in namespace "gw2" should eventually contain "1 received"

  # Without a SID the route is forwarded through the link-local itself, on
  # the link it came in on. Each exit has two links with an fe80::/64.
  Scenario: They reach each other's blue network through MPLS
    Given the test topology exists
    Then command "ip -6 route show vrf blue 2001:db8:10::/64" in namespace "gw2" should eventually contain "encap mpls"
    And command "ip -6 route show vrf blue 2001:db8:10::/64" in namespace "gw2" should eventually contain "dev exit"
    And command "ip -f mpls route show" in namespace "exit1" should eventually contain "dev gw"
    And command "ip -f mpls route show" in namespace "exit2" should eventually contain "dev gw"
    And command "ping -c 1 -W 1 -I blue 2001:db8:10::1" in namespace "gw2" should eventually contain "1 received"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "gw1"
    And I stop zebra-rs in namespace "exit1"
    And I stop zebra-rs in namespace "exit2"
    And I stop zebra-rs in namespace "gw2"
    And I delete namespace "gw1"
    And I delete namespace "exit1"
    And I delete namespace "exit2"
    And I delete namespace "gw2"
    Then the test environment should be clean

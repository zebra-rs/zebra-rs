@serial
@bgp_vrf_gateway_pe
Feature: One VRF joins an EVPN VXLAN fabric and an SRv6 L3VPN core
  As an operator of data centers that each run their own EVPN VXLAN fabric
  I want a gateway whose VRF speaks EVPN Type-5 over VXLAN to the fabric
  and VPNv4 / VPNv6 over SRv6 to the core, so that a tenant's networks in
  one data center are reached from the others (RFC 10039, gateway PE).

  `encapsulation` is one setting for the whole VRF, and the Type-5 routes
  of an SRv6 VRF had the End.DT46 SID, which a VXLAN leaf cannot use. With
  `gateway-pe`, `encapsulation` is for the VPNv4 / VPNv6 routes and the
  Type-5 routes have the L3VNI, the VTEP and the router MAC.

  The gateway keeps the two sides apart: each has its own route targets, and
  a route goes to the other side alone, not back to the one it came from
  (RFC 10039 section 8.2).

  Test Topology:
  ```
   h1 ──── leaf ═══════════ gw ═══════════ pe ──── h2
           AS 65011  EVPN   AS 65000 VPNv4 AS 65020
   10.1.0.2  vrf red VXLAN  vrf red  VPNv6 vrf red  10.2.0.2
   db8:1::2  L3VNI 4000     both     SRv6  End.DT46 db8:2::2
             RT 65000:4000                 RT 65000:1
  ```

  The leaf negotiates EVPN alone and the PE VPNv4 / VPNv6 alone, so what
  each knows of the other's networks came through the gateway's VRF.

  Config files (in `bdd/tests/configs/bgp_vrf_gateway_pe/`):
  - leaf.yaml, gw.yaml, pe.yaml

  Scenario: Setup a fabric, a gateway and a core
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "leaf"
    And I create namespace "gw"
    And I create namespace "pe"
    And I create namespace "h2"
    And I connect namespace "h1" interface "leaf" to namespace "leaf" interface "host"
    And I connect namespace "leaf" interface "gw" to namespace "gw" interface "leaf"
    And I connect namespace "gw" interface "pe" to namespace "pe" interface "gw"
    And I connect namespace "h2" interface "pe" to namespace "pe" interface "host"
    And I add address "10.1.0.2/24" to interface "leaf" in namespace "h1"
    And I add address "2001:db8:1::2/64" to interface "leaf" in namespace "h1"
    And I add address "10.2.0.2/24" to interface "pe" in namespace "h2"
    And I add address "2001:db8:2::2/64" to interface "pe" in namespace "h2"
    And I add route "0.0.0.0/0" via "10.1.0.1" in namespace "h1"
    And I add route "::/0" via "2001:db8:1::1" in namespace "h1"
    And I add route "0.0.0.0/0" via "10.2.0.1" in namespace "h2"
    And I add route "::/0" via "2001:db8:2::1" in namespace "h2"
    And I start zebra-rs in namespace "leaf"
    And I start zebra-rs in namespace "gw"
    And I start zebra-rs in namespace "pe"
    And I apply config "leaf.yaml" to namespace "leaf"
    And I apply config "gw.yaml" to namespace "gw"
    And I apply config "pe.yaml" to namespace "pe"
    And I wait for interface "br4000" in namespace "leaf"
    And I wait for interface "br4000" in namespace "gw"
    # The `router-mac` each advertises is the address of its L3VNI bridge.
    And I set mac "02:00:00:40:00:02" on interface "br4000" in namespace "leaf"
    And I set mac "02:00:00:40:00:01" on interface "br4000" in namespace "gw"
    Then BGP session in "gw" to "192.168.12.2" should eventually be "Established"
    And BGP session in "gw" to "2001:db8:23::3" should eventually be "Established"

  Scenario: The gateway's VRF holds the routes of both sides
    Given the test topology exists
    Then show command "show bgp vrf red" in namespace "gw" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf red" in namespace "gw" should eventually contain "10.2.0.0/24"

  Scenario: The core gets the fabric's routes with the gateway's SID
    Given the test topology exists
    Then show command "show bgp vpnv4" in namespace "pe" should eventually contain "10.1.0.0/24"
    And show command "show bgp vpnv6" in namespace "pe" should eventually contain "2001:db8:1::/64"
    And show command "show bgp vrf red 10.1.0.0/24" in namespace "pe" should eventually contain "SID: fcbb:bbbb:1:"
    And show command "show bgp vpnv4" in namespace "pe" should not contain "rmac:"
    And show command "show bgp vpnv4" in namespace "pe" should not contain "0x0603"

  # Without `gateway-pe` these routes have the gateway's SID and its locator
  # as the next hop.
  Scenario: The fabric gets the core's routes with the gateway's VTEP and router MAC
    Given the test topology exists
    Then show command "show bgp evpn" in namespace "leaf" should eventually contain "10.2.0.0"
    And show command "show bgp evpn" in namespace "leaf" should eventually contain "2001:db8:2::"
    # The Router's MAC extended community (0x06 0x03) with the gateway's.
    And show command "show bgp evpn" in namespace "leaf" should contain "0x0603020000400001"
    And show command "show bgp evpn" in namespace "leaf" should not contain "SID"
    And show command "show bgp evpn" in namespace "leaf" should not contain "fcbb:bbbb"

  Scenario: The hosts of the two sides reach each other
    Given the test topology exists
    Then ping from "h1" to "10.2.0.2" should eventually succeed
    And ping from "h2" to "10.1.0.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed

  Scenario: Each side is sent its own route target alone
    Given the test topology exists
    Then show command "show bgp evpn" in namespace "leaf" should contain "RT:65000:4000 "
    And show command "show bgp evpn" in namespace "leaf" should not contain "RT:65000:1 "
    And show command "show bgp vpnv4" in namespace "pe" should contain "rt:65000:1 "
    And show command "show bgp vpnv4" in namespace "pe" should not contain "rt:65000:4000 "
    And show command "show bgp vpnv6" in namespace "pe" should contain "rt:65000:1 "
    And show command "show bgp vpnv6" in namespace "pe" should not contain "rt:65000:4000 "

  # A route of the gateway's own is under its RD, 65000:4000, and has the
  # weight 32768 in the EVPN table. The leaf and the PE would refuse their
  # own routes by the AS path, so this reads the gateway's tables.
  Scenario: No route goes back to the side it came from
    Given the test topology exists
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "gw" should contain "65000:4000"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "gw" should contain "65020:1"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "gw" should not contain "65000:4000"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "gw" should contain "65020:1"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "gw" should not contain "65000:4000"
    And show command "show bgp evpn" in namespace "gw" should contain "32768 65020 i"
    And show command "show bgp evpn" in namespace "gw" should not contain "32768 65011 i"

  # `inter-as-hybrid` relays between VPN domains, and does send the core's
  # routes to the core.
  Scenario: An Option AB gateway sends the core's routes to the core as well
    Given the test topology exists
    When I apply command "set router bgp vrf red inter-as-hybrid true" in namespace "gw"
    Then show command "show bgp vpnv4 10.2.0.0/24" in namespace "gw" should eventually contain "65000:4000"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "gw" should eventually contain "65000:4000"
    When I apply command "delete router bgp vrf red inter-as-hybrid" in namespace "gw"
    Then show command "show bgp vpnv4 10.2.0.0/24" in namespace "gw" should eventually not contain "65000:4000"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "gw" should eventually not contain "65000:4000"
    And ping from "h1" to "10.2.0.2" should eventually succeed

  # The Type-5 routes are held under the EVPN route targets, so a change of
  # those takes the fabric's routes out of the VRF and the core, and in again.
  Scenario: A change of the EVPN route targets reaches the routes held
    Given the test topology exists
    When I apply command "set vrf red evpn route-target import 65000:9" in namespace "gw"
    And I apply command "delete vrf red evpn route-target import 65000:4000" in namespace "gw"
    Then show command "show bgp vrf red" in namespace "gw" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "pe" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vrf red" in namespace "gw" should contain "10.2.0.0/24"
    When I apply command "set vrf red evpn route-target import 65000:4000" in namespace "gw"
    And I apply command "set vrf red evpn route-target export 65000:9" in namespace "gw"
    Then show command "show bgp vpnv4" in namespace "pe" should eventually contain "10.1.0.0/24"
    And show command "show bgp evpn" in namespace "leaf" should eventually contain "RT:65000:9 "
    And show command "show bgp vpnv4" in namespace "pe" should not contain "rt:65000:9 "
    And ping from "h1" to "10.2.0.2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed

  Scenario: Without the setting the gateway re-exports nothing
    Given the test topology exists
    When I apply command "delete router bgp vrf red gateway-pe" in namespace "gw"
    Then show command "show bgp evpn" in namespace "leaf" should eventually not contain "10.2.0.0"
    And show command "show bgp vpnv4" in namespace "pe" should eventually not contain "10.1.0.0/24"
    And ping from "h1" to "10.2.0.2" should fail

  # A change of the setting starts the VRF's task again, and the routes the
  # gateway holds are imported into it: no session is reset.
  Scenario: With the setting again the hosts reach each other again
    Given the test topology exists
    When I apply command "set router bgp vrf red gateway-pe true" in namespace "gw"
    Then ping from "h1" to "10.2.0.2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed

  Scenario: A network that goes in the fabric goes in the gateway and the core
    Given the test topology exists
    When I apply command "delete router bgp vrf red afi-safi ipv4 network 10.1.0.0/24" in namespace "leaf"
    Then show command "show bgp vpnv4" in namespace "pe" should eventually not contain "10.1.0.0/24"
    And command "ip route show vrf red" in namespace "gw" should eventually not contain "10.1.0.0/24"
    And command "ip route show vrf red" in namespace "gw" should eventually contain "10.2.0.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "leaf"
    And I stop zebra-rs in namespace "gw"
    And I stop zebra-rs in namespace "pe"
    And I delete namespace "h1"
    And I delete namespace "leaf"
    And I delete namespace "gw"
    And I delete namespace "pe"
    And I delete namespace "h2"
    Then the test environment should be clean

@serial
@bgp_vrf_gateway_rr
Feature: A gateway PE behind one route reflector for the fabric and the core
  As an operator whose EVPN fabric and L3VPN core share a route reflector
  I want the routes a gateway takes from one side to the other to be new
  routes of the gateway, so that the reflector does not take them for ones
  it has reflected before.

  A reflected route has an ORIGINATOR_ID and a CLUSTER_LIST (RFC 4456). They
  are the path of that route. The gateway's VRF originates another one from
  it, under its own RD, and kept both attributes: the reflector found itself
  in the CLUSTER_LIST and dropped the route, and neither side had the other's.

  Test Topology:
  ```
           h1 ── leaf         gw          pe ── h2
                  │            │           │
                ──┴────────────┴─────┬─────┴── br0
                                     rr
   10.1.0.0/24    vrf red VXLAN      vrf red SRv6    10.2.0.0/24
   2001:db8:1::   L3VNI 4000         End.DT46        2001:db8:2::
                  RT 65000:4000      RT 65000:1
  ```

  All four routers are in AS 65000 and have sessions with rr alone: leaf for
  EVPN, pe for VPNv4 / VPNv6, and gw (`gateway-pe`) one for each.

  Config files (in `bdd/tests/configs/bgp_vrf_gateway_rr/`):
  - rr.yaml, leaf.yaml, gw.yaml, pe.yaml

  Scenario: Setup a fabric and a core with one route reflector
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "rr" with IP "192.168.23.9/24" on bridge "br0"
    And I create namespace "leaf" with IP "192.168.23.2/24" on bridge "br0"
    And I create namespace "gw" with IP "192.168.23.1/24" on bridge "br0"
    And I create namespace "pe" with IP "192.168.23.3/24" on bridge "br0"
    And I create namespace "h1"
    And I create namespace "h2"
    And I add address "2001:db8:23::9/64" to interface "vrrns" in namespace "rr"
    And I add address "2001:db8:23::1/64" to interface "vgwns" in namespace "gw"
    And I add address "2001:db8:23::3/64" to interface "vpens" in namespace "pe"
    And I connect namespace "h1" interface "leaf" to namespace "leaf" interface "host"
    And I connect namespace "h2" interface "pe" to namespace "pe" interface "host"
    And I add address "10.1.0.2/24" to interface "leaf" in namespace "h1"
    And I add address "2001:db8:1::2/64" to interface "leaf" in namespace "h1"
    And I add address "10.2.0.2/24" to interface "pe" in namespace "h2"
    And I add address "2001:db8:2::2/64" to interface "pe" in namespace "h2"
    And I add route "0.0.0.0/0" via "10.1.0.1" in namespace "h1"
    And I add route "::/0" via "2001:db8:1::1" in namespace "h1"
    And I add route "0.0.0.0/0" via "10.2.0.1" in namespace "h2"
    And I add route "::/0" via "2001:db8:2::1" in namespace "h2"
    And I start zebra-rs in namespace "rr"
    And I start zebra-rs in namespace "leaf"
    And I start zebra-rs in namespace "gw"
    And I start zebra-rs in namespace "pe"
    And I apply config "rr.yaml" to namespace "rr"
    And I apply config "leaf.yaml" to namespace "leaf"
    And I apply config "gw.yaml" to namespace "gw"
    And I apply config "pe.yaml" to namespace "pe"
    And I wait for interface "br4000" in namespace "leaf"
    And I wait for interface "br4000" in namespace "gw"
    # The `router-mac` each advertises is the address of its L3VNI bridge.
    And I set mac "02:00:00:40:00:02" on interface "br4000" in namespace "leaf"
    And I set mac "02:00:00:40:00:01" on interface "br4000" in namespace "gw"
    Then BGP session in "rr" to "192.168.23.2" should eventually be "Established"
    And BGP session in "rr" to "192.168.23.1" should eventually be "Established"
    And BGP session in "rr" to "2001:db8:23::1" should eventually be "Established"
    And BGP session in "rr" to "2001:db8:23::3" should eventually be "Established"

  # What gw starts from: routes that do have the reflection path.
  Scenario: The gateway has the routes of both sides from the reflector
    Given the test topology exists
    Then show command "show bgp vrf red" in namespace "gw" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf red" in namespace "gw" should eventually contain "10.2.0.0/24"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "gw" should contain "Originator: 192.168.23.3, Cluster list: 192.168.23.9"

  # gw's routes are under its RD, 65000:101.
  Scenario: The gateway's routes do not have the path of the routes they came from
    Given the test topology exists
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "gw" should eventually contain "65000:101"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "gw" should not contain "Cluster list"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "gw" should eventually contain "65000:101"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "gw" should not contain "Cluster list"

  Scenario: The reflector takes the gateway's routes
    Given the test topology exists
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "rr" should eventually contain "65000:101"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "rr" should eventually contain "65000:101"
    And show command "show bgp evpn" in namespace "rr" should eventually contain "Route Distinguisher: 65000:101"

  # Reflected once, by rr, and originated by gw.
  Scenario: Each side has the other's routes, from the gateway
    Given the test topology exists
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "pe" should eventually contain "Originator: 192.168.23.1, Cluster list: 192.168.23.9"
    And show command "show bgp vrf red" in namespace "pe" should eventually contain "10.1.0.0/24"
    And show command "show bgp evpn" in namespace "leaf" should eventually contain "Route Distinguisher: 65000:101"
    # Not pe, which originated the route gw has from the core.
    And show command "show bgp evpn" in namespace "leaf" should not contain "Originator: 192.168.23.3"
    And show command "show bgp vrf red" in namespace "leaf" should eventually contain "10.2.0.0/24"

  Scenario: The hosts of the two sides reach each other
    Given the test topology exists
    Then ping from "h1" to "10.2.0.2" should eventually succeed
    And ping from "h2" to "10.1.0.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "rr"
    And I stop zebra-rs in namespace "leaf"
    And I stop zebra-rs in namespace "gw"
    And I stop zebra-rs in namespace "pe"
    And I delete namespace "h1"
    And I delete namespace "h2"
    And I delete namespace "rr"
    And I delete namespace "leaf"
    And I delete namespace "gw"
    And I delete namespace "pe"
    And I delete bridge "br0"
    Then the test environment should be clean

@serial
@bgp_vrf_policy
Feature: A VRF has import and export policies
  As an operator of a VRF that joins two domains
  I want a policy on what the VRF imports and one on what it exports, for the
  VPN routes and for the EVPN Type-5 routes apart, so that I can mark a route
  as it enters a domain and refuse it where it would leave it again.

  `router bgp vrf <name> afi-safi {ipv4|ipv6} policy {import|export}` is for
  the VPNv4 / VPNv6 routes, `afi-safi evpn policy {import|export}` for the Type-5
  routes of both families.

  Test Topology:
  ```
                         ┌═══ gw1 ═══ pe ──── h2
   h1 ──── leaf ═════════┤  AS 65101  AS 65020
           AS 65011      └═══ gw2     10.2.0.2
   10.1.0.2  EVPN            AS 65102 db8:2::2
   db8:1::2  VXLAN           VPNv4 / VPNv6 over SRv6 to the core
  ```

  The gateways take what they import from one side to the other. gw2 has no PE
  in its core: what it would send there is what its own VPN tables have under
  its RD, 65102:4000. The leaf passes the Type-5 routes of gw1 on to gw2.

  Config files (in `bdd/tests/configs/bgp_vrf_policy/`):
  - leaf.yaml, gw1.yaml, gw2.yaml, pe.yaml

  Scenario: Setup a fabric with two gateways, and a core
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "leaf"
    And I create namespace "gw1"
    And I create namespace "gw2"
    And I create namespace "pe"
    And I create namespace "h2"
    And I connect namespace "h1" interface "leaf" to namespace "leaf" interface "host"
    And I connect namespace "leaf" interface "gw1" to namespace "gw1" interface "leaf"
    And I connect namespace "leaf" interface "gw2" to namespace "gw2" interface "leaf"
    And I connect namespace "gw1" interface "pe" to namespace "pe" interface "gw"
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
    And I start zebra-rs in namespace "gw1"
    And I start zebra-rs in namespace "gw2"
    And I start zebra-rs in namespace "pe"
    And I apply config "leaf.yaml" to namespace "leaf"
    And I apply config "gw1.yaml" to namespace "gw1"
    And I apply config "gw2.yaml" to namespace "gw2"
    And I apply config "pe.yaml" to namespace "pe"
    And I wait for interface "br4000" in namespace "leaf"
    And I wait for interface "br4000" in namespace "gw1"
    And I wait for interface "br4000" in namespace "gw2"
    # The `router-mac` each advertises is the address of its L3VNI bridge.
    And I set mac "02:00:00:40:00:02" on interface "br4000" in namespace "leaf"
    And I set mac "02:00:00:40:00:01" on interface "br4000" in namespace "gw1"
    And I set mac "02:00:00:40:00:03" on interface "br4000" in namespace "gw2"
    Then BGP session in "gw1" to "192.168.12.2" should eventually be "Established"
    And BGP session in "gw1" to "2001:db8:23::3" should eventually be "Established"
    And BGP session in "gw2" to "192.168.13.2" should eventually be "Established"

  Scenario: Without policies the core's routes come back to it through the fabric
    Given the test topology exists
    Then show command "show bgp vpnv4 10.2.0.0/24" in namespace "gw2" should eventually contain "65102:4000"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "gw2" should eventually contain "65102:4000"
    And ping from "h1" to "10.2.0.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed

  # gw1 marks what it sends to the fabric, gw2 does not take that to the core.
  Scenario: A Site of Origin set on export to the fabric is refused on export to the core
    Given the test topology exists
    When I apply command "set router bgp vrf red afi-safi evpn policy export TO-FABRIC" in namespace "gw1"
    And I apply command "set router bgp vrf red afi-safi ipv4 policy export TO-CORE" in namespace "gw2"
    And I apply command "set router bgp vrf red afi-safi ipv6 policy export TO-CORE" in namespace "gw2"
    Then show command "show bgp vpnv4 10.2.0.0/24" in namespace "gw2" should eventually not contain "65102:4000"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "gw2" should eventually not contain "65102:4000"
    # The fabric's own routes go there, and the VRF has the core's.
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "gw2" should contain "65102:4000"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "gw2" should contain "65102:4000"
    And show command "show bgp vrf red" in namespace "gw2" should contain "10.2.0.0/24"
    And show command "show bgp vrf red ipv6" in namespace "gw2" should contain "2001:db8:2::/64"
    # The export route target and the Router's MAC are there as before.
    And show command "show bgp evpn" in namespace "leaf" should contain "RT:65000:4000 "
    And show command "show bgp evpn" in namespace "leaf" should contain "0x0603020000400001"
    And ping from "h1" to "10.2.0.2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed

  # Another router-id starts the VRF's task again, with the policies.
  Scenario: A VRF that starts again has its policies
    Given the test topology exists
    When I apply command "set router bgp vrf red router-id 10.0.0.22" in namespace "gw2"
    Then show command "show bgp vrf red" in namespace "gw2" should eventually contain "10.2.0.0/24"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "gw2" should eventually contain "65102:4000"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "gw2" should eventually contain "65102:4000"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "gw2" should eventually not contain "65102:4000"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "gw2" should eventually not contain "65102:4000"

  Scenario: An import policy keeps a VPNv4 route out of the VRF
    Given the test topology exists
    When I apply command "set router bgp vrf red afi-safi ipv4 policy import FROM-CORE" in namespace "gw1"
    Then show command "show bgp vrf red" in namespace "gw1" should eventually not contain "10.2.0.0/24"
    And command "ip route show vrf red" in namespace "gw1" should eventually not contain "10.2.0.0/24"
    And show command "show bgp vrf red" in namespace "gw1" should contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "gw1" should contain "10.2.0.0/24"
    And show command "show bgp evpn" in namespace "leaf" should eventually not contain "10.2.0.0"
    And ping from "h1" to "10.2.0.2" should fail
    And ping from "h1" to "2001:db8:2::2" should eventually succeed

  Scenario: A change of a set the policy uses applies to the routes held
    Given the test topology exists
    When I apply command "delete prefix-set REFUSED prefixes 10.2.0.0/24" in namespace "gw1"
    Then show command "show bgp vrf red" in namespace "gw1" should eventually contain "10.2.0.0/24"
    And ping from "h1" to "10.2.0.2" should eventually succeed

  Scenario: A name without a policy denies every route
    Given the test topology exists
    When I apply command "set router bgp vrf red afi-safi ipv6 policy import LATER" in namespace "gw1"
    Then show command "show bgp vrf red ipv6" in namespace "gw1" should eventually not contain "2001:db8:2::/64"
    And show command "show bgp vrf red ipv6" in namespace "gw1" should contain "2001:db8:1::/64"
    And show command "show bgp evpn" in namespace "leaf" should eventually not contain "2001:db8:2::"
    And show command "show bgp vrf red" in namespace "gw1" should contain "10.2.0.0/24"

  Scenario: And permits them once there is one that does
    Given the test topology exists
    When I apply command "set policy LATER entry 10 action permit" in namespace "gw1"
    Then show command "show bgp vrf red ipv6" in namespace "gw1" should eventually contain "2001:db8:2::/64"
    And ping from "h1" to "2001:db8:2::2" should eventually succeed

  Scenario: An EVPN import policy sets a MED on the Type-5 routes
    Given the test topology exists
    When I apply command "set router bgp vrf red afi-safi evpn policy import FROM-FABRIC" in namespace "gw1"
    Then show command "show bgp vrf red 10.1.0.0/24" in namespace "gw1" should eventually contain "4242"
    And show command "show bgp vrf red ipv6" in namespace "gw1" should eventually contain "4242"
    And show command "show bgp vrf red 10.2.0.0/24" in namespace "gw1" should not contain "4242"
    # The route still has what it is forwarded by.
    And ping from "h2" to "10.1.0.2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed

  Scenario: That policy denies the Type-5 routes of both families
    Given the test topology exists
    When I apply command "set policy FROM-FABRIC entry 10 action deny" in namespace "gw1"
    Then show command "show bgp vrf red" in namespace "gw1" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vrf red ipv6" in namespace "gw1" should eventually not contain "2001:db8:1::/64"
    And show command "show bgp vpnv4" in namespace "pe" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vpnv6" in namespace "pe" should eventually not contain "2001:db8:1::/64"
    And show command "show bgp vrf red" in namespace "gw1" should contain "10.2.0.0/24"
    And show command "show bgp vrf red ipv6" in namespace "gw1" should contain "2001:db8:2::/64"

  Scenario: And permits them again
    Given the test topology exists
    When I apply command "set policy FROM-FABRIC entry 10 action permit" in namespace "gw1"
    Then show command "show bgp vpnv4" in namespace "pe" should eventually contain "10.1.0.0/24"
    And show command "show bgp vpnv6" in namespace "pe" should eventually contain "2001:db8:1::/64"

  # The export route targets are the VRF's, and come beside the policy's.
  Scenario: A route target an export policy adds outlives a change of the VRF's own
    Given the test topology exists
    When I apply command "set router bgp vrf red afi-safi ipv4 policy export ADD-RT" in namespace "gw1"
    And I apply command "set router bgp vrf red afi-safi ipv6 policy export ADD-RT" in namespace "gw1"
    Then show command "show bgp vpnv4" in namespace "pe" should eventually contain "rt:65000:77 "
    And show command "show bgp vpnv6" in namespace "pe" should eventually contain "rt:65000:77 "
    And show command "show bgp vpnv4" in namespace "pe" should contain "rt:65000:1 "
    When I apply command "set vrf red ipv4 route-target export 65000:5" in namespace "gw1"
    And I apply command "set vrf red ipv6 route-target export 65000:5" in namespace "gw1"
    Then show command "show bgp vpnv4" in namespace "pe" should eventually contain "rt:65000:5 "
    And show command "show bgp vpnv6" in namespace "pe" should eventually contain "rt:65000:5 "
    And show command "show bgp vpnv4" in namespace "pe" should contain "rt:65000:77 "
    And show command "show bgp vpnv6" in namespace "pe" should contain "rt:65000:77 "

  Scenario: Without the policies the routes are as before
    Given the test topology exists
    When I apply command "delete router bgp vrf red afi-safi evpn policy import" in namespace "gw1"
    And I apply command "delete router bgp vrf red afi-safi evpn policy export" in namespace "gw1"
    And I apply command "delete router bgp vrf red afi-safi ipv4 policy export" in namespace "gw1"
    And I apply command "delete router bgp vrf red afi-safi ipv6 policy export" in namespace "gw1"
    And I apply command "delete router bgp vrf red afi-safi ipv4 policy export" in namespace "gw2"
    And I apply command "delete router bgp vrf red afi-safi ipv6 policy" in namespace "gw2"
    Then show command "show bgp vpnv4" in namespace "pe" should eventually contain "10.1.0.0/24"
    And show command "show bgp vpnv6" in namespace "pe" should eventually contain "2001:db8:1::/64"
    And show command "show bgp vrf red 10.1.0.0/24" in namespace "gw1" should eventually not contain "4242"
    And show command "show bgp vpnv4" in namespace "pe" should eventually not contain "rt:65000:77 "
    And show command "show bgp vpnv6" in namespace "pe" should eventually not contain "rt:65000:77 "
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "gw2" should eventually contain "65102:4000"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "gw2" should eventually contain "65102:4000"
    And ping from "h1" to "10.2.0.2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed

  # gw2 cannot forward to the leaf, so it must not draw the core's traffic.
  Scenario: A Type-5 route goes with the way to its next hop
    Given the test topology exists
    Then show command "show bgp vpnv4" in namespace "gw2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vpnv6" in namespace "gw2" should eventually contain "2001:db8:1::/64"
    When I apply command "delete router static ipv4 route 192.168.12.0/24" in namespace "gw2"
    Then show command "show bgp vpnv4" in namespace "gw2" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vpnv6" in namespace "gw2" should eventually not contain "2001:db8:1::/64"

  # The task starts again and is sent the routes: the core's one is there.
  Scenario: A VRF that starts again does not have it either
    Given the test topology exists
    When I apply command "set router bgp vrf red router-id 10.0.0.23" in namespace "gw2"
    Then show command "show bgp vrf red" in namespace "gw2" should eventually contain "10.0.0.23"
    And show command "show bgp vrf red" in namespace "gw2" should eventually contain "10.2.0.0/24"
    And show command "show bgp vrf red" in namespace "gw2" should not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "gw2" should not contain "10.1.0.0/24"
    And show command "show bgp vpnv6" in namespace "gw2" should not contain "2001:db8:1::/64"

  Scenario: It is back with the way to its next hop
    Given the test topology exists
    When I apply command "set router static ipv4 route 192.168.12.0/24 nexthop 192.168.13.2" in namespace "gw2"
    Then show command "show bgp vpnv4" in namespace "gw2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vpnv6" in namespace "gw2" should eventually contain "2001:db8:1::/64"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "leaf"
    And I stop zebra-rs in namespace "gw1"
    And I stop zebra-rs in namespace "gw2"
    And I stop zebra-rs in namespace "pe"
    And I delete namespace "h1"
    And I delete namespace "leaf"
    And I delete namespace "gw1"
    And I delete namespace "gw2"
    And I delete namespace "pe"
    And I delete namespace "h2"
    Then the test environment should be clean

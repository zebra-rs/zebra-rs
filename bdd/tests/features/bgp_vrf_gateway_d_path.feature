@serial
@bgp_vrf_gateway_d_path
Feature: Gateways find a route that comes back by its D-PATH (RFC 10039)
  As an operator of a fabric with two gateways to the core
  I want a gateway not to send the fabric's own routes back into it, and
  still to use the way through the other gateway when it loses the fabric,
  without a policy that marks the routes.

  Each gateway puts the domain a route came from in front of its D-PATH when
  it takes the route to the other side. A route that has a domain of the VRF
  in it has been here before: it is `looped`, kept and not exported.

  Test Topology:
  ```
   h1 ── leaf1 ═══ gw1 ──┐
         AS 65011  65001 │
           ║             br0 ── gw3 ═══ leaf3 ── h3
           ╚══════ gw2 ──┘      65003   AS 65013
                   65002
                    │
                   h2
    domain 6500:1      domain 6500:2      domain 6500:3
    EVPN VXLAN         VPNv4 SRv6         EVPN VXLAN
    10.1.0.0/24        10.2.0.0/24 (gw2)  10.3.0.0/24
  ```

  Every router has an AS of its own and the gateways have VPNv4 sessions with
  each other.

  Config files (in `bdd/tests/configs/bgp_vrf_gateway_d_path/`):
  - leaf1.yaml, gw1.yaml, gw2.yaml, gw3.yaml, leaf3.yaml

  Scenario: Setup two fabrics, a core and three gateways
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "gw1" with IP "2001:db8:23::1/64" on bridge "br0"
    And I create namespace "gw2" with IP "2001:db8:23::2/64" on bridge "br0"
    And I create namespace "gw3" with IP "2001:db8:23::3/64" on bridge "br0"
    And I create namespace "leaf1"
    And I create namespace "leaf3"
    And I create namespace "h1"
    And I create namespace "h2"
    And I create namespace "h3"
    And I connect namespace "h1" interface "leaf" to namespace "leaf1" interface "host"
    And I connect namespace "h2" interface "leaf" to namespace "gw2" interface "host"
    And I connect namespace "h3" interface "leaf" to namespace "leaf3" interface "host"
    And I connect namespace "leaf1" interface "gw1" to namespace "gw1" interface "leaf1"
    And I connect namespace "leaf1" interface "gw2" to namespace "gw2" interface "leaf1"
    And I connect namespace "leaf3" interface "gw3" to namespace "gw3" interface "leaf3"
    And I add address "10.1.0.2/24" to interface "leaf" in namespace "h1"
    And I add route "0.0.0.0/0" via "10.1.0.1" in namespace "h1"
    And I add address "10.2.0.2/24" to interface "leaf" in namespace "h2"
    And I add route "0.0.0.0/0" via "10.2.0.1" in namespace "h2"
    And I add address "10.3.0.2/24" to interface "leaf" in namespace "h3"
    And I add route "0.0.0.0/0" via "10.3.0.1" in namespace "h3"
    And I start zebra-rs in namespace "leaf1"
    And I start zebra-rs in namespace "gw1"
    And I start zebra-rs in namespace "gw2"
    And I start zebra-rs in namespace "gw3"
    And I start zebra-rs in namespace "leaf3"
    And I apply config "leaf1.yaml" to namespace "leaf1"
    And I apply config "gw1.yaml" to namespace "gw1"
    And I apply config "gw2.yaml" to namespace "gw2"
    And I apply config "gw3.yaml" to namespace "gw3"
    And I apply config "leaf3.yaml" to namespace "leaf3"
    And I wait for interface "br4000" in namespace "leaf1"
    And I wait for interface "br4000" in namespace "gw1"
    And I wait for interface "br4000" in namespace "gw2"
    And I wait for interface "br4000" in namespace "gw3"
    And I wait for interface "br4000" in namespace "leaf3"
    # The `router-mac` each advertises is the address of its L3VNI bridge.
    And I set mac "02:00:00:40:00:11" on interface "br4000" in namespace "leaf1"
    And I set mac "02:00:00:40:00:01" on interface "br4000" in namespace "gw1"
    And I set mac "02:00:00:40:00:02" on interface "br4000" in namespace "gw2"
    And I set mac "02:00:00:40:00:03" on interface "br4000" in namespace "gw3"
    And I set mac "02:00:00:40:00:13" on interface "br4000" in namespace "leaf3"
    Then BGP session in "leaf1" to "192.168.1.1" should eventually be "Established"
    And BGP session in "leaf1" to "192.168.2.2" should eventually be "Established"
    And BGP session in "leaf3" to "192.168.3.3" should eventually be "Established"
    And BGP session in "gw1" to "2001:db8:23::2" should eventually be "Established"
    And BGP session in "gw1" to "2001:db8:23::3" should eventually be "Established"
    And BGP session in "gw2" to "2001:db8:23::3" should eventually be "Established"

  Scenario: A route has the domains it crossed
    Given the test topology exists
    Then show command "show bgp vrf red 10.1.0.0/24" in namespace "gw3" should eventually contain "D-PATH: 6500:1:EVPN"
    And show command "show bgp evpn" in namespace "leaf3" should eventually contain "D-PATH: 6500:2:IPVPN 6500:1:EVPN"
    And show command "show bgp evpn" in namespace "leaf1" should eventually contain "D-PATH: 6500:2:IPVPN 6500:3:EVPN"
    # gw2's own network, with its `local` domain.
    And show command "show bgp evpn" in namespace "leaf1" should eventually contain "D-PATH: 6500:102:LOCAL"
    And show command "show bgp evpn" in namespace "leaf3" should eventually contain "D-PATH: 6500:2:IPVPN 6500:102:LOCAL"

  Scenario: The hosts of the three domains reach each other
    Given the test topology exists
    Then ping from "h1" to "10.3.0.2" should eventually succeed
    And ping from "h2" to "10.1.0.2" should eventually succeed
    And ping from "h2" to "10.3.0.2" should eventually succeed

  # gw1 took the fabric's route to the core, where gw2 gets it as well.
  Scenario: A gateway keeps the fabric's route that came through the other
    Given the test topology exists
    Then show command "show bgp vrf red 10.1.0.0/24" in namespace "gw2" should eventually contain "D-PATH: 6500:1:EVPN, looped"
    And show command "show bgp vrf red 10.1.0.0/24" in namespace "gw2" should contain "Reason: D-PATH length"
    And show command "show bgp vrf red" as JSON in namespace "gw2" should eventually contain '"looped": true'
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "gw2" should contain "65002:4000"

  # A route gw2 exports is under its RD, 65002:4000.
  Scenario: A gateway that loses the fabric goes through the other
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.2.11 enabled false" in namespace "gw2"
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "gw2" should eventually not contain "65002:4000"
    And show command "show bgp vrf red 10.1.0.0/24" in namespace "gw2" should contain "Paths: (1 available)"
    And show command "show bgp vrf red 10.1.0.0/24" in namespace "gw2" should contain "D-PATH: 6500:1:EVPN, looped"
    And command "ip route show vrf red 10.1.0.0/24" in namespace "gw2" should eventually contain "fcbb:bbbb:1:"
    And show command "show bgp evpn" in namespace "gw2" should not contain "[5]:[0]:[24]:[10.1.0.0]"
    And ping from "h2" to "10.1.0.2" should eventually succeed
    And ping from "h1" to "10.3.0.2" should eventually succeed

  # Without D-PATH gw2 would announce the route to the fabric it is from.
  Scenario: Without the setting the gateway sends the route back
    Given the test topology exists
    When I apply command "delete router bgp vrf red domain-id" in namespace "gw2"
    Then show command "show bgp evpn" in namespace "gw2" should eventually contain "[5]:[0]:[24]:[10.1.0.0]"
    And show command "show bgp vrf red 10.1.0.0/24" in namespace "gw2" should not contain "looped"

  Scenario: The setting takes it back, with one of the two sides it is not used
    Given the test topology exists
    When I apply command "set router bgp vrf red domain-id evpn 6500:1" in namespace "gw2"
    Then daemon log in namespace "gw2" should eventually contain "BGP VRF red: D-PATH is not used"
    And show command "show bgp evpn" in namespace "gw2" should contain "[5]:[0]:[24]:[10.1.0.0]"
    When I apply command "set router bgp vrf red domain-id vpn 6500:2" in namespace "gw2"
    Then show command "show bgp evpn" in namespace "gw2" should eventually not contain "[5]:[0]:[24]:[10.1.0.0]"
    And show command "show bgp vrf red 10.1.0.0/24" in namespace "gw2" should contain "looped"
    And ping from "h2" to "10.1.0.2" should eventually succeed

  Scenario: The fabric is back
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.2.11 enabled true" in namespace "gw2"
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "gw2" should eventually contain "65002:4000"
    And ping from "h2" to "10.1.0.2" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "leaf1"
    And I stop zebra-rs in namespace "gw1"
    And I stop zebra-rs in namespace "gw2"
    And I stop zebra-rs in namespace "gw3"
    And I stop zebra-rs in namespace "leaf3"
    And I delete namespace "h1"
    And I delete namespace "leaf1"
    And I delete namespace "gw1"
    And I delete namespace "gw2"
    And I delete namespace "h2"
    And I delete namespace "gw3"
    And I delete namespace "leaf3"
    And I delete namespace "h3"
    And I delete bridge "br0"
    Then the test environment should be clean

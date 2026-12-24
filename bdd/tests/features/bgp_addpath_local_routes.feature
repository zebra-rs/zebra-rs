@serial
@bgp_addpath_local_routes
Feature: ADD-PATH neighbors are told of a change to a router's own routes

  A router that sends path identifiers to a neighbor (ADD-PATH, RFC 7911)
  told it of its own IPv4 routes when the session came up, and never again: a
  `network` or a redistributed route that was added later did not reach the
  neighbor, and one that was deleted stayed there, until the next `clear bgp
  ... soft out`. So it was for what a VRF exports as VPNv4 and VPNv6, and for
  the IPv4 routes a VRF originates or imports toward its CEs.

  Test Topology:
  ```
  ce1 (AS65101) ── z1 (AS65001) ── z2 (AS65002)
        vrf-blue of z1       bridge br0
  ```
  z1 and z2 are on bridge br0, 192.168.0.N/24 and 2001:db8:70::N/64 (the next
  hop of z1's VPNv6 routes); ce1 is on a link of its own,
  10.1.0.0/30, in vrf-blue of z1. z1 sends path identifiers on both sessions.

  Of each kind there is a route the neighbors get as the session comes up,
  which is then deleted or changed, and one that is added on the running
  session:

  | Route | At session up | Added later |
  |-------|---------------|-------------|
  | `network` of z1 | 10.70.1.0/24 | 10.70.2.0/24 |
  | kernel route of z1, redistributed | 10.70.3.0/24 | 10.70.4.0/24 |
  | `network` of vrf-blue in z1 | 10.71.1.0/24, 2001:db8:71:1::/64 | 10.71.2.0/24, 2001:db8:71:2::/64 |
  | `network` of vrf-blue in z2, imported by z1 | 10.72.1.0/24 | 10.72.2.0/24 |

  Configuration files:
  - z1.yaml: `add-path send` for IPv4, VPNv4 and VPNv6, and for IPv4 in the VRF.
  - z2.yaml: `add-path receive`; vrf-blue exports only.
  - ce1.yaml: `add-path receive`.

  Scenario: Setup topology and learn the routes z1 has at session up
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "ce1"
    And I connect namespace "z1" interface "ce1" to namespace "ce1" interface "pe1"
    And I execute "ip -6 addr add 2001:db8:70::1/64 dev vz1ns nodad" in namespace "z1"
    And I execute "ip -6 addr add 2001:db8:70::2/64 dev vz2ns nodad" in namespace "z2"
    And I execute "ip route add 10.70.3.0/24 via 192.168.0.254 metric 70" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "ce1"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "ce1.yaml" to namespace "ce1"
    Then BGP session in "z2" to "192.168.0.1" should eventually be "Established"
    And BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And show command "show bgp ipv4" in namespace "z2" should eventually contain "10.70.1.0/24"
    And show command "show bgp ipv4 10.70.3.0/24" in namespace "z2" should eventually contain "metric 70"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "10.71.1.0/24"
    And show command "show bgp vpnv6" in namespace "z2" should eventually contain "2001:db8:71:1::/64"
    And show command "show bgp ipv4" in namespace "ce1" should eventually contain "10.71.1.0/24"
    And show command "show bgp ipv4" in namespace "ce1" should eventually contain "10.72.1.0/24"

  Scenario: A network added on the running session is announced
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.70.2.0/24" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually contain "10.70.2.0/24"

  Scenario: A deleted network is withdrawn
    Given the test topology exists
    Then show command "show bgp ipv4" in namespace "z2" should contain "10.70.1.0/24"
    When I apply command "delete router bgp afi-safi ipv4 network 10.70.1.0/24" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually not contain "10.70.1.0/24"

  Scenario: A redistributed route added on the running session is announced
    Given the test topology exists
    When I execute "ip route add 10.70.4.0/24 via 192.168.0.254 metric 40" in namespace "z1"
    Then show command "show bgp ipv4 10.70.4.0/24" in namespace "z2" should eventually contain "metric 40"

  Scenario: A redistributed route that changes is announced again
    Given the test topology exists
    When I execute "ip route add 10.70.3.0/24 via 192.168.0.254 metric 60" in namespace "z1"
    Then show command "show bgp ipv4 10.70.3.0/24" in namespace "z2" should eventually contain "metric 60"

  Scenario: Of two paths to a prefix the one that goes is withdrawn
    # The kernel route and the `network` are two paths of z1, each with an
    # identifier of its own. The first to go leaves the other where it is.
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.70.3.0/24" in namespace "z1"
    Then show command "show bgp ipv4 10.70.3.0/24" in namespace "z2" should eventually contain "2 available"
    When I apply command "delete router bgp afi-safi ipv4 network 10.70.3.0/24" in namespace "z1"
    Then show command "show bgp ipv4 10.70.3.0/24" in namespace "z2" should eventually contain "1 available"
    And show command "show bgp ipv4 10.70.3.0/24" in namespace "z2" should contain "metric 60"

  Scenario: A deleted redistributed route is withdrawn
    Given the test topology exists
    Then show command "show bgp ipv4" in namespace "z2" should contain "10.70.3.0/24"
    When I execute "ip route flush 10.70.3.0/24" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually not contain "10.70.3.0/24"

  Scenario: A network added to the VRF is announced as VPNv4 and VPNv6
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-blue afi-safi ipv4 network 10.71.2.0/24" in namespace "z1"
    And I apply command "set router bgp vrf vrf-blue afi-safi ipv6 network 2001:db8:71:2::/64" in namespace "z1"
    Then show command "show bgp vpnv4" in namespace "z2" should eventually contain "10.71.2.0/24"
    And show command "show bgp vpnv6" in namespace "z2" should eventually contain "2001:db8:71:2::/64"

  Scenario: The CE is told of a network added to the VRF
    Given the test topology exists
    Then show command "show bgp ipv4" in namespace "ce1" should eventually contain "10.71.2.0/24"

  Scenario: The CE is told of a route the VRF imports
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-blue afi-safi ipv4 network 10.72.2.0/24" in namespace "z2"
    Then show command "show bgp ipv4" in namespace "ce1" should eventually contain "10.72.2.0/24"

  Scenario: A network deleted from the VRF is withdrawn as VPNv4
    Given the test topology exists
    Then show command "show bgp vpnv4" in namespace "z2" should contain "10.71.1.0/24"
    And show command "show bgp ipv4" in namespace "ce1" should contain "10.71.1.0/24"
    When I apply command "delete router bgp vrf vrf-blue afi-safi ipv4 network 10.71.1.0/24" in namespace "z1"
    Then show command "show bgp vpnv4" in namespace "z2" should eventually not contain "10.71.1.0/24"

  Scenario: A network deleted from the VRF is withdrawn as VPNv6
    Given the test topology exists
    Then show command "show bgp vpnv6" in namespace "z2" should contain "2001:db8:71:1::/64"
    When I apply command "delete router bgp vrf vrf-blue afi-safi ipv6 network 2001:db8:71:1::/64" in namespace "z1"
    Then show command "show bgp vpnv6" in namespace "z2" should eventually not contain "2001:db8:71:1::/64"

  Scenario: The CE is told that a network of the VRF is gone
    Given the test topology exists
    Then show command "show bgp ipv4" in namespace "ce1" should eventually not contain "10.71.1.0/24"

  Scenario: The CE is told that an imported route is gone
    Given the test topology exists
    Then show command "show bgp ipv4" in namespace "ce1" should contain "10.72.1.0/24"
    When I apply command "delete router bgp vrf vrf-blue afi-safi ipv4 network 10.72.1.0/24" in namespace "z2"
    Then show command "show bgp ipv4" in namespace "ce1" should eventually not contain "10.72.1.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "ce1"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "ce1"
    And I delete bridge "br0"
    Then the test environment should be clean

@serial
@bgp_vrf_hybrid_reflector
Feature: An Option AB ASBR that is the route reflector of its PEs
  As an operator whose ASBR reflects the VPN routes of the PEs
  I want the PEs to have each other's routes as the PEs sent them
  So that an `inter-as-hybrid` VRF on the ASBR does not get between them.

  The VRF imports the routes of the PEs and originates them again, under its
  own RD, for the other AS. The PEs do not get that copy. asbr reflects the
  route itself to them (RFC 4456), with the RD and the next hop of its PE.
  The RD of pe1 is its own. The RD of pe2 is that of the VRF on asbr, where
  the copy is the best path under that RD.

  Test Topology:
  ```
              AS 65000                    AS 65001

     pe1 ──┐
           ├── asbr (RD 65000:101) ────── remote
     pe2 ──┘

     pe1: 10.1.0.0/24, 2001:db8:1::/64, RD 65000:103
     pe2: 10.5.0.0/24, 2001:db8:5::/64, RD 65000:101
     remote: 10.2.0.0/24, 2001:db8:2::/64, RD 65001:104
  ```

  All are on br0, 192.168.25.0/24 and 2001:db8:25::/64, and have VRF cust
  with RT 65000:1.

  Config files (in `bdd/tests/configs/bgp_vrf_hybrid_reflector/`):
  - asbr.yaml, pe1.yaml, pe2.yaml, remote.yaml

  Scenario: Setup an ASBR with two PEs as its clients
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "asbr" with IP "192.168.25.1/24" on bridge "br0"
    And I create namespace "pe1" with IP "192.168.25.3/24" on bridge "br0"
    And I create namespace "pe2" with IP "192.168.25.5/24" on bridge "br0"
    And I create namespace "remote" with IP "192.168.25.4/24" on bridge "br0"
    And I add address "2001:db8:25::1/64" to interface "vasbrns" in namespace "asbr"
    And I add address "2001:db8:25::3/64" to interface "vpe1ns" in namespace "pe1"
    And I add address "2001:db8:25::5/64" to interface "vpe2ns" in namespace "pe2"
    And I add address "2001:db8:25::4/64" to interface "vremotens" in namespace "remote"
    And I start zebra-rs in namespace "asbr"
    And I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I start zebra-rs in namespace "remote"
    And I apply config "asbr.yaml" to namespace "asbr"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pe2.yaml" to namespace "pe2"
    And I apply config "remote.yaml" to namespace "remote"
    Then BGP session in "asbr" to "192.168.25.3" should eventually be "Established"
    And BGP session in "asbr" to "192.168.25.5" should eventually be "Established"
    And BGP session in "asbr" to "192.168.25.4" should eventually be "Established"
    And BGP session in "asbr" to "2001:db8:25::3" should eventually be "Established"
    And BGP session in "asbr" to "2001:db8:25::5" should eventually be "Established"
    And BGP session in "asbr" to "2001:db8:25::4" should eventually be "Established"

  Scenario: Each PE has the route of the other PE, reflected
    Given the test topology exists
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "pe2" should eventually contain "Originator: 192.168.25.3, Cluster list: 192.168.25.1"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "pe2" should eventually contain "Originator: 192.168.25.3, Cluster list: 192.168.25.1"
    And show command "show bgp vrf cust" in namespace "pe2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf cust ipv6" in namespace "pe2" should eventually contain "2001:db8:1::/64"
    And show command "show bgp vpnv4 10.5.0.0/24" in namespace "pe1" should eventually contain "Originator: 192.168.25.5, Cluster list: 192.168.25.1"
    And show command "show bgp vpnv6 2001:db8:5::/64" in namespace "pe1" should eventually contain "Originator: 192.168.25.5, Cluster list: 192.168.25.1"
    And show command "show bgp vrf cust" in namespace "pe1" should eventually contain "10.5.0.0/24"
    And show command "show bgp vrf cust ipv6" in namespace "pe1" should eventually contain "2001:db8:5::/64"

  # One copy for each peer: the remote AS has the one of asbr, pe2 does not.
  Scenario: The other AS has the route from the VRF of the ASBR
    Given the test topology exists
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "remote" should eventually contain "65000:101"
    And show command "show bgp vpnv4" in namespace "remote" should eventually contain "10.5.0.0/24"
    And show command "show bgp vpnv6" in namespace "remote" should eventually contain "2001:db8:5::/64"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "remote" should eventually contain "65000:101"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "remote" should not contain "65000:103"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "remote" should not contain "65000:103"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "pe2" should not contain "65000:101"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "pe2" should not contain "65000:101"

  Scenario: The PEs have the routes of the other AS from the VRF of the ASBR
    Given the test topology exists
    Then show command "show bgp vpnv4 10.2.0.0/24" in namespace "pe1" should eventually contain "65000:101"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "pe2" should eventually contain "65000:101"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "pe1" should eventually contain "65000:101"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "pe2" should eventually contain "65000:101"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "pe2" should not contain "65001:104"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "pe2" should not contain "65001:104"
    And show command "show bgp vrf cust" in namespace "pe2" should eventually contain "10.2.0.0/24"
    And show command "show bgp vrf cust ipv6" in namespace "pe2" should eventually contain "2001:db8:2::/64"

  Scenario: A route its PE withdraws goes away everywhere
    Given the test topology exists
    When I apply command "delete router bgp vrf cust afi-safi ipv4 network 10.1.0.0/24" in namespace "pe1"
    And I apply command "delete router bgp vrf cust afi-safi ipv6 network 2001:db8:1::/64" in namespace "pe1"
    Then show command "show bgp vpnv4" in namespace "asbr" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "pe2" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "remote" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vpnv6" in namespace "asbr" should eventually not contain "2001:db8:1::/64"
    And show command "show bgp vpnv6" in namespace "pe2" should eventually not contain "2001:db8:1::/64"
    And show command "show bgp vpnv6" in namespace "remote" should eventually not contain "2001:db8:1::/64"

  Scenario: A route under the RD of the ASBR goes away everywhere
    Given the test topology exists
    When I apply command "delete router bgp vrf cust afi-safi ipv4 network 10.5.0.0/24" in namespace "pe2"
    And I apply command "delete router bgp vrf cust afi-safi ipv6 network 2001:db8:5::/64" in namespace "pe2"
    Then show command "show bgp vpnv4" in namespace "asbr" should eventually not contain "10.5.0.0/24"
    And show command "show bgp vpnv4" in namespace "pe1" should eventually not contain "10.5.0.0/24"
    And show command "show bgp vpnv4" in namespace "remote" should eventually not contain "10.5.0.0/24"
    And show command "show bgp vpnv6" in namespace "asbr" should eventually not contain "2001:db8:5::/64"
    And show command "show bgp vpnv6" in namespace "pe1" should eventually not contain "2001:db8:5::/64"
    And show command "show bgp vpnv6" in namespace "remote" should eventually not contain "2001:db8:5::/64"

  Scenario: A route the other AS withdraws goes away everywhere
    Given the test topology exists
    When I apply command "delete router bgp vrf cust afi-safi ipv4 network 10.2.0.0/24" in namespace "remote"
    And I apply command "delete router bgp vrf cust afi-safi ipv6 network 2001:db8:2::/64" in namespace "remote"
    Then show command "show bgp vpnv4" in namespace "asbr" should eventually not contain "10.2.0.0/24"
    And show command "show bgp vpnv4" in namespace "pe1" should eventually not contain "10.2.0.0/24"
    And show command "show bgp vpnv4" in namespace "pe2" should eventually not contain "10.2.0.0/24"
    And show command "show bgp vpnv6" in namespace "asbr" should eventually not contain "2001:db8:2::/64"
    And show command "show bgp vpnv6" in namespace "pe1" should eventually not contain "2001:db8:2::/64"
    And show command "show bgp vpnv6" in namespace "pe2" should eventually not contain "2001:db8:2::/64"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "asbr"
    And I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I stop zebra-rs in namespace "remote"
    And I delete namespace "asbr"
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    And I delete namespace "remote"
    And I delete bridge "br0"
    Then the test environment should be clean

@serial
@bgp_vrf_hybrid_both_tables
Feature: Two Option AB ASBRs that exchange both VPN and Type-5 routes
  As an operator whose ASBRs carry a VRF as VPN and as EVPN Type-5 routes
  I want a route to go away everywhere once its origin withdraws it
  So that it does not live on by way of the other kind of route.

  Like `bgp_vrf_hybrid_rr` and `bgp_vrf_hybrid_type5`, with both kinds on
  every session. An `inter-as-hybrid` VRF makes a VPN route and a Type-5 route
  of each route it imports. One ASBR could make a Type-5 route of the other's
  VPN route, and the other a VPN route of that. So what an ASBR makes of a
  route that came from an iBGP peer goes to eBGP peers alone, in both tables.

  Test Topology:
  ```
                 AS 65000                       AS 65001

                    ┌── asbr1 (RD 65000:101) ──┐
       pe ── rr ────┤                          ├── remote
                    └── asbr2 (RD 65000:102) ──┘
   10.1.0.0/24                                    10.2.0.0/24
   2001:db8:1::/64                                2001:db8:2::/64
   RD 65000:103                                   RD 65001:104
  ```

  All are on br0, 192.168.26.0/24 and 2001:db8:26::/64, and have VRF cust
  with RT 65000:1, but for rr. rr reflects VPNv4, VPNv6 and EVPN between pe,
  asbr1 and asbr2. At the end the two ASBRs have a session with each other instead.

  Config files (in `bdd/tests/configs/bgp_vrf_hybrid_both_tables/`):
  - rr.yaml, asbr1.yaml, asbr2.yaml, pe.yaml, remote.yaml

  Scenario: Setup two ASBRs behind one route reflector
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "rr" with IP "192.168.26.9/24" on bridge "br0"
    And I create namespace "asbr1" with IP "192.168.26.1/24" on bridge "br0"
    And I create namespace "asbr2" with IP "192.168.26.2/24" on bridge "br0"
    And I create namespace "pe" with IP "192.168.26.3/24" on bridge "br0"
    And I create namespace "remote" with IP "192.168.26.4/24" on bridge "br0"
    And I add address "2001:db8:26::9/64" to interface "vrrns" in namespace "rr"
    And I add address "2001:db8:26::1/64" to interface "vasbr1ns" in namespace "asbr1"
    And I add address "2001:db8:26::2/64" to interface "vasbr2ns" in namespace "asbr2"
    And I add address "2001:db8:26::3/64" to interface "vpens" in namespace "pe"
    And I add address "2001:db8:26::4/64" to interface "vremotens" in namespace "remote"
    And I start zebra-rs in namespace "rr"
    And I start zebra-rs in namespace "asbr1"
    And I start zebra-rs in namespace "asbr2"
    And I start zebra-rs in namespace "pe"
    And I start zebra-rs in namespace "remote"
    And I apply config "rr.yaml" to namespace "rr"
    And I apply config "asbr1.yaml" to namespace "asbr1"
    And I apply config "asbr2.yaml" to namespace "asbr2"
    And I apply config "pe.yaml" to namespace "pe"
    And I apply config "remote.yaml" to namespace "remote"
    Then BGP session in "rr" to "192.168.26.1" should eventually be "Established"
    And BGP session in "rr" to "192.168.26.2" should eventually be "Established"
    And BGP session in "rr" to "192.168.26.3" should eventually be "Established"
    And BGP session in "remote" to "192.168.26.1" should eventually be "Established"
    And BGP session in "remote" to "192.168.26.2" should eventually be "Established"
    And BGP session in "rr" to "2001:db8:26::1" should eventually be "Established"
    And BGP session in "rr" to "2001:db8:26::2" should eventually be "Established"
    And BGP session in "rr" to "2001:db8:26::3" should eventually be "Established"
    And BGP session in "remote" to "2001:db8:26::1" should eventually be "Established"
    And BGP session in "remote" to "2001:db8:26::2" should eventually be "Established"

  # Each ASBR has the other's copy: without them the withdrawals below
  # would prove nothing.
  Scenario: The reflector and both ASBRs have the copies of the remote routes
    Given the test topology exists
    Then show command "show bgp vpnv4 10.2.0.0/24" in namespace "rr" should eventually contain "65000:101"
    And show command "show bgp evpn" in namespace "rr" should eventually contain "Route Distinguisher: 65000:101"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "rr" should eventually contain "65000:102"
    And show command "show bgp evpn" in namespace "rr" should eventually contain "Route Distinguisher: 65000:102"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "asbr1" should eventually contain "65000:102"
    And show command "show bgp evpn" in namespace "asbr1" should eventually contain "Route Distinguisher: 65000:102"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "asbr2" should eventually contain "65000:101"
    And show command "show bgp evpn" in namespace "asbr2" should eventually contain "Route Distinguisher: 65000:101"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "rr" should eventually contain "65000:101"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "rr" should eventually contain "65000:102"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "asbr1" should eventually contain "65000:102"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "asbr2" should eventually contain "65000:101"
    And show command "show bgp vrf cust" in namespace "pe" should eventually contain "10.2.0.0/24"
    And show command "show bgp vrf cust ipv6" in namespace "pe" should eventually contain "2001:db8:2::/64"

  # pe's own route reaches rr from pe. The ASBRs do not send theirs there.
  Scenario: The remote AS has the routes of the PE from both ASBRs
    Given the test topology exists
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "remote" should eventually contain "65000:101"
    And show command "show bgp evpn" in namespace "remote" should eventually contain "Route Distinguisher: 65000:101"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "remote" should eventually contain "65000:102"
    And show command "show bgp evpn" in namespace "remote" should eventually contain "Route Distinguisher: 65000:102"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "remote" should eventually contain "65000:101"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "remote" should eventually contain "65000:102"
    And show command "show bgp vrf cust" in namespace "remote" should eventually contain "10.1.0.0/24"
    And show command "show bgp vrf cust ipv6" in namespace "remote" should eventually contain "2001:db8:1::/64"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "rr" should contain "65000:103"
    And show command "show bgp evpn" in namespace "rr" should eventually contain "Route Distinguisher: 65000:103"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "rr" should contain "65000:103"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "rr" should not contain "65000:101"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "rr" should not contain "65000:102"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "rr" should not contain "65000:101"
    And show command "show bgp vpnv6 2001:db8:1::/64" in namespace "rr" should not contain "65000:102"

  Scenario: Routes the remote AS withdraws go away in this AS
    Given the test topology exists
    When I apply command "delete router bgp vrf cust afi-safi ipv4 network 10.2.0.0/24" in namespace "remote"
    And I apply command "delete router bgp vrf cust afi-safi ipv6 network 2001:db8:2::/64" in namespace "remote"
    Then show command "show bgp vpnv4" in namespace "asbr1" should eventually not contain "10.2.0.0/24"
    And show command "show bgp evpn" in namespace "asbr1" should eventually not contain "[10.2.0.0]"
    And show command "show bgp vpnv4" in namespace "asbr2" should eventually not contain "10.2.0.0/24"
    And show command "show bgp evpn" in namespace "asbr2" should eventually not contain "[10.2.0.0]"
    And show command "show bgp vpnv4" in namespace "rr" should eventually not contain "10.2.0.0/24"
    And show command "show bgp evpn" in namespace "rr" should eventually not contain "[10.2.0.0]"
    And show command "show bgp vpnv6" in namespace "asbr1" should eventually not contain "2001:db8:2::/64"
    And show command "show bgp evpn" in namespace "asbr1" should eventually not contain "[2001:db8:2::]"
    And show command "show bgp vpnv6" in namespace "asbr2" should eventually not contain "2001:db8:2::/64"
    And show command "show bgp evpn" in namespace "asbr2" should eventually not contain "[2001:db8:2::]"
    And show command "show bgp vpnv6" in namespace "rr" should eventually not contain "2001:db8:2::/64"
    And show command "show bgp evpn" in namespace "rr" should eventually not contain "[2001:db8:2::]"
    And show command "show bgp vrf cust" in namespace "pe" should eventually not contain "10.2.0.0/24"
    And show command "show bgp vrf cust ipv6" in namespace "pe" should eventually not contain "2001:db8:2::/64"

  # A copy at rr could only be of the PE's routes now.
  Scenario: The ASBRs do not send the routes of the PE back to the reflector
    Given the test topology exists
    Then show command "show bgp evpn" in namespace "rr" should eventually contain "Route Distinguisher: 65000:103"
    And show command "show bgp evpn" in namespace "rr" should not contain "Route Distinguisher: 65000:101"
    And show command "show bgp evpn" in namespace "rr" should not contain "Route Distinguisher: 65000:102"

  Scenario: Routes the PE withdraws go away in the remote AS
    Given the test topology exists
    When I apply command "delete router bgp vrf cust afi-safi ipv4 network 10.1.0.0/24" in namespace "pe"
    And I apply command "delete router bgp vrf cust afi-safi ipv6 network 2001:db8:1::/64" in namespace "pe"
    Then show command "show bgp vpnv4" in namespace "asbr1" should eventually not contain "10.1.0.0/24"
    And show command "show bgp evpn" in namespace "asbr1" should eventually not contain "[10.1.0.0]"
    And show command "show bgp vpnv4" in namespace "asbr2" should eventually not contain "10.1.0.0/24"
    And show command "show bgp evpn" in namespace "asbr2" should eventually not contain "[10.1.0.0]"
    And show command "show bgp vpnv4" in namespace "rr" should eventually not contain "10.1.0.0/24"
    And show command "show bgp evpn" in namespace "rr" should eventually not contain "[10.1.0.0]"
    And show command "show bgp vpnv6" in namespace "asbr1" should eventually not contain "2001:db8:1::/64"
    And show command "show bgp evpn" in namespace "asbr1" should eventually not contain "[2001:db8:1::]"
    And show command "show bgp vpnv6" in namespace "asbr2" should eventually not contain "2001:db8:1::/64"
    And show command "show bgp evpn" in namespace "asbr2" should eventually not contain "[2001:db8:1::]"
    And show command "show bgp vpnv6" in namespace "rr" should eventually not contain "2001:db8:1::/64"
    And show command "show bgp evpn" in namespace "rr" should eventually not contain "[2001:db8:1::]"
    And show command "show bgp vrf cust" in namespace "remote" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vrf cust ipv6" in namespace "remote" should eventually not contain "2001:db8:1::/64"

  # No reflector between the ASBRs, and the routes of the remote AS again.
  Scenario: The two ASBRs have a session with each other
    Given the test topology exists
    When I apply command "delete router bgp neighbor 192.168.26.9" in namespace "asbr1"
    And I apply command "set router bgp neighbor 192.168.26.2 remote-as 65000" in namespace "asbr1"
    And I apply command "set router bgp neighbor 192.168.26.2 afi-safi vpnv4 enabled true" in namespace "asbr1"
    And I apply command "set router bgp neighbor 192.168.26.2 afi-safi evpn enabled true" in namespace "asbr1"
    And I apply command "set router bgp neighbor 192.168.26.2 enabled true" in namespace "asbr1"
    And I apply command "delete router bgp neighbor 2001:db8:26::9" in namespace "asbr1"
    And I apply command "set router bgp neighbor 2001:db8:26::2 remote-as 65000" in namespace "asbr1"
    And I apply command "set router bgp neighbor 2001:db8:26::2 afi-safi vpnv6 enabled true" in namespace "asbr1"
    And I apply command "set router bgp neighbor 2001:db8:26::2 enabled true" in namespace "asbr1"
    And I apply command "delete router bgp neighbor 192.168.26.9" in namespace "asbr2"
    And I apply command "set router bgp neighbor 192.168.26.1 remote-as 65000" in namespace "asbr2"
    And I apply command "set router bgp neighbor 192.168.26.1 afi-safi vpnv4 enabled true" in namespace "asbr2"
    And I apply command "set router bgp neighbor 192.168.26.1 afi-safi evpn enabled true" in namespace "asbr2"
    And I apply command "set router bgp neighbor 192.168.26.1 enabled true" in namespace "asbr2"
    And I apply command "delete router bgp neighbor 2001:db8:26::9" in namespace "asbr2"
    And I apply command "set router bgp neighbor 2001:db8:26::1 remote-as 65000" in namespace "asbr2"
    And I apply command "set router bgp neighbor 2001:db8:26::1 afi-safi vpnv6 enabled true" in namespace "asbr2"
    And I apply command "set router bgp neighbor 2001:db8:26::1 enabled true" in namespace "asbr2"
    And I apply command "set router bgp vrf cust afi-safi ipv4 network 10.2.0.0/24" in namespace "remote"
    And I apply command "set router bgp vrf cust afi-safi ipv6 network 2001:db8:2::/64" in namespace "remote"
    Then BGP session in "asbr1" to "192.168.26.2" should eventually be "Established"
    And BGP session in "asbr1" to "2001:db8:26::2" should eventually be "Established"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "asbr1" should eventually contain "65000:102"
    And show command "show bgp evpn" in namespace "asbr1" should eventually contain "Route Distinguisher: 65000:102"
    And show command "show bgp vpnv4 10.2.0.0/24" in namespace "asbr2" should eventually contain "65000:101"
    And show command "show bgp evpn" in namespace "asbr2" should eventually contain "Route Distinguisher: 65000:101"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "asbr1" should eventually contain "65000:102"
    And show command "show bgp vpnv6 2001:db8:2::/64" in namespace "asbr2" should eventually contain "65000:101"

  Scenario: Routes the remote AS withdraws go away from both ASBRs
    Given the test topology exists
    When I apply command "delete router bgp vrf cust afi-safi ipv4 network 10.2.0.0/24" in namespace "remote"
    And I apply command "delete router bgp vrf cust afi-safi ipv6 network 2001:db8:2::/64" in namespace "remote"
    Then show command "show bgp vpnv4" in namespace "asbr1" should eventually not contain "10.2.0.0/24"
    And show command "show bgp evpn" in namespace "asbr1" should eventually not contain "[10.2.0.0]"
    And show command "show bgp vpnv4" in namespace "asbr2" should eventually not contain "10.2.0.0/24"
    And show command "show bgp evpn" in namespace "asbr2" should eventually not contain "[10.2.0.0]"
    And show command "show bgp vpnv6" in namespace "asbr1" should eventually not contain "2001:db8:2::/64"
    And show command "show bgp evpn" in namespace "asbr1" should eventually not contain "[2001:db8:2::]"
    And show command "show bgp vpnv6" in namespace "asbr2" should eventually not contain "2001:db8:2::/64"
    And show command "show bgp evpn" in namespace "asbr2" should eventually not contain "[2001:db8:2::]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "rr"
    And I stop zebra-rs in namespace "asbr1"
    And I stop zebra-rs in namespace "asbr2"
    And I stop zebra-rs in namespace "pe"
    And I stop zebra-rs in namespace "remote"
    And I delete namespace "rr"
    And I delete namespace "asbr1"
    And I delete namespace "asbr2"
    And I delete namespace "pe"
    And I delete namespace "remote"
    And I delete bridge "br0"
    Then the test environment should be clean

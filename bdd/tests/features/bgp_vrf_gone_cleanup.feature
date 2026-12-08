@serial
@bgp_vrf_gone_cleanup
Feature: A BGP instance without its VRF holds nothing

  A BGP instance of a VRF (`router bgp vrf <name>`) holds, for the VRF,
  a label and the label's decapsulation into the VRF's table, or an
  End.DT46 SID where the VRF is in SRv6 mode, and it exports the VRF's
  routes to the other PEs with that label or SID. All of it is the
  VRF's: a packet a remote PE sends on the label or the SID is delivered
  into the VRF's table. It also has a BFD session with a neighbor that
  is configured with one. While the VRF does not exist the instance
  stays configured and holds none of it. Nothing is exported, no label
  is bound and no SID is installed, so no remote PE sends what would
  have nowhere to go, and no BFD session runs with a neighbor the
  instance has no BGP session with. When the VRF is deleted what the
  instance held is taken back, and when the VRF is created it is given
  anew.

  Topology: z1 is the router under test, z2 a remote PE, both on bridge
  br0 with a VPNv4 iBGP session between them. ce1 is the CE of z1's
  vrf-blue, with BFD.

      z1 (AS 65001) 192.168.0.1 ------ br0 ------ 192.168.0.2 z2 (AS 65001)
      vrf-blue: MPLS mode, network 10.1.0.0/24      vrf-blue: imports 65001:100
      vrf-red:  SRv6 mode, network 10.2.0.0/24

      ce1 (AS 65009) 10.9.0.2 z1 -------- ce1 10.9.0.1 z1 (vrf-blue)

  Config files:
  - z1-novrf.yaml: the BGP instances of vrf-blue and vrf-red, each with its network, and neither VRF; the link to ce1 in the default table.
  - z1-novrf-rd.yaml: the same, with other route distinguishers for both instances.
  - z1.yaml: both VRFs created, the link to ce1 in vrf-blue.
  - z2.yaml: the VPNv4 session to z1, and vrf-blue importing z1's.
  - ce1.yaml: the session to z1, with BFD.

  Scenario: Setup a PE whose BGP instances name VRFs that do not exist
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "ce1"
    And I connect namespace "ce1" interface "z1" to namespace "z1" interface "ce1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "ce1"
    And I apply config "z1-novrf.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "ce1.yaml" to namespace "ce1"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z2" to "192.168.0.1" should eventually be "Established"
    And show command "show bgp vrf" in namespace "z1" should eventually contain "vrf-blue"
    And show command "show bgp vrf" in namespace "z1" should contain "vrf-red"
    # ce1 reaches z1 over the link, which is in the default table, and
    # has asked for its BFD session.
    And ping from "ce1" to "10.9.0.1" should eventually succeed
    And show command "show bfd peers" in namespace "ce1" should eventually contain "peer 10.9.0.1"

  Scenario: Without its VRF an instance exports nothing and holds no label and no SID
    Given the test topology exists
    # The instances originated their networks when they were configured,
    # and the session to z2 is up.
    When I wait 5 seconds
    Then show command "show bgp vpnv4" in namespace "z1" should not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z1" should not contain "10.2.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should not contain "10.2.0.0/24"
    And show command "show mpls ilm" in namespace "z1" should not contain "VPN Decap"
    And show command "show segment-routing srv6 sid" in namespace "z1" should not contain "End.DT46"
    # Nor a BFD session with its neighbor, which the link reaches.
    And show command "show bfd peers" in namespace "z1" should not contain "peer 10.9.0.2"

  Scenario: The VRFs are created, and the instances are given what they hold
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then show command "show bgp vpnv4" in namespace "z1" should eventually contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z1" should eventually contain "10.2.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "10.2.0.0/24"
    And show command "show mpls ilm" in namespace "z1" should eventually contain "VPN Decap"
    And show command "show segment-routing srv6 sid" in namespace "z1" should eventually contain "End.DT46"
    And command "ip -6 route show table all" in namespace "z1" should eventually contain "End.DT46"
    And BGP session in "ce1" to "10.9.0.1" should eventually be "Established"
    And bfd session in namespace "z1" on interface "ce1" should be up
    And show command "show bfd peers" in namespace "z1" should contain "peer 10.9.0.2"

  Scenario: The VRFs are deleted, and the routes the instances exported are withdrawn
    Given the test topology exists
    When I apply config "z1-novrf.yaml" to namespace "z1"
    Then show command "show bgp vpnv4" in namespace "z1" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z1" should eventually not contain "10.2.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should eventually not contain "10.2.0.0/24"
    # The instances are still configured, and answer.
    And show command "show bgp vrf" in namespace "z1" should contain "vrf-blue"
    And show command "show bgp vrf" in namespace "z1" should contain "vrf-red"

  Scenario: The label of the deleted MPLS-mode VRF is decapsulated no more
    Given the test topology exists
    Then show command "show mpls ilm" in namespace "z1" should eventually not contain "VPN Decap"

  Scenario: The SID of the deleted SRv6-mode VRF is withdrawn, from the kernel too
    Given the test topology exists
    Then command "ip -6 route show table all" in namespace "z1" should eventually not contain "End.DT46"
    And show command "show segment-routing srv6 sid" in namespace "z1" should eventually not contain "End.DT46"

  Scenario: The BFD session with the neighbor of the deleted VRF is given back
    Given the test topology exists
    # The link is in the default table again, and ce1 reaches z1 over it.
    Then ping from "ce1" to "10.9.0.1" should eventually succeed
    And show command "show bfd peers" in namespace "z1" should eventually not contain "peer 10.9.0.2"
    When I wait 5 seconds
    Then show command "show bfd peers" in namespace "z1" should not contain "peer 10.9.0.2"

  Scenario: A change of the instances while their VRFs are away gives them nothing
    Given the test topology exists
    # Other route distinguishers: the instances' tasks are started anew.
    When I apply config "z1-novrf-rd.yaml" to namespace "z1"
    And I wait 5 seconds
    Then show command "show bgp vpnv4" in namespace "z1" should not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z1" should not contain "10.2.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should not contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should not contain "10.2.0.0/24"
    And show command "show mpls ilm" in namespace "z1" should not contain "VPN Decap"
    And show command "show segment-routing srv6 sid" in namespace "z1" should not contain "End.DT46"
    And show command "show bfd peers" in namespace "z1" should not contain "peer 10.9.0.2"
    And BGP session in "z1" to "192.168.0.2" should eventually be "Established"

  Scenario: The VRFs are back, and the instances hold it all again
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then show command "show bgp vpnv4" in namespace "z1" should eventually contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z1" should eventually contain "10.2.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "10.1.0.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "10.2.0.0/24"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "z2" should eventually contain "Route Distinguisher: 65001:100"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "rt:65001:100"
    And show command "show mpls ilm" in namespace "z1" should eventually contain "VPN Decap"
    And show command "show segment-routing srv6 sid" in namespace "z1" should eventually contain "End.DT46"
    And command "ip -6 route show table all" in namespace "z1" should eventually contain "End.DT46"
    And BGP session in "ce1" to "10.9.0.1" should eventually be "Established"
    And bfd session in namespace "z1" on interface "ce1" should be up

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

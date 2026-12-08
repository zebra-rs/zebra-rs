@serial
@bgp_vrf_absent
Feature: A BGP instance without its VRF runs no session

  A BGP instance of a VRF (`router bgp vrf <name>`) runs its sessions
  inside the VRF. While the VRF does not exist the instance stays
  configured and runs none: its neighbors are neither dialed nor taken,
  even where a link in the default table reaches them. Left to itself it
  would dial them through the default table, and take the connections
  they open there. When the VRF is created the instance runs in it.
  That holds however the instance's task was started: at the daemon's
  start, for a change of the instance while the VRF is away, and for a
  change in the commit that deletes the VRF.

  Topology: pe1 is the router under test, ce1 its neighbor over IPv4
  and over IPv6.

      ce1 (AS 65001) pe1 ---------------- ce1 pe1 (AS 65000)
      10.1.0.2, 2001:db8:1::2             10.1.0.1, 2001:db8:1::1

  Config files:
  - pe1_no_vrf.yaml: no VRF cust; the link in the default table; the BGP instance of VRF cust with ce1 as neighbor twice.
  - pe1_no_vrf_rd.yaml: the same, with another route distinguisher for the instance.
  - pe1.yaml: VRF cust created, with the link in it.
  - ce1.yaml: the two sessions to pe1, and the loopback addresses advertised over them.

  Scenario: Setup a PE whose BGP instance names a VRF that does not exist
    Given a clean test environment
    When I create namespace "ce1"
    And I create namespace "pe1"
    And I connect namespace "ce1" interface "pe1" to namespace "pe1" interface "ce1"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "pe1"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "pe1_no_vrf.yaml" to namespace "pe1"
    # The link carries traffic, in the default table, and the instance
    # is there with its neighbors.
    Then ping from "ce1" to "10.1.0.1" should eventually succeed
    And show command "show bgp vrf cust summary" in namespace "pe1" should eventually contain "10.1.0.2"
    And command "ip -br link show" in namespace "pe1" should eventually not contain "cust"

  Scenario: Without its VRF the instance runs no session
    Given the test topology exists
    # ce1 dials every 3 s on each session, over a link that reaches pe1.
    When I wait 20 seconds
    Then show command "show bgp summary" in namespace "ce1" should contain "10.1.0.1"
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should not contain "Established"
    And show command "show bgp neighbor 2001:db8:1::1" in namespace "ce1" should not contain "Established"
    And show command "show bgp vrf cust summary" in namespace "pe1" should contain "Idle (NoVrf)"
    And show command "show bgp vrf cust summary" in namespace "pe1" should not contain "Established"

  Scenario: A change of the instance while its VRF is away starts no session
    Given the test topology exists
    # Another route distinguisher: the instance's task is started anew.
    When I apply config "pe1_no_vrf_rd.yaml" to namespace "pe1"
    And I wait 15 seconds
    Then show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should not contain "Established"
    And show command "show bgp neighbor 2001:db8:1::1" in namespace "ce1" should not contain "Established"
    And show command "show bgp vrf cust summary" in namespace "pe1" should contain "Idle (NoVrf)"

  Scenario: The VRF is created, and the instance runs in it
    Given the test topology exists
    When I apply config "pe1.yaml" to namespace "pe1"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And BGP session in "ce1" to "2001:db8:1::1" should eventually be "Established"
    And show command "show bgp vrf cust summary" in namespace "pe1" should not contain "NoVrf"
    And command "ip route show vrf cust" in namespace "pe1" should eventually contain "via 10.1.0.2 dev ce1 proto bgp"
    And command "ip -6 route show vrf cust" in namespace "pe1" should eventually contain "via 2001:db8:1::2 dev ce1 proto bgp"

  Scenario: The VRF is deleted and the instance changed in one commit
    Given the test topology exists
    # The VRF goes, and the instance's task is started anew for its
    # route distinguisher, while the VRF's device is on its way out.
    When I apply config "pe1_no_vrf_rd.yaml" to namespace "pe1"
    Then command "ip -br link show" in namespace "pe1" should eventually not contain "cust"
    And ping from "ce1" to "10.1.0.1" should eventually succeed
    When I wait 20 seconds
    Then show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should not contain "Established"
    And show command "show bgp neighbor 2001:db8:1::1" in namespace "ce1" should not contain "Established"
    And show command "show bgp vrf cust summary" in namespace "pe1" should contain "Idle (NoVrf)"
    And show command "show bgp vrf cust summary" in namespace "pe1" should not contain "Established"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "pe1"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    Then the test environment should be clean

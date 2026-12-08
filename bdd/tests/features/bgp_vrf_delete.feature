@serial
@bgp_vrf_delete
Feature: A deleted VRF closes the sessions of its BGP instance

  A BGP instance in a VRF (`router bgp vrf <name>`) reaches its
  neighbors through the VRF's device. When the VRF is deleted the router
  closes the instance's sessions first, while the VRF is still whole:
  a neighbor sees its connection closed at once. Without that it holds
  the session until its next keepalive is answered with a reset, and
  the router goes on showing it. While the VRF is away the instance's
  neighbors are neither dialed nor taken back, even though the link,
  now in the default table, still reaches them. When the VRF is back
  the instance runs in it again.

  Topology: pe1 is the router under test, ce1 its neighbor over IPv4
  and over IPv6.

      ce1 (AS 65001) pe1 ---------------- ce1 pe1 (AS 65000, vrf cust)
      10.1.0.2, 2001:db8:1::2             10.1.0.1, 2001:db8:1::1

  Config files:
  - pe1.yaml: VRF cust with the link in it, and the VRF's BGP instance with ce1 as neighbor twice.
  - pe1_no_vrf.yaml: the VRF deleted and the link out of it; the VRF's BGP instance still configured.
  - ce1.yaml: the two sessions to pe1, and the loopback addresses advertised over them.

  Scenario: Setup a PE with a BGP instance in a VRF
    Given a clean test environment
    When I create namespace "ce1"
    And I create namespace "pe1"
    And I connect namespace "ce1" interface "pe1" to namespace "pe1" interface "ce1"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "pe1"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "pe1.yaml" to namespace "pe1"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And BGP session in "ce1" to "2001:db8:1::1" should eventually be "Established"
    And command "ip route show vrf cust" in namespace "pe1" should eventually contain "via 10.1.0.2 dev ce1 proto bgp"
    And command "ip -6 route show vrf cust" in namespace "pe1" should eventually contain "via 2001:db8:1::2 dev ce1 proto bgp"
    # No session has ended yet, on either side.
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should not contain "Last reset"
    And show command "show bgp neighbor 2001:db8:1::1" in namespace "ce1" should not contain "Last reset"
    And show command "show bgp vrf cust neighbor" in namespace "pe1" should not contain "Last reset"

  Scenario: The VRF is deleted, and its neighbors see their sessions closed at once
    Given the test topology exists
    When I apply config "pe1_no_vrf.yaml" to namespace "pe1"
    # ce1's keepalives go every 60 s and its hold time is 180 s. Left
    # to itself it learns of the end at its first keepalive, a minute
    # after the session came up: within 5 s it can only have learned of
    # it from pe1 closing the connections.
    Then show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should contain "due to TCP connection failed" within 5 seconds
    And show command "show bgp neighbor 2001:db8:1::1" in namespace "ce1" should contain "due to TCP connection failed" within 5 seconds
    # pe1 says why, and holds the neighbors down.
    And show command "show bgp vrf cust neighbor" in namespace "pe1" should contain "due to VRF deleted"
    And show command "show bgp vrf cust summary" in namespace "pe1" should contain "Idle (NoVrf)"
    And command "ip -br link show" in namespace "pe1" should eventually not contain "cust"

  Scenario: While the VRF is away its neighbors are not taken back
    Given the test topology exists
    # The link is in the default table now and ce1 reaches pe1 over it:
    # it dials every 3 s, and the global listener hands the connection
    # to the VRF's instance, which drops it.
    Then ping from "ce1" to "10.1.0.1" should eventually succeed
    When I wait 20 seconds
    # ce1 has dialed half a dozen times by now, on each session.
    Then show command "show bgp summary" in namespace "ce1" should contain "10.1.0.1"
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should not contain "Established"
    And show command "show bgp neighbor 2001:db8:1::1" in namespace "ce1" should not contain "Established"
    And show command "show bgp vrf cust summary" in namespace "pe1" should contain "Idle (NoVrf)"

  Scenario: The VRF is back, and the sessions with it
    Given the test topology exists
    When I apply config "pe1.yaml" to namespace "pe1"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And BGP session in "ce1" to "2001:db8:1::1" should eventually be "Established"
    And show command "show bgp vrf cust summary" in namespace "pe1" should not contain "NoVrf"
    And command "ip route show vrf cust" in namespace "pe1" should eventually contain "via 10.1.0.2 dev ce1 proto bgp"
    And command "ip -6 route show vrf cust" in namespace "pe1" should eventually contain "via 2001:db8:1::2 dev ce1 proto bgp"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "pe1"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    Then the test environment should be clean

@serial
@bgp_evpn_default_encapsulation
Feature: `default-encapsulation vxlan` reads an EVPN route that names no encapsulation
  As a network operator
  I want to say that a neighbor is a VXLAN one
  So that its routes work when they arrive without the Encapsulation
  extended community.

  Without the community an EVPN route is an MPLS one (RFC 8365 section
  5.1.3), and its 3-octet field a label in the high 20 bits: VNI 10001 reads
  as label 625, and the low 4 bits are lost. With the setting z1 adds the
  VXLAN community (ET:8) as it receives the route.

  Test Topology, all iBGP (AS 65000) on bridge br0:
  ```
  ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
  │ h1  .31.2    │     │ z1  .31.1    │     │ z2  .31.3    │
  │ scripted,    │────▶│ route        │────▶│ zebra-rs     │
  │ IMET 10001   │     │ reflector    │     │ client       │
  └──────────────┘     └──────────────┘     └──────────────┘
  ```

  Scenario: Without the setting the route is read as MPLS
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.31.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.31.3/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.31.2/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "192.168.31.3" should eventually be "Established"
    When I spawn "timeout 300 python3 tests/scripts/bgp_evpn_type5_send.py --imet 10001 192.168.31.1 65000 192.168.31.2 192.168.31.2" in namespace "h1"
    Then show command "show bgp evpn" in namespace "z1" should eventually contain "endpoint:192.168.31.2 label:625"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "endpoint:192.168.31.2 label:625"
    And show command "show bgp evpn" in namespace "z2" should not contain "ET:8"

  # The change resets the session and h1's script ends with it, so the script
  # is started again.
  Scenario: With the setting the VNI is read whole and the community is added
    Given the test topology exists
    When I apply config "z1-vxlan.yaml" to namespace "z1"
    Then show command "show bgp evpn" in namespace "z1" should eventually not contain "192.168.31.2"
    When I spawn "timeout 300 python3 tests/scripts/bgp_evpn_type5_send.py --imet 10001 192.168.31.1 65000 192.168.31.2 192.168.31.2" in namespace "h1"
    Then show command "show bgp evpn" in namespace "z1" should eventually contain "endpoint:192.168.31.2 vni:10001"
    And show command "show bgp evpn" in namespace "z1" should contain "RT:65000:100 ET:8"
    And show command "show bgp neighbor 192.168.31.2" in namespace "z1" should contain "L2VPN EVPN default-encapsulation: vxlan"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "endpoint:192.168.31.2 vni:10001"
    And show command "show bgp evpn" in namespace "z2" should contain "RT:65000:100 ET:8"

  Scenario: Taking the setting off reads the route as MPLS again
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then show command "show bgp evpn" in namespace "z1" should eventually not contain "192.168.31.2"
    When I spawn "timeout 300 python3 tests/scripts/bgp_evpn_type5_send.py --imet 10001 192.168.31.1 65000 192.168.31.2 192.168.31.2" in namespace "h1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "endpoint:192.168.31.2 label:625"
    And show command "show bgp evpn" in namespace "z2" should not contain "ET:8"

  Scenario: A dynamic neighbor takes the setting from its neighbor-group
    Given the test topology exists
    When I apply config "z1-group.yaml" to namespace "z1"
    Then show command "show bgp evpn" in namespace "z1" should eventually not contain "192.168.31.2"
    When I spawn "timeout 300 python3 tests/scripts/bgp_evpn_type5_send.py --imet 10001 192.168.31.1 65000 192.168.31.2 192.168.31.2" in namespace "h1"
    Then show command "show bgp evpn" in namespace "z1" should eventually contain "endpoint:192.168.31.2 vni:10001"
    And show command "show bgp neighbor 192.168.31.2" in namespace "z1" should contain "L2VPN EVPN default-encapsulation: vxlan"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "endpoint:192.168.31.2 vni:10001"
    And show command "show bgp evpn" in namespace "z2" should contain "RT:65000:100 ET:8"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

@serial
@bgp_evpn_set_ext_community
Feature: `set ext-community` keeps what an EVPN route needs to be read
  As a network operator
  I want a policy that replaces the extended communities of an EVPN route
  to replace the route targets and leave the Encapsulation and EVPN
  communities, so the PE behind the policy still installs the route.

  The Encapsulation community says whether the 3-octet service field is a
  VNI or an MPLS label (RFC 8365 section 5.1.3). An ext-community-set holds
  only `rt:` and `soo:` values, so a policy that removed it could not put it
  back: z3 took z1's VNI for a label and its E-Line stayed down.

  Test Topology, all iBGP (AS 65001) on bridge br0:
  ```
  ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
  │ z1  .0.1     │ EVPN│ z2  .0.2     │ EVPN│ z3  .0.3     │
  │ eline1       │◀───▶│ route        │◀───▶│ eline1       │
  │ VNI 10001    │     │ reflector    │     │ VNI 10002    │
  └──────────────┘     └──────────────┘     └──────────────┘
  ```
  SET-RT replaces the extended communities with rt:65001:100 and
  soo:65001:7. The site of origin, 0x0003fde900000007, shows that the policy
  ran.

  Scenario: Setup topology and the E-Line comes up through the reflector
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.0.3/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z1-1.yaml" to namespace "z1"
    And I apply config "z2-1.yaml" to namespace "z2"
    And I apply config "z3-1.yaml" to namespace "z3"
    Then BGP session in "z2" to "192.168.0.1" should eventually be "Established"
    And BGP session in "z2" to "192.168.0.3" should eventually be "Established"
    And show command "show bgp evpn vpws" in namespace "z3" should eventually contain "Remote VTEP: 192.168.0.1 (VNI 10001)"
    And show command "show bgp evpn" in namespace "z3" should not contain "0x0003fde900000007"

  Scenario: The reflector replaces the communities outbound
    Given the test topology exists
    When I apply config "z2-out.yaml" to namespace "z2"
    Then show command "show bgp evpn" in namespace "z3" should eventually contain "RT:65001:100 0x0003fde900000007 ET:8 l2-attr"
    And show command "show bgp evpn vpws" in namespace "z3" should eventually contain "Remote VTEP: 192.168.0.1 (VNI 10001)"
    And show command "show bgp evpn vpws" in namespace "z3" should contain "State: up"

  Scenario: The reflector's policy goes away
    Given the test topology exists
    When I apply config "z2-1.yaml" to namespace "z2"
    Then show command "show bgp evpn" in namespace "z3" should eventually not contain "0x0003fde900000007"
    And show command "show bgp evpn vpws" in namespace "z3" should eventually contain "Remote VTEP: 192.168.0.1 (VNI 10001)"

  Scenario: The PE replaces the communities inbound
    Given the test topology exists
    When I apply config "z3-in.yaml" to namespace "z3"
    Then show command "show bgp evpn" in namespace "z3" should eventually contain "RT:65001:100 0x0003fde900000007 ET:8 l2-attr"
    And show command "show bgp evpn vpws" in namespace "z3" should eventually contain "Remote VTEP: 192.168.0.1 (VNI 10001)"
    And show command "show bgp evpn vpws" in namespace "z3" should contain "State: up"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete bridge "br0"
    Then the test environment should be clean

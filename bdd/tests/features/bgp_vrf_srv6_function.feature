@serial
@bgp_vrf_srv6_function
Feature: The End.DT46 SID of a VRF has a configured function
  As an operator of two PEs that serve the same VRFs
  I want to say which SRv6 function a VRF has, so that both PEs give it the
  same SID under the locator they share, and a packet on its way to that SID
  can be delivered by either (an anycast pair).

  Without the setting the function is the first free one, which depends on
  the other VRFs of the PE and the order they were configured in. Here gw1
  has a VRF blue beside red, and gw2 has not.

  Test Topology:
  ```
            ┌──── gw1 ────┐
            │  AS 65000   │      AS 65020
   ce ──────┤             ├───── pe ──── h2
            │  AS 65000   │      vrf red  10.2.0.2
   10.1.0.1 └──── gw2 ────┘               db8:2::2
   db8:1::1    vrf red, function 4011
               locator fcbb:bbbb:1::/48 on both
  ```

  4011 is 0xfab, so the SID of red is fcbb:bbbb:1:fab:: on both.

  Config files (in `bdd/tests/configs/bgp_vrf_srv6_function/`):
  - gw1.yaml, gw2.yaml, pe.yaml

  Scenario: Setup two gateways with one locator and a remote PE
    Given a clean test environment
    When I create namespace "ce"
    And I create namespace "gw1"
    And I create namespace "gw2"
    And I create namespace "pe"
    And I create namespace "h2"
    And I connect namespace "ce" interface "gw1" to namespace "gw1" interface "ce"
    And I connect namespace "ce" interface "gw2" to namespace "gw2" interface "ce"
    And I connect namespace "gw1" interface "pe" to namespace "pe" interface "gw1"
    And I connect namespace "gw2" interface "pe" to namespace "pe" interface "gw2"
    And I connect namespace "h2" interface "pe" to namespace "pe" interface "host"
    And I add address "10.1.1.2/24" to interface "gw1" in namespace "ce"
    And I add address "2001:db8:1:1::2/64" to interface "gw1" in namespace "ce"
    And I add address "10.1.2.2/24" to interface "gw2" in namespace "ce"
    And I add address "2001:db8:1:2::2/64" to interface "gw2" in namespace "ce"
    And I create dummy interface "net" with address "10.1.0.1/24" in namespace "ce"
    And I add address "2001:db8:1::1/64" to interface "net" in namespace "ce"
    And I add address "10.2.0.2/24" to interface "pe" in namespace "h2"
    And I add address "2001:db8:2::2/64" to interface "pe" in namespace "h2"
    # The way back is through gw2 all the time: what moves is the way there.
    And I add route "10.2.0.0/24" via "10.1.2.1" in namespace "ce"
    And I add route "2001:db8:2::/64" via "2001:db8:1:2::1" in namespace "ce"
    And I add route "0.0.0.0/0" via "10.2.0.1" in namespace "h2"
    And I add route "::/0" via "2001:db8:2::1" in namespace "h2"
    And I start zebra-rs in namespace "gw1"
    And I start zebra-rs in namespace "gw2"
    And I start zebra-rs in namespace "pe"
    And I apply config "gw1.yaml" to namespace "gw1"
    And I apply config "gw2.yaml" to namespace "gw2"
    And I apply config "pe.yaml" to namespace "pe"
    Then BGP session in "pe" to "2001:db8:13::1" should eventually be "Established"
    And BGP session in "pe" to "2001:db8:23::1" should eventually be "Established"

  Scenario: Both gateways give the VRF the same SID
    Given the test topology exists
    Then show command "show bgp vrf red" in namespace "gw1" should eventually contain "10.1.0.0/24"
    And show command "show segment-routing srv6 sid" in namespace "gw1" should eventually contain "fcbb:bbbb:1:fab::"
    And show command "show segment-routing srv6 sid" in namespace "gw1" should eventually contain "explicit"
    And show command "show segment-routing srv6 sid" in namespace "gw2" should eventually contain "fcbb:bbbb:1:fab::"
    # gw1's blue has the first function there is to allocate.
    And show command "show segment-routing srv6 sid" in namespace "gw1" should eventually contain "fcbb:bbbb:1:40::"
    And command "ip -6 route show fcbb:bbbb:1:fab::" in namespace "gw1" should eventually contain "End.DT46"
    And command "ip -6 route show fcbb:bbbb:1:fab::" in namespace "gw2" should eventually contain "End.DT46"

  Scenario: The remote PE has one SID from both
    Given the test topology exists
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "pe" should eventually contain "65000:11"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "pe" should eventually contain "65000:12"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "pe" should contain "Remote SID: fcbb:bbbb:1:fab:: (End.DT46, transposed)"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "pe" should not contain "fcbb:bbbb:1:40::"
    And show command "show bgp vpnv4 10.1.0.0/24" in namespace "pe" should not contain "fcbb:bbbb:1:41::"
    And command "ip route show vrf red 10.1.0.0/24" in namespace "pe" should eventually contain "fcbb:bbbb:1:fab::"
    And command "ip -6 route show vrf red 2001:db8:1::/64" in namespace "pe" should eventually contain "fcbb:bbbb:1:fab::"
    And ping from "h2" to "10.1.0.1" should eventually succeed
    And ping from "h2" to "2001:db8:1::1" should eventually succeed

  Scenario: Without gw1 the same SID leads through gw2
    Given the test topology exists
    When I make namespace "pe" interface "gw1" down
    Then BGP session in "pe" to "2001:db8:13::1" should eventually not be "Established"
    And command "ip route show vrf red 10.1.0.0/24" in namespace "pe" should eventually contain "dev gw2"
    And command "ip route show vrf red 10.1.0.0/24" in namespace "pe" should eventually contain "fcbb:bbbb:1:fab::"
    And ping from "h2" to "10.1.0.1" should eventually succeed
    And ping from "h2" to "2001:db8:1::1" should eventually succeed

  Scenario: Without gw2 it leads through gw1
    Given the test topology exists
    When I make namespace "pe" interface "gw1" up
    Then BGP session in "pe" to "2001:db8:13::1" should eventually be "Established"
    When I make namespace "pe" interface "gw2" down
    Then BGP session in "pe" to "2001:db8:23::1" should eventually not be "Established"
    And command "ip route show vrf red 10.1.0.0/24" in namespace "pe" should eventually contain "dev gw1"
    And command "ip route show vrf red 10.1.0.0/24" in namespace "pe" should eventually contain "fcbb:bbbb:1:fab::"

  Scenario: A VRF is given the function another was allocated
    Given the test topology exists
    When I apply command "set router bgp vrf red segment-routing srv6 function 64" in namespace "gw1"
    # blue makes room at once. Traffic for its old SID can still come in, so
    # red does not get the function yet, and keeps the SID it has.
    Then show command "show segment-routing srv6 sid" in namespace "gw1" should eventually contain "fcbb:bbbb:1:41::"
    And command "ip -6 route show" in namespace "gw1" should eventually not contain "fcbb:bbbb:1:40::"
    And command "ip -6 route show fcbb:bbbb:1:fab::" in namespace "gw1" should eventually contain "End.DT46"
    When I wait 60 seconds
    Then command "ip -6 route show" in namespace "gw1" should eventually not contain "fcbb:bbbb:1:40::"
    # The hold is 120 seconds.
    When I wait 62 seconds
    Then show command "show bgp vpnv4 10.1.0.0/24" in namespace "pe" should eventually contain "Remote SID: fcbb:bbbb:1:40:: (End.DT46, transposed)"
    And command "ip route show vrf red 10.1.0.0/24" in namespace "pe" should eventually contain "fcbb:bbbb:1:40::"
    And command "ip -6 route show vrf red 2001:db8:1::/64" in namespace "pe" should eventually contain "fcbb:bbbb:1:40::"
    # The SID red had is gone.
    And show command "show segment-routing srv6 sid" in namespace "gw1" should eventually contain "fcbb:bbbb:1:41::"
    And command "ip -6 route show" in namespace "gw1" should eventually not contain "fcbb:bbbb:1:fab::"

  Scenario: Two VRFs cannot have one function
    Given the test topology exists
    Then applying command "set router bgp vrf blue segment-routing srv6 function 64" in namespace "gw1" should be rejected with "function 64 is set for the VRFs blue, red"

  Scenario: Without the setting the VRF is allocated a function
    Given the test topology exists
    When I apply command "delete router bgp vrf red segment-routing srv6 function" in namespace "gw1"
    Then show command "show segment-routing srv6 sid" in namespace "gw1" should eventually not contain "explicit"
    And command "ip route show vrf red 10.1.0.0/24" in namespace "pe" should eventually contain "fcbb:bbbb:1:40::"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "gw1"
    And I stop zebra-rs in namespace "gw2"
    And I stop zebra-rs in namespace "pe"
    And I delete namespace "ce"
    And I delete namespace "gw1"
    And I delete namespace "gw2"
    And I delete namespace "pe"
    And I delete namespace "h2"
    Then the test environment should be clean

@bgp_srv6_vpn_transposition
Feature: SRv6 L3VPN SID transposition (RFC 9252 §4)
  As a network operator
  I want zebra-rs to send its SRv6 VPN service SIDs transposed, as FRR and
  the vendor stacks do, and to put a transposed SID back together
  So that an SRv6 L3VPN works between zebra-rs and those PEs

  Two PEs (z1, z2) run IS-IS L2 SRv6 and iBGP VPNv4 / VPNv6, each with a
  dual-stack End.DT46 VRF vrf-cust (the mirror_sid_vpnsrv6_base topology).
  With `segment-routing srv6 transposition` at its default (on), a PE
  sends its End.DT46 SID's 16-bit Function in the VPN label (Function
  0x40 → label 1024) and only the locator in the SID; the receiver must
  rebuild the whole SID before it encapsulates toward it. Turned off, the
  SID goes whole with an Implicit NULL label (3).

  ```
   ceB ── z2 ════ z1 ── ceA   (v4 10.x + v6 2001:db8:x in vrf-cust)
        (vrf)  IS-IS  (vrf)
               SRv6
  ```

  Scenario: Build topology and confirm IS-IS + BGP VPNv4/VPNv6
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I create namespace "ceA"
    And I create namespace "ceB"
    And I connect namespace "z1" interface "z1-z2" to namespace "z2" interface "z2-z1"
    And I connect namespace "z1" interface "ce1" to namespace "ceA" interface "eth0"
    And I connect namespace "z2" interface "ce2" to namespace "ceB" interface "eth0"
    And I add address "10.1.1.2/24" to interface "eth0" in namespace "ceA"
    And I add address "2001:db8:a::2/64" to interface "eth0" in namespace "ceA"
    And I add address "10.2.2.2/24" to interface "eth0" in namespace "ceB"
    And I add address "2001:db8:b::2/64" to interface "eth0" in namespace "ceB"
    And I add route "0.0.0.0/0" via "10.1.1.1" in namespace "ceA"
    And I add route "::/0" via "2001:db8:a::1" in namespace "ceA"
    And I add route "0.0.0.0/0" via "10.2.2.1" in namespace "ceB"
    And I add route "::/0" via "2001:db8:b::1" in namespace "ceB"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "2001:db8::2" should eventually be "Established"
    And BGP session in "z2" to "2001:db8::1" should eventually be "Established"

  Scenario: By default the SID goes transposed and the receiver rebuilds it
    Given the test topology exists
    # z1's own row: the Function travels in the label.
    Then show command "show bgp vpnv6 2001:db8:a::/64" in namespace "z1" should eventually contain "Local SID: fcbb:bbbb:1:40:: (End.DT46, transposed)"
    And show command "show bgp vpnv6 2001:db8:a::/64" in namespace "z1" should contain "Label: 1024"
    # z2 received the locator alone in the SID and the Function in the label.
    And show command "show bgp vpnv6 2001:db8:a::/64" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:40:: (End.DT46, transposed)"
    And show command "show bgp vpnv6 2001:db8:a::/64" in namespace "z2" should contain "Label: 1024"
    And show command "show bgp vpnv4 10.1.1.0/24" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:40:: (End.DT46, transposed)"
    And show command "show bgp vpnv4 10.1.1.0/24" in namespace "z2" should contain "Label: 1024"
    # It encapsulates toward the whole SID, not toward z1's bare locator.
    And command "ip -6 route show vrf vrf-cust 2001:db8:a::/64" in namespace "z2" should eventually contain "segs 1 [ fcbb:bbbb:1:40:: ]"
    And command "ip route show vrf vrf-cust 10.1.1.0/24" in namespace "z2" should eventually contain "segs 1 [ fcbb:bbbb:1:40:: ]"
    And command "ip -6 route show vrf vrf-cust 2001:db8:b::/64" in namespace "z1" should eventually contain "segs 1 [ fcbb:bbbb:2:40:: ]"
    And command "ip route show vrf vrf-cust 10.2.2.0/24" in namespace "z1" should eventually contain "segs 1 [ fcbb:bbbb:2:40:: ]"

  Scenario: CE-to-CE traffic forwards over transposed SIDs
    Given the test topology exists
    Then ping from "ceB" to "2001:db8:a::2" should eventually succeed
    And ping from "ceB" to "10.1.1.2" should eventually succeed
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed
    And ping from "ceA" to "10.2.2.2" should eventually succeed

  Scenario: Transposition turned off sends the whole SID with Implicit NULL
    Given the test topology exists
    When I apply command "set router bgp segment-routing srv6 transposition false" in namespace "z1"
    Then show command "show bgp vpnv6 2001:db8:a::/64" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:40:: (End.DT46)"
    And show command "show bgp vpnv6 2001:db8:a::/64" in namespace "z2" should contain "Label: 3"
    And show command "show bgp vpnv4 10.1.1.0/24" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:40:: (End.DT46)"
    And show command "show bgp vpnv4 10.1.1.0/24" in namespace "z2" should contain "Label: 3"
    And command "ip -6 route show vrf vrf-cust 2001:db8:a::/64" in namespace "z2" should eventually contain "segs 1 [ fcbb:bbbb:1:40:: ]"
    And command "ip route show vrf vrf-cust 10.1.1.0/24" in namespace "z2" should eventually contain "segs 1 [ fcbb:bbbb:1:40:: ]"
    And ping from "ceB" to "2001:db8:a::2" should eventually succeed
    And ping from "ceB" to "10.1.1.2" should eventually succeed
    # z2 still transposes: z1 rebuilds whatever it sends itself.
    And show command "show bgp vpnv6 2001:db8:b::/64" in namespace "z1" should contain "Remote SID: fcbb:bbbb:2:40:: (End.DT46, transposed)"

  Scenario: Transposition back to its default transposes again
    Given the test topology exists
    When I apply command "delete router bgp segment-routing srv6 transposition" in namespace "z1"
    Then show command "show bgp vpnv6 2001:db8:a::/64" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:40:: (End.DT46, transposed)"
    And show command "show bgp vpnv6 2001:db8:a::/64" in namespace "z2" should contain "Label: 1024"
    And show command "show bgp vpnv4 10.1.1.0/24" in namespace "z2" should eventually contain "Label: 1024"
    And command "ip -6 route show vrf vrf-cust 2001:db8:a::/64" in namespace "z2" should eventually contain "segs 1 [ fcbb:bbbb:1:40:: ]"
    And ping from "ceB" to "2001:db8:a::2" should eventually succeed
    And ping from "ceB" to "10.1.1.2" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "ceA"
    And I delete namespace "ceB"
    Then the test environment should be clean

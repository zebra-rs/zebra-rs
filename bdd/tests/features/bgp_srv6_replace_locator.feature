@bgp_srv6_replace_locator
Feature: BGP services over a REPLACE-C-SID locator have no argument length
  As a network operator
  I want the service SIDs of a PE with a `behavior replace` locator to say
  that they have no argument, and a SID that wrongly says it has one refused
  So that a PE which checks the SID Structure (RFC 9252 §3.2.1) takes the
  routes of zebra-rs, and zebra-rs checks it too

  The structure of a `behavior replace` /64 locator is block 48, node 16,
  function 16 and argument 48 (RFC 9800 §4.2). The argument is for the End
  and End.X SIDs, whose behaviors have the REPLACE-CSID flavor. zebra-rs sent
  it with every BGP service SID too, though End.DT46, End.DT6, End.DT2U and
  End.DX2 take none, and an End.DT2M has one only for an E-Tree leaf.

  Test Topology:
  ```
   ceB ── z2 ════ z1 ── ceA    (v4 10.x + v6 2001:db8:x in vrf-cust)
              IS-IS │
              SRv6  └── p1     tests/scripts/bgp_srv6_sid_peer.py
  ```
  - z1 LOC1 fcbb:bbbb:1:1::/64, z2 LOC2 fcbb:bbbb:2:1::/64, both `replace`.
  - z1 and z2 are iBGP peers with an L3VPN, IPv6 unicast and EVPN VNI 10,
    all with SRv6 service SIDs. z1 has a VPWS service and a MUP Direct
    segment too.
  - p1 is an iBGP peer of z1 which writes the structure of each SID that z1
    sends to a file, as it came on the wire. zebra-rs has no show command
    for the argument length, and is not to be its own judge.
  - p1 sends VPNv4 routes, their SIDs under fcbb:bbbb:3::/64, that z1
    imports into vrf-cust: 10.9.1.0/24 with an End.DT46 without an argument,
    10.9.2.0/24 with an argument of 48, and 10.9.3.0/24 with one of 64 on a
    uDT46 (End.DT46 with NEXT-CSID), which has an argument by RFC 9800.

  Scenario: Build the topology with both PEs on REPLACE-C-SID locators
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I create namespace "p1"
    And I create namespace "ceA"
    And I create namespace "ceB"
    And I connect namespace "z1" interface "z1-z2" to namespace "z2" interface "z2-z1"
    And I connect namespace "z1" interface "z1-p1" to namespace "p1" interface "p1-z1"
    And I connect namespace "z1" interface "ce1" to namespace "ceA" interface "eth0"
    And I connect namespace "z2" interface "ce2" to namespace "ceB" interface "eth0"
    And I add address "2001:db8:0:13::3/64" to interface "p1-z1" in namespace "p1"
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
    # VNI 10 on a bridge of each PE, with a port for a local MAC.
    And I wait for interface "vxlan10" in namespace "z1"
    And I execute "ip link add br10 type bridge" in namespace "z1"
    And I execute "ip link set vxlan10 master br10" in namespace "z1"
    And I execute "ip link set br10 up" in namespace "z1"
    And I execute "ip link add host0 type dummy" in namespace "z1"
    And I execute "ip link set host0 master br10" in namespace "z1"
    And I execute "ip link set host0 up" in namespace "z1"
    And I execute "bridge fdb add aa:bb:cc:dd:ee:01 dev host0 master static" in namespace "z1"
    And I wait for interface "vxlan10" in namespace "z2"
    And I execute "ip link add br10 type bridge" in namespace "z2"
    And I execute "ip link set vxlan10 master br10" in namespace "z2"
    And I execute "ip link set br10 up" in namespace "z2"
    # The route with the wrong SID goes first, so that those after it show
    # when it has been read. After the `--`: sent when asked to.
    And I spawn "timeout 600 python3 tests/scripts/bgp_srv6_sid_peer.py 2001:db8:0:13::1 65001 10.0.0.3 2001:db8:0:13::3 /tmp/bgp_srv6_replace_locator.sids 10.9.2.0/24=fcbb:bbbb:3:0:42::,20,48/16/16/48 10.9.1.0/24=fcbb:bbbb:3:0:41::,20,48/16/16/0 10.9.3.0/24=fcbb:bbbb:3:0:43::,64,32/16/16/64 -- 10.9.1.0/24=fcbb:bbbb:3:0:41::,20,48/16/16/48 10.9.4.0/24=fcbb:bbbb:3:0:44::,20,48/16/16/0" in namespace "p1"
    Then BGP session in "z1" to "2001:db8::2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:0:13::3" should eventually be "Established"

  Scenario: No service SID of z1 has an argument on the wire
    Given the test topology exists
    # The Functions are transposed (tl 16), but for IPv6 unicast and MUP.
    Then command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "vpnv4 End.DT46 lb 48 ln 16 fn 16 arg 0 tl 16"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "vpnv6 End.DT46 lb 48 ln 16 fn 16 arg 0 tl 16"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "ipv6 End.DT6 lb 48 ln 16 fn 16 arg 0 tl 0"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "mup End.DT46 lb 48 ln 16 fn 16 arg 0 tl 0"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "evpn-type-1 End.DX2 lb 48 ln 16 fn 16 arg 0 tl 16"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "evpn-type-2 End.DT2U lb 48 ln 16 fn 16 arg 0 tl 16"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "evpn-type-3 End.DT2M lb 48 ln 16 fn 16 arg 0 tl 16"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should not contain "arg 48"

  Scenario: The SIDs of IS-IS keep the argument of the locator
    Given the test topology exists
    Then show command "show isis database detail" in namespace "z2" should eventually contain "Locator Block Len: 48, Node Len: 16, Func Len: 16, Arg Len: 48"

  Scenario: The other PE takes the SIDs, and customer traffic is forwarded
    Given the test topology exists
    Then show command "show bgp vpnv4 10.1.1.0/24" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:1:"
    And command "ip route show vrf vrf-cust 10.1.1.0/24" in namespace "z2" should eventually contain "segs 1 [ fcbb:bbbb:1:1:"
    And command "ip -6 route show vrf vrf-cust 2001:db8:a::/64" in namespace "z2" should eventually contain "segs 1 [ fcbb:bbbb:1:1:"
    And ping from "ceB" to "10.1.1.2" should eventually succeed
    And ping from "ceB" to "2001:db8:a::2" should eventually succeed
    And ping from "ceA" to "10.2.2.2" should eventually succeed
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed
    # IPv6 unicast, and the MAC on host0 of z1.
    And command "ip -6 route show 2001:db8:ff:1::/64" in namespace "z2" should eventually contain "segs 1 [ fcbb:bbbb:1:1:"
    And show command "show l2 mac table" in namespace "z2" should eventually contain "aa:bb:cc:dd:ee:01   srv6  fcbb:bbbb:1:1:"

  Scenario: The SIDs have no argument when they go whole either
    Given the test topology exists
    When I apply command "set router bgp segment-routing srv6 transposition false" in namespace "z1"
    Then command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "vpnv4 End.DT46 lb 48 ln 16 fn 16 arg 0 tl 0"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "evpn-type-2 End.DT2U lb 48 ln 16 fn 16 arg 0 tl 0"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "evpn-type-3 End.DT2M lb 48 ln 16 fn 16 arg 0 tl 0"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should not contain "arg 48"
    And ping from "ceB" to "10.1.1.2" should eventually succeed

  Scenario: A received End.DT46 with an argument is refused, a uDT46 with one is not
    Given the test topology exists
    # The last of the three routes p1 sent, then the first.
    Then command "ip route show vrf vrf-cust 10.9.3.0/24" in namespace "z1" should eventually contain "segs 1 [ fcbb:bbbb:3:0:43:: ]"
    And command "ip route show vrf vrf-cust 10.9.1.0/24" in namespace "z1" should eventually contain "segs 1 [ fcbb:bbbb:3:0:41:: ]"
    And show command "show bgp vpnv4" in namespace "z1" should not contain "10.9.2.0/24"
    And command "ip route show vrf vrf-cust" in namespace "z1" should not contain "10.9.2.0/24"

  Scenario: A valid SID replaced by one with an argument withdraws the route
    Given the test topology exists
    When I execute "touch /tmp/bgp_srv6_replace_locator.sids.go" in namespace "p1"
    Then command "ip route show vrf vrf-cust 10.9.4.0/24" in namespace "z1" should eventually contain "segs 1 [ fcbb:bbbb:3:0:44:: ]"
    And command "ip route show vrf vrf-cust" in namespace "z1" should eventually not contain "10.9.1.0/24"
    And show command "show bgp vpnv4" in namespace "z1" should not contain "10.9.1.0/24"
    # An invalid SID does not end the session.
    And BGP session in "z1" to "2001:db8:0:13::3" should be "Established"

  Scenario: An End.DT2M for an E-Tree leaf has the argument of the leaf
    Given the test topology exists
    # E-Tree needs the cradle data plane. Last, as z1 changes over to it.
    When I apply command "set system ebpf enabled true" in namespace "z1"
    And I apply command "set router bgp afi-safi evpn etree leaf-interface host0" in namespace "z1"
    # The IMET, and the leaf-label route.
    Then command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "evpn-type-3 End.DT2M lb 48 ln 16 fn 16 arg 16 tl 0"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should eventually contain "evpn-type-1 End.DT2M lb 48 ln 16 fn 16 arg 16 tl 0"
    And command "cat /tmp/bgp_srv6_replace_locator.sids" in namespace "p1" should not contain "arg 48"

  Scenario: Teardown topology
    Given the test topology exists
    # Ends the scripted peer.
    When I execute "rm -f /tmp/bgp_srv6_replace_locator.sids" in namespace "p1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "p1"
    And I delete namespace "ceA"
    And I delete namespace "ceB"
    Then the test environment should be clean

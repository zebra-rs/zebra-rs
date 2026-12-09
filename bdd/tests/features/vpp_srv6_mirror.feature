@vpp_srv6_mirror @vpp_cradle @vpp
Feature: SRv6 egress protection with a Mirror SID (End.M) in VPP
  Phase 6 ("Remainder") of docs/design/vpp-zebra-rs-plan.md. A router
  which protects a PE (draft-ietf-rtgwg-srv6-egress-protection) has a
  Mirror SID, an End.M SID, and a mirror route for the locator of the PE
  it protects. A router which repairs a path to that PE when it is down
  sends its packets, which are to a SID of the PE, in packets to the
  Mirror SID: the protector takes the packet to the PE's SID out, finds
  the mirror route of its address, and does what the PE would have done,
  End.DT46 into a VRF of its own.

  zebra-rs asks for both from an IS-IS `egress-protection` of the
  protector: the End.M SID (AddLocalSid) and the mirror route
  (AddMirrorRoute). VPP has neither; the cradle plugin's End node takes
  the packet out and looks it up in a table of the mirror routes of the
  SID, and a mirror route's node takes the next packet out and looks it
  up in the table of the VRF.

  The PE fcbb:bbbb:9::/48 is not in the lab, and nothing is repaired: the
  host h1 sends the packets a repairing router would, to the Mirror SID of
  r2 with a packet to the SID fcbb:bbbb:9:e000:: of the PE in them. h3 is
  in VRF cust of r2, which has no route back to h1: the pings are not
  answered, and r2's trace tells where they went.

  Prerequisite: a VPP with the cradle plugin, as for the tag @vpp_cradle,
  and seg6 of Linux, as for every feature with SRv6.

  Test Topology:
  ```
   h1 ─tap─ e2 r1 e0 ──memif── e0 r2 e2 ─tap─ h3
   2001:db8:1::2      2001:db8:12::/64    (vrf cust) 2001:db8:33::2
            fcbb:bbbb:1::/48     fcbb:bbbb:2::/48
                                 Mirror SID fcbb:bbbb:2:4d::, protecting fcbb:bbbb:9::/48
  ```

  Config files:
  - r1.yaml, r2.yaml: IS-IS level 2 with an SRv6 locator, and `system
    cradle`; VRF cust and the egress protection on r2.

  Scenario: Two VPP routers come up
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "h3"
    And I start VPP with the cradle plugin in namespace "r1"
    And I start VPP with the cradle plugin in namespace "r2"
    And I connect VPP in namespace "r1" interface "e0" to VPP in namespace "r2" interface "e0" with memif
    And I connect VPP in namespace "r1" interface "e2" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "r2" interface "e2" to namespace "h3" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "r1"
    And I create VPP loopback "loop0" in namespace "r2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r2"
    And I add address "2001:db8:1::2/64" to interface "eth0" in namespace "h1"
    And I add route "::/0" via "2001:db8:1::1" in namespace "h1"
    And I add address "2001:db8:33::2/64" to interface "eth0" in namespace "h3"
    And I add route "::/0" via "2001:db8:33::1" in namespace "h3"
    And I execute "sysctl -q -w net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.eth0.seg6_enabled=1" in namespace "h1"
    Then VPP command "show cradle" in namespace "r1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "r2" should eventually contain "listening"
    When I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    Then VPP command "show cradle" in namespace "r2" should eventually contain ", 1 sessions"
    And isis neighbor in namespace "r1" at level 2 on interface "e0" should be up
    And ping from "h1" to "2001:db8:12::2" should eventually succeed

  Scenario: The Mirror SID and the mirror route are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "r2"
    Then VPP command "show cradle sids" in namespace "r2" should eventually contain "SID fcbb:bbbb:2:4d::/128 End.M context 1291845632"
    And VPP command "show cradle sids" in namespace "r2" should eventually contain "mirror route context 1291845632 fcbb:bbbb:9::/48 End.DT46 table"
    And VPP command "show sr localsids" in namespace "r2" should contain "End.M, the mirror routes of context 1291845632"
    And VPP command "show cradle" in namespace "r2" should contain "1 mirror routes in 1 contexts"
    # the table of the context is one of the plugin, which no VRF of VPP has
    And VPP command "show ip6 fib summary" in namespace "r2" should contain "cradle: the mirror routes of context 1291845632"
    And VPP command "show ip6 fib" in namespace "r2" should contain "cradle-srv6-mirror: context 1291845632 fcbb:bbbb:9::/48 End.DT46 table"
    And VPP command "show cradle" in namespace "r2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A packet to the Mirror SID ends in VRF cust
    Given the test topology exists
    And VPP is running in namespace "r2"
    # what the PE would get: a ping to h3 in a packet to its SID
    When I execute "ip -6 route add 2001:db8:33::2/128 encap seg6 mode encap segs fcbb:bbbb:9:e000:: via 2001:db8:1::1 dev eth0" in namespace "h1"
    # and what a router repairing the path to the PE sends to r2
    And I execute "ip -6 route add fcbb:bbbb:9::/48 encap seg6 mode encap segs fcbb:bbbb:2:4d:: via 2001:db8:1::1 dev eth0" in namespace "h1"
    And I run VPP command "clear trace" in namespace "r2"
    And I run VPP command "trace add memif-input 20" in namespace "r2"
    Then ping from "h1" to "2001:db8:33::2" should fail
    And VPP command "show trace max 20" in namespace "r2" should contain "IPV6_ROUTE: 2001:db8:1::2 -> fcbb:bbbb:2:4d::"
    And VPP command "show trace max 20" in namespace "r2" should contain "cradle-srv6-end: the packet in it, to fcbb:bbbb:9:e000::, is looked up in the mirror routes of context 1291845632"
    And VPP command "show trace max 20" in namespace "r2" should contain "cradle-srv6-mirror: context 1291845632, the IPv6 packet in it is looked up in table"
    And VPP command "show trace max 20" in namespace "r2" should contain "ICMP6: 2001:db8:1::2 -> 2001:db8:33::2"
    And VPP command "show trace max 20" in namespace "r2" should contain "tap"
    # a SID of a PE r2 does not protect: dropped
    When I execute "ip -6 route add 2001:db8:33::3/128 encap seg6 mode encap segs fcbb:bbbb:8:e000:: via 2001:db8:1::1 dev eth0" in namespace "h1"
    And I execute "ip -6 route add fcbb:bbbb:8::/48 encap seg6 mode encap segs fcbb:bbbb:2:4d:: via 2001:db8:1::1 dev eth0" in namespace "h1"
    And I run VPP command "clear trace" in namespace "r2"
    And I run VPP command "trace add memif-input 20" in namespace "r2"
    Then ping from "h1" to "2001:db8:33::3" should fail
    And VPP command "show trace max 20" in namespace "r2" should contain "to fcbb:bbbb:8:e000::, is looked up in the mirror routes of context 1291845632"
    And VPP command "show trace max 20" in namespace "r2" should contain "ip6-drop"

  Scenario: Without the protection the Mirror SID and its route are gone from VPP
    Given the test topology exists
    And VPP is running in namespace "r2"
    When I apply command "delete router isis egress-protection protect fcbb:bbbb:9::/48" in namespace "r2"
    Then VPP command "show cradle sids" in namespace "r2" should eventually not contain "End.M"
    And VPP command "show cradle sids" in namespace "r2" should eventually not contain "mirror route"
    And VPP command "show sr localsids" in namespace "r2" should eventually not contain "fcbb:bbbb:2:4d::"
    And VPP command "show ip6 fib summary" in namespace "r2" should eventually not contain "cradle: the mirror routes"
    And VPP command "show cradle" in namespace "r2" should contain "0 mirror routes in 0 contexts"
    And VPP command "show cradle" in namespace "r2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop VPP in namespace "r1"
    And I stop VPP in namespace "r2"
    And I delete namespace "h1"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "h3"
    Then the test environment should be clean

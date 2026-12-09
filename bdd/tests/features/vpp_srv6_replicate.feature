@vpp_srv6_replicate @vpp_cradle @vpp
Feature: An SRv6 replication segment (End.Replicate) in VPP
  Phase 6 ("Remainder") of docs/design/vpp-zebra-rs-plan.md. An operator's
  `segment-routing replication-segment` (RFC 9524) makes zebra-rs ask for
  an End.Replicate SID (AddLocalSid) and for the branches of the segment
  (SetReplSeg). VPP has no such behaviour; the cradle plugin's node
  copies a packet to the SID once for each branch, with the address of
  the branch as its destination and nothing else changed, and looks each
  copy up.

  The host h1 sends its pings to h2 in packets to the SID of r1. The
  branches are the End SIDs of r2 and r3, which have the flavor USD: each
  takes the ping out and sends it on to h2. h2 gets each ping twice, and
  answers twice.

  Prerequisite: a VPP with the cradle plugin, as for the tag @vpp_cradle,
  and seg6 of Linux, as for every feature with SRv6.

  Test Topology:
  ```
   h1 ─tap─ e2 r1 e0 ──memif── e0 r2 e1 ──memif── e0 r3 e2 ─tap─ h2
   2001:db8:1::2      2001:db8:12::/64    2001:db8:23::/64      2001:db8:3::2
            fcbb:bbbb:1::/48     fcbb:bbbb:2::/48     fcbb:bbbb:3::/48
            TREE1: fcbb:bbbb:1:b::5 → fcbb:bbbb:2::, fcbb:bbbb:3::
  ```

  Config files:
  - r1.yaml … r3.yaml: IS-IS level 2 with an SRv6 locator, and `system
    cradle`; the replication segment on r1.

  Scenario: Three VPP routers come up in a line
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r3"
    And I create namespace "h2"
    And I start VPP with the cradle plugin in namespace "r1"
    And I start VPP with the cradle plugin in namespace "r2"
    And I start VPP with the cradle plugin in namespace "r3"
    And I connect VPP in namespace "r1" interface "e0" to VPP in namespace "r2" interface "e0" with memif
    And I connect VPP in namespace "r2" interface "e1" to VPP in namespace "r3" interface "e0" with memif
    And I connect VPP in namespace "r1" interface "e2" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "r3" interface "e2" to namespace "h2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "r1"
    And I create VPP loopback "loop0" in namespace "r2"
    And I create VPP loopback "loop0" in namespace "r3"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r3"
    And I add address "2001:db8:1::2/64" to interface "eth0" in namespace "h1"
    And I add route "::/0" via "2001:db8:1::1" in namespace "h1"
    And I add address "2001:db8:3::2/64" to interface "eth0" in namespace "h2"
    And I add route "::/0" via "2001:db8:3::1" in namespace "h2"
    And I execute "ip -6 addr add 2001:db8:3::12/64 dev eth0 nodad" in namespace "h2"
    And I execute "sysctl -q -w net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.eth0.seg6_enabled=1" in namespace "h1"
    Then VPP command "show cradle" in namespace "r1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "r2" should eventually contain "listening"
    And VPP command "show cradle" in namespace "r3" should eventually contain "listening"
    When I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I start zebra-rs in namespace "r3"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r3.yaml" to namespace "r3"
    Then VPP command "show cradle" in namespace "r1" should eventually contain ", 1 sessions"
    And isis neighbor in namespace "r1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "r3" at level 2 on interface "e0" should be up
    And ping from "h1" to "2001:db8:3::2" should eventually succeed

  Scenario: The SID and the branches of the segment are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "r1"
    Then VPP command "show cradle sids" in namespace "r1" should eventually contain "SID fcbb:bbbb:1:b::5/128 End.Replicate"
    And VPP command "show cradle sids" in namespace "r1" should eventually contain "replication segment fcbb:bbbb:1:b::5"
    And VPP command "show cradle sids" in namespace "r1" should contain "  to fcbb:bbbb:2::"
    And VPP command "show cradle sids" in namespace "r1" should contain "  to fcbb:bbbb:3::"
    And VPP command "show sr localsids" in namespace "r1" should contain "End.Replicate"
    And VPP command "show cradle" in namespace "r1" should contain "1 replication segments, 1 set, 0 deleted, 0 failed"
    And VPP command "show cradle sids" in namespace "r2" should eventually contain "SID fcbb:bbbb:2::/128 End psp usp usd"
    And VPP command "show cradle sids" in namespace "r3" should eventually contain "SID fcbb:bbbb:3::/128 End psp usp usd"
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A ping to the SID is copied to both branches, and h2 answers twice
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r3"
    When I execute "ip -6 route add 2001:db8:3::12/128 encap seg6 mode encap segs fcbb:bbbb:1:b::5 via 2001:db8:1::1 dev eth0" in namespace "h1"
    And I run VPP command "clear trace" in namespace "r1"
    And I run VPP command "trace add tap-input 50" in namespace "r1"
    Then command "ping -6 -c 3 -i 0.3 2001:db8:3::12" in namespace "h1" should eventually contain "DUP!"
    And VPP command "show trace max 50" in namespace "r1" should contain "cradle-srv6-replicate: segment fcbb:bbbb:1:b::5, a copy to fcbb:bbbb:2::"
    And VPP command "show trace max 50" in namespace "r1" should contain "cradle-srv6-replicate: segment fcbb:bbbb:1:b::5, a copy to fcbb:bbbb:3::"
    And VPP command "show errors" in namespace "r1" should contain "copies made of a packet"
    # one copy came to r3 through r2, which took the ping out, and the
    # other to r3's own SID
    When I run VPP command "clear trace" in namespace "r3"
    And I run VPP command "trace add memif-input 100" in namespace "r3"
    Then command "ping -6 -c 3 -i 0.3 2001:db8:3::12" in namespace "h1" should eventually contain "DUP!"
    And VPP command "show trace max 100" in namespace "r3" should contain "ICMP6: 2001:db8:1::2 -> 2001:db8:3::12"
    And VPP command "show trace max 100" in namespace "r3" should contain "IPV6_ROUTE: 2001:db8:1::2 -> fcbb:bbbb:3::"
    And VPP command "show trace max 100" in namespace "r3" should contain "cradle-srv6-end: the last segment, the IPv6 packet in it is looked up in table 0"

  Scenario: A threshold above the hop limit of the packets stops the copies
    Given the test topology exists
    And VPP is running in namespace "r1"
    When I apply command "set segment-routing replication-segment TREE1 hop-limit-threshold 65" in namespace "r1"
    Then VPP command "show cradle sids" in namespace "r1" should eventually contain "replication segment fcbb:bbbb:1:b::5, not with a hop limit under 65"
    And ping from "h1" to "2001:db8:3::12" should fail
    And VPP command "show errors" in namespace "r1" should contain "the hop limit is too low for a copy"
    When I apply command "set segment-routing replication-segment TREE1 hop-limit-threshold 0" in namespace "r1"
    Then VPP command "show cradle sids" in namespace "r1" should eventually not contain "not with a hop limit under"
    And command "ping -6 -c 3 -i 0.3 2001:db8:3::12" in namespace "h1" should eventually contain "DUP!"

  Scenario: Without the segment the SID is gone from VPP
    Given the test topology exists
    And VPP is running in namespace "r1"
    When I apply command "delete segment-routing replication-segment TREE1" in namespace "r1"
    Then VPP command "show cradle sids" in namespace "r1" should eventually not contain "End.Replicate"
    And VPP command "show sr localsids" in namespace "r1" should eventually not contain "fcbb:bbbb:1:b::5"
    And ping from "h1" to "2001:db8:3::12" should fail
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r3"
    And I stop VPP in namespace "r1"
    And I stop VPP in namespace "r2"
    And I stop VPP in namespace "r3"
    And I delete namespace "h1"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r3"
    And I delete namespace "h2"
    Then the test environment should be clean

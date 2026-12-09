@vpp_srv6_endpoint @vpp_cradle @vpp
Feature: SRv6 endpoints with flavors and REPLACE-C-SID in VPP
  Phase 6 ("Remainder") of docs/design/vpp-zebra-rs-plan.md, the SIDs VPP
  has no behaviour for. An End SID or a uN of VPP takes the next segment
  of a packet and drops one which comes with none left. What zebra-rs
  asks for beyond that is done by a node of the cradle plugin:

  - the flavor USD: a packet which is in one sent to the SID is taken out
    and looked up, with a routing header in front of it or without;
  - the flavor USP: a packet for the SID itself gets to this router
    without its routing header;
  - a micro-SID of a locator with a VRF: what the last micro-SID of an
    address leads to is looked up in the table of the VRF;
  - REPLACE-C-SID (RFC 9800): the SID is a block, a C-SID and an argument,
    and the next C-SID is copied into the address out of a container, an
    entry of the routing header which holds four of them.

  The hosts make the packets: a route of Linux with `encap seg6` puts a
  packet into one to the segments it names, and a container is one of
  them, written as an address.

  Prerequisite: a VPP with the cradle plugin, as for the tag @vpp_cradle,
  and seg6 of Linux, as for every feature with SRv6.

  Test Topology:
  ```
   h1 ─tap─ e2 r1 e0 ──memif── e0 r2 e1 ──memif── e0 r3 e1 ──memif── e0 r4 e2 ─tap─ h2
   2001:db8:1::2      2001:db8:12::/64    2001:db8:23::/64    2001:db8:34::/64     2001:db8:4::2
            fcbb:bbbb:1:1::/64   fcbb:bbbb:1:2::/64   fcbb:bbbb:3::/48   fcbb:bbbb:4::/48
            REPLACE-C-SID        REPLACE-C-SID        micro-SIDs         whole SIDs
  ```

  - Each router is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs. IS-IS level 2 over IPv6 with an SRv6
    locator on all four.
  - r1 and r2 share the block fcbb:bbbb:1::/48. The C-SID of the End SID of
    r1 is 0001:0000, of r2 0002:0000, and of the End.X SID of r2 to r3
    0002:e001 (or e000: in the order its neighbours came up).
  - h2 has an address for each way a packet is sent to it, 2001:db8:4::12
    to ::16, and h1 a route with segments for each.

  Config files:
  - r1.yaml … r4.yaml: IS-IS with a locator and its flavors, and `system cradle`.

  Scenario: Four VPP routers come up in a line
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r3"
    And I create namespace "r4"
    And I create namespace "h2"
    And I start VPP with the cradle plugin in namespace "r1"
    And I start VPP with the cradle plugin in namespace "r2"
    And I start VPP with the cradle plugin in namespace "r3"
    And I start VPP with the cradle plugin in namespace "r4"
    And I connect VPP in namespace "r1" interface "e0" to VPP in namespace "r2" interface "e0" with memif
    And I connect VPP in namespace "r2" interface "e1" to VPP in namespace "r3" interface "e0" with memif
    And I connect VPP in namespace "r3" interface "e1" to VPP in namespace "r4" interface "e0" with memif
    And I connect VPP in namespace "r1" interface "e2" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "r4" interface "e2" to namespace "h2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "r1"
    And I create VPP loopback "loop0" in namespace "r2"
    And I create VPP loopback "loop0" in namespace "r3"
    And I create VPP loopback "loop0" in namespace "r4"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r3"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r4"
    And I add address "2001:db8:1::2/64" to interface "eth0" in namespace "h1"
    And I add route "::/0" via "2001:db8:1::1" in namespace "h1"
    And I add address "2001:db8:4::2/64" to interface "eth0" in namespace "h2"
    And I add route "::/0" via "2001:db8:4::1" in namespace "h2"
    And I execute "ip -6 addr add 2001:db8:4::12/64 dev eth0 nodad" in namespace "h2"
    And I execute "ip -6 addr add 2001:db8:4::13/64 dev eth0 nodad" in namespace "h2"
    And I execute "ip -6 addr add 2001:db8:4::14/64 dev eth0 nodad" in namespace "h2"
    And I execute "ip -6 addr add 2001:db8:4::15/64 dev eth0 nodad" in namespace "h2"
    And I execute "ip -6 addr add 2001:db8:4::16/64 dev eth0 nodad" in namespace "h2"
    # A host of Linux drops a packet with a segment routing header unless
    # it is told to take them, whatever is left in the header.
    And I execute "sysctl -q -w net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.eth0.seg6_enabled=1" in namespace "h1"
    And I execute "sysctl -q -w net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.eth0.seg6_enabled=1" in namespace "h2"
    Then VPP command "show cradle" in namespace "r1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "r2" should eventually contain "listening"
    And VPP command "show cradle" in namespace "r3" should eventually contain "listening"
    And VPP command "show cradle" in namespace "r4" should eventually contain "listening"
    When I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I start zebra-rs in namespace "r3"
    And I start zebra-rs in namespace "r4"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r3.yaml" to namespace "r3"
    And I apply config "r4.yaml" to namespace "r4"
    Then VPP command "show cradle" in namespace "r1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "r4" should eventually contain ", 1 sessions"
    And isis neighbor in namespace "r1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "e1" should be up
    And isis neighbor in namespace "r4" at level 2 on interface "e0" should be up
    And ping from "h1" to "2001:db8:4::2" should eventually succeed

  Scenario: The SIDs of the locators are in VPP with their flavors, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    And VPP is running in namespace "r3"
    And VPP is running in namespace "r4"
    # REPLACE-C-SID: the End SID, and an End.X SID to each neighbour, which
    # has PSP alone.
    Then VPP command "show cradle sids" in namespace "r1" should eventually contain "SID fcbb:bbbb:1:1::/80 End.Replace block 48 C-SID 32 bits psp usd"
    And VPP command "show cradle sids" in namespace "r1" should eventually contain "SID fcbb:bbbb:1:1:e000::/80 End.X.Replace block 48 via 2001:db8:12::2"
    And VPP command "show cradle sids" in namespace "r2" should eventually contain "SID fcbb:bbbb:1:2::/80 End.Replace block 48 C-SID 32 bits psp usd"
    And VPP command "show cradle sids" in namespace "r2" should eventually contain "End.X.Replace block 48 via 2001:db8:23::2"
    # They are SIDs of the plugin's own behaviour in VPP.
    And VPP command "show sr localsids" in namespace "r1" should contain "cradle.end"
    And VPP command "show sr localsids" in namespace "r1" should contain "End with REPLACE-C-SID, a C-SID of 32 bits behind a block of 48, flavors psp usd"
    And VPP command "show sr localsids" in namespace "r1" should contain "End.X with REPLACE-C-SID, a C-SID of 32 bits behind a block of 48, to 2001:db8:12::2 at memif1/0, flavors psp"
    And VPP command "show ip6 fib fcbb:bbbb:1:1::/80" in namespace "r1" should contain "cradle-srv6-end: End with REPLACE-C-SID"
    # A uN with USD is one too; the uA SIDs, with PSP alone, are VPP's.
    And VPP command "show cradle sids" in namespace "r3" should eventually contain "SID fcbb:bbbb:3::/48 uN block 32 psp usd"
    And VPP command "show sr localsids" in namespace "r3" should contain "uN, a micro-SID of 16 bits behind a block of 32, flavors psp usd"
    And VPP command "show sr localsids" in namespace "r3" should contain "uA [End with uSID and Layer-3 cross-connect]"
    # And an End SID with all three.
    And VPP command "show cradle sids" in namespace "r4" should eventually contain "SID fcbb:bbbb:4::/128 End psp usp usd"
    And VPP command "show sr localsids" in namespace "r4" should contain "End, flavors psp usp usd"
    And VPP command "show sr localsids" in namespace "r4" should contain "X (Endpoint with Layer-3 cross-connect)"
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "r2" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "r3" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "r4" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: USD: a packet in one to an End SID or to a uN is taken out and sent on
    Given the test topology exists
    And VPP is running in namespace "r3"
    And VPP is running in namespace "r4"
    # To the End SID of r4, with a routing header which has that SID and
    # none left.
    When I execute "ip -6 route add 2001:db8:4::12/128 encap seg6 mode encap segs fcbb:bbbb:4:: via 2001:db8:1::1 dev eth0" in namespace "h1"
    # To the uN of r3 with no routing header: one segment, which is the
    # address the packet is sent to.
    And I execute "ip -6 route add 2001:db8:4::13/128 encap seg6 mode encap.red segs fcbb:bbbb:3:: via 2001:db8:1::1 dev eth0" in namespace "h1"
    And I run VPP command "clear trace" in namespace "r4"
    And I run VPP command "trace add memif-input 100" in namespace "r4"
    Then ping from "h1" to "2001:db8:4::12" should eventually succeed
    And VPP command "show trace max 100" in namespace "r4" should contain "IPV6_ROUTE: 2001:db8:1::2 -> fcbb:bbbb:4::"
    And VPP command "show trace max 100" in namespace "r4" should contain "cradle-srv6-end: the last segment, the IPv6 packet in it is looked up in table 0"
    And VPP command "show trace max 100" in namespace "r4" should contain "ICMP6: 2001:db8:1::2 -> 2001:db8:4::12"
    When I run VPP command "clear trace" in namespace "r3"
    And I run VPP command "trace add memif-input 100" in namespace "r3"
    Then ping from "h1" to "2001:db8:4::13" should eventually succeed
    And VPP command "show trace max 100" in namespace "r3" should contain "IPV6: 2001:db8:1::2 -> fcbb:bbbb:3::"
    And VPP command "show trace max 100" in namespace "r3" should contain "cradle-srv6-end: the last segment, the IPv6 packet in it is looked up in table 0"
    And VPP command "show trace max 100" in namespace "r3" should contain "ICMP6: 2001:db8:1::2 -> 2001:db8:4::13"

  Scenario: REPLACE-C-SID: the routers take the next C-SID out of the container
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    # Two segments: the End SID of r1, and a container whose last C-SID,
    # the first to be visited, is that of the End SID of r2. r1 writes it
    # into the address and, as no other is in the container, takes the
    # routing header off (PSP). r2 takes the packet out (USD).
    When I execute "ip -6 route add 2001:db8:4::14/128 encap seg6 mode encap.red segs fcbb:bbbb:1:1::,::2:0 via 2001:db8:1::1 dev eth0" in namespace "h1"
    And I run VPP command "clear trace" in namespace "r1"
    And I run VPP command "trace add tap-input 100" in namespace "r1"
    And I run VPP command "clear trace" in namespace "r2"
    And I run VPP command "trace add memif-input 100" in namespace "r2"
    Then ping from "h1" to "2001:db8:4::14" should eventually succeed
    And VPP command "show trace max 100" in namespace "r1" should contain "cradle-srv6-end: the next C-SID, to fcbb:bbbb:1:2::3, 0 left, the routing header is taken off"
    And VPP command "show trace max 100" in namespace "r2" should contain "IPV6: 2001:db8:1::2 -> fcbb:bbbb:1:2::3"
    And VPP command "show trace max 100" in namespace "r2" should contain "cradle-srv6-end: the last segment, the IPv6 packet in it is looked up in table 0"
    # The same through the End.X SID of r1: the packet goes to the
    # neighbour of the SID, which r2 is.
    When I execute "ip -6 route add 2001:db8:4::15/128 encap seg6 mode encap.red segs fcbb:bbbb:1:1:e000::,::2:0 via 2001:db8:1::1 dev eth0" in namespace "h1"
    And I run VPP command "clear trace" in namespace "r1"
    And I run VPP command "trace add tap-input 100" in namespace "r1"
    Then ping from "h1" to "2001:db8:4::15" should eventually succeed
    And VPP command "show trace max 100" in namespace "r1" should contain "cradle-srv6-end: the next C-SID, to fcbb:bbbb:1:2::3, 0 left, the routing header is taken off, by the adjacency"
    # A container with two C-SIDs, both of r2: its End.X SID to r3, then
    # its End SID. r1 leaves the routing header, as one more is in the
    # container. r2 writes the next one and sends the packet to r3, by the
    # End.X SID and without the header; r3 has it back to r2 by its
    # address, and r2 takes the packet out.
    When I execute "ip -6 route add 2001:db8:4::16/128 encap seg6 mode encap.red segs fcbb:bbbb:1:1::,::2:0:2:e001 via 2001:db8:1::1 dev eth0" in namespace "h1"
    And I run VPP command "clear trace" in namespace "r1"
    And I run VPP command "trace add tap-input 100" in namespace "r1"
    And I run VPP command "clear trace" in namespace "r2"
    And I run VPP command "trace add memif-input 100" in namespace "r2"
    Then ping from "h1" to "2001:db8:4::16" should eventually succeed
    And VPP command "show trace max 100" in namespace "r1" should contain "cradle-srv6-end: the next C-SID, to fcbb:bbbb:1:2:e001::3, 0 left"
    And VPP command "show trace max 100" in namespace "r1" should eventually not contain "fcbb:bbbb:1:2:e001::3, 0 left, the routing header is taken off"
    And VPP command "show trace max 100" in namespace "r2" should contain "cradle-srv6-end: the next C-SID, to fcbb:bbbb:1:2::2, 0 left, the routing header is taken off, by the adjacency"
    And VPP command "show trace max 100" in namespace "r2" should contain "cradle-srv6-end: the last segment, the IPv6 packet in it is looked up in table 0"
    And VPP command "show errors" in namespace "r1" should eventually not contain "cradle-srv6-end"
    And VPP command "show errors" in namespace "r2" should eventually not contain "cradle-srv6-end"

  Scenario: A locator with a VRF: what was in a packet to its uN is looked up in the table of the VRF
    Given the test topology exists
    And VPP is running in namespace "r3"
    When I apply command "set vrf vrf-one" in namespace "r3"
    And I apply command "set segment-routing locator LOC1 vrf vrf-one" in namespace "r3"
    # The uN is set again, with the table of the VRF.
    Then VPP command "show cradle sids" in namespace "r3" should eventually contain "SID fcbb:bbbb:3::/48 uN block 32 table 1 psp usd"
    And VPP command "show sr localsids" in namespace "r3" should eventually contain "uN, a micro-SID of 16 bits behind a block of 32, table 1, flavors psp usd"
    # The VRF has no route to h2: what got there by this SID before does
    # not now, and r3 looked it up in that table.
    When I run VPP command "clear trace" in namespace "r3"
    And I run VPP command "trace add memif-input 100" in namespace "r3"
    Then ping from "h1" to "2001:db8:4::13" should fail
    And VPP command "show trace max 100" in namespace "r3" should contain "cradle-srv6-end: the last segment, the IPv6 packet in it is looked up in table 1"
    # The other ways do not go through that SID.
    And ping from "h1" to "2001:db8:4::12" should eventually succeed
    And VPP command "show cradle" in namespace "r3" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r3"
    And I stop zebra-rs in namespace "r4"
    And I stop VPP in namespace "r1"
    And I stop VPP in namespace "r2"
    And I stop VPP in namespace "r3"
    And I stop VPP in namespace "r4"
    And I delete namespace "h1"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r3"
    And I delete namespace "r4"
    And I delete namespace "h2"
    Then the test environment should be clean

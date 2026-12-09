@vpp_l3vpn_srv6 @vpp_cradle @vpp
Feature: An L3VPN over SRv6 with VPP as the forwarding plane of every router
  Phase 3 ("MPLS and SRv6 L3") of docs/design/vpp-zebra-rs-plan.md, the SRv6
  half: the SIDs. zebra-rs gives the cradle plugin of VPP what it gives the
  kernel — its local SIDs (`AddLocalSid`) and the nexthops with the segments
  to put on (`SetNexthop`) — and VPP forwards by them: a PE puts a packet of
  the VPN in an IPv6 packet to the SID of the VRF on the other PE, the P
  router forwards that as any IPv6 packet, and the other PE takes the packet
  out and looks it up in the table of the VRF.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_cradle. The kernel
  needs seg6 (`CONFIG_IPV6_SEG6_LWTUNNEL`), as for every feature with SRv6.

  Test Topology:
  ```
   h1          pe1 (VRF cust)             p                pe2 (VRF cust)         h2
   eth0 ─tap─ e1  [VPP]  e0 ──memif── e0 [VPP] e1 ──memif── e0  [VPP]  e1 ─tap─ eth0
   10.1.1.2      .1  2001:db8:12::1  ::2    2001:db8:23::1  ::2     10.1.2.1     10.1.2.2
   2001:db8:1::2                                                                2001:db8:2::2
                 loop0 2001:db8::1    loop0 2001:db8::2    loop0 2001:db8::3
                 fcbb:bbbb:1::/48     fcbb:bbbb:2::/48     fcbb:bbbb:3::/48
  ```

  - Each router is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs. The core has IPv6 only: IS-IS level 2
    with SRv6 between the three, each with a locator of micro-SIDs.
  - iBGP between the loopbacks of the PEs carries VPNv4 and VPNv6, both with
    the SID of the VRF, one for the two families (End.DT46). VPP has a
    behaviour for each family and none for both; the plugin brings its own,
    and the node `cradle-srv6-end-dt46` looks at what is in the packet.
  - A route of the VPN is, in VPP, a route through an SR policy: the plugin
    makes one of each nexthop with segments, and the route goes through the
    address VPP knows the policy by.
  - IS-IS gives every router more SIDs than this VPN uses: the micro-SID of
    the node (uN) and those of its adjacencies (uA). They are in VPP as
    well, as local SIDs of VPP.

  Config files:
  - pe1.yaml, pe2.yaml: IS-IS with an SRv6 locator, VRF cust with `e1` as a port of the engine, VPNv4 and VPNv6 between the loopbacks with `encapsulation srv6`, and `system cradle`.
  - p.yaml: IS-IS with an SRv6 locator on both links, and `system cradle`.

  Scenario: Three VPP routers come up and zebra-rs finds the plugin
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "pe1"
    And I create namespace "p"
    And I create namespace "pe2"
    And I create namespace "h2"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "p"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "p" interface "e0" with memif
    And I connect VPP in namespace "p" interface "e1" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "h2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "p"
    And I create VPP loopback "loop0" in namespace "pe2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "p"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe2"
    And I add address "10.1.1.2/24" to interface "eth0" in namespace "h1"
    And I add address "2001:db8:1::2/64" to interface "eth0" in namespace "h1"
    And I add route "default" via "10.1.1.1" in namespace "h1"
    And I add route "::/0" via "2001:db8:1::1" in namespace "h1"
    And I add address "10.1.2.2/24" to interface "eth0" in namespace "h2"
    And I add address "2001:db8:2::2/64" to interface "eth0" in namespace "h2"
    And I add route "default" via "10.1.2.1" in namespace "h2"
    And I add route "::/0" via "2001:db8:2::1" in namespace "h2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "p" should eventually contain "listening"
    And VPP command "show cradle" in namespace "pe2" should eventually contain "listening"
    When I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "p"
    And I start zebra-rs in namespace "pe2"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "p.yaml" to namespace "p"
    And I apply config "pe2.yaml" to namespace "pe2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "p" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"
    And isis neighbor in namespace "pe1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "pe2" at level 2 on interface "e0" should be up

  Scenario: IS-IS comes up and the SIDs of every router are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "p"
    And VPP is running in namespace "pe2"
    Then isis neighbor in namespace "pe1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "pe2" at level 2 on interface "e0" should be up
    # What Linux has, VPP has. The micro-SID of the node: the 16 bits behind
    # the block of 32 are shifted out of the destination.
    And command "ip -6 route show" in namespace "p" should eventually contain "seg6local action End flavors next-csid lblen 32 nflen 16 dev sr0"
    And VPP command "show cradle sids" in namespace "p" should eventually contain "SID fcbb:bbbb:2::/48 uN block 32"
    And VPP command "show ip6 fib fcbb:bbbb:2::/48" in namespace "p" should contain "SR: localsid_index"
    And VPP command "show sr localsids" in namespace "p" should contain "uN (flex)"
    # Those of the adjacency to pe2: as an address, and as the micro-SID
    # which follows that of the node.
    And command "ip -6 route show" in namespace "p" should eventually contain "seg6local action End.X nh6 2001:db8:23::2 dev e1"
    And VPP command "show cradle sids" in namespace "p" should eventually contain "uA block 32 via 2001:db8:23::2"
    And VPP command "show cradle sids" in namespace "p" should eventually contain "uA.lib block 32 via 2001:db8:23::2"
    And VPP command "show sr localsids" in namespace "p" should contain "X (Endpoint with Layer-3 cross-connect)"
    And VPP command "show sr localsids" in namespace "p" should contain "uA [End with uSID and Layer-3 cross-connect]"
    And VPP command "show sr localsids" in namespace "p" should contain "memif2/0"
    # The locator of the other PE is a route like any other, through p.
    And VPP command "show ip6 fib fcbb:bbbb:3::/48" in namespace "pe1" should eventually contain "cradle refs"
    And VPP command "show ip6 fib fcbb:bbbb:3::/48" in namespace "pe1" should contain "memif1/0"
    # Nothing was refused: a SID is sent as a SID, and not as a route out of
    # the device Linux has it on as well.
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "p" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The routes of the VPN are in the table of the VRF, through the SID of the other PE
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    Then BGP session in "pe1" to "2001:db8::3" should eventually be "Established"
    And show command "show bgp vpnv4" in namespace "pe1" should eventually contain "10.1.2.0/24"
    And show command "show bgp vpnv4" in namespace "pe1" should contain "fcbb:bbbb:3::"
    And show command "show bgp vpnv6" in namespace "pe1" should eventually contain "2001:db8:2::/64"
    # The SID of the VRF on pe2: one SID, whichever family is in the packet.
    And command "ip -6 route show" in namespace "pe2" should eventually contain "seg6local action End.DT46 vrftable 1"
    And VPP command "show cradle sids" in namespace "pe2" should eventually contain "SID fcbb:bbbb:3:40::/128 End.DT46 table 1"
    And VPP command "show ip6 fib fcbb:bbbb:3:40::/128" in namespace "pe2" should contain "cradle-srv6-end-dt46: table 1"
    And VPP command "show sr localsids" in namespace "pe2" should contain "cradle.dt46"
    # A route of the VPN on pe1, of either family: in Linux with the segment
    # on the route, in VPP through the policy the nexthop is.
    And command "ip route show vrf cust" in namespace "pe1" should eventually contain "10.1.2.0/24 nhid"
    And command "ip route show vrf cust" in namespace "pe1" should eventually contain "encap seg6 mode encap segs 1 [ fcbb:bbbb:3:40:: ]"
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should eventually contain "SR: Segment List index"
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should contain "Segments:< fcbb:bbbb:3:40::"
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should contain "cradle refs:1 entry-flags:uRPF-exempt"
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should contain "via fd63:7261:646c:6500::"
    And VPP command "show ip6 fib table 1 2001:db8:2::/64" in namespace "pe1" should eventually contain "Segments:< fcbb:bbbb:3:40::"
    And VPP command "show sr policies" in namespace "pe1" should contain "Behavior: Encapsulation"
    # Sent from an address of the node: a SID of its locator.
    And VPP command "show sr policies" in namespace "pe1" should contain "EncapSrcIP: fcbb:bbbb:1:"
    And VPP command "show cradle" in namespace "pe1" should contain "1 with segments, 0 failed, sent from fcbb:bbbb:1:"
    # Not in the default table: there the default route covers it.
    And VPP command "show ip fib 10.1.2.0/24" in namespace "pe1" should contain "0.0.0.0/0"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The hosts reach each other through the VPN, and VPP is what forwards
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "p"
    And VPP is running in namespace "pe2"
    Then ping from "h1" to "10.1.2.2" should eventually succeed
    And ping from "h2" to "10.1.1.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed
    # The address of the other PE in the VRF: VPP answers that itself, to a
    # source it reaches through no interface.
    And ping from "h1" to "10.1.2.1" should eventually succeed
    And ping from "h1" to "2001:db8:2::1" should eventually succeed
    # The two PEs are the two hops the customer sees: the packet around the
    # packet has a hop limit of its own, p does not count.
    And command "ping -c 1 -W 2 10.1.2.2" in namespace "h1" should eventually contain "ttl=62"
    And command "ping -c 1 -W 2 2001:db8:2::2" in namespace "h1" should eventually contain "ttl=62"
    # By VPP: pe1 puts the packet in one to the SID, p forwards that, and
    # pe2 takes a packet of either family out.
    When I run VPP command "clear trace" in namespace "p"
    And I run VPP command "trace add memif-input 100" in namespace "p"
    And I run VPP command "clear trace" in namespace "pe2"
    And I run VPP command "trace add memif-input 100" in namespace "pe2"
    Then ping from "h1" to "10.1.2.2" should succeed
    And ping from "h1" to "2001:db8:2::2" should succeed
    And VPP command "show errors" in namespace "pe1" should contain "sr-pl-rewrite-encaps"
    And VPP command "show trace max 100" in namespace "p" should contain "IP_IN_IP: fcbb:bbbb:1:"
    And VPP command "show trace max 100" in namespace "p" should contain "-> fcbb:bbbb:3:40::"
    And VPP command "show trace max 100" in namespace "p" should contain "memif2/0-output"
    And VPP command "show trace max 100" in namespace "pe2" should contain "cradle-srv6-end-dt46: table 1, the packet is IPv4"
    And VPP command "show trace max 100" in namespace "pe2" should contain "ipv4 via 10.1.2.2 tap1"
    And VPP command "show trace max 100" in namespace "pe2" should contain "cradle-srv6-end-dt46: table 1, the packet is IPv6"
    And VPP command "show trace max 100" in namespace "pe2" should contain "ipv6 via 2001:db8:2::2 tap1"
    # Not by the kernel of a PE.
    And command "nstat -asz --json IpForwDatagrams" in namespace "pe1" should eventually contain '"IpForwDatagrams":0}'
    And command "nstat -asz --json IpForwDatagrams" in namespace "pe2" should eventually contain '"IpForwDatagrams":0}'

  Scenario: A zebra-rs that is killed and starts again keeps the SIDs and the segments
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The harness stops a zebra-rs with SIGKILL: what it programmed stays in
    # the kernel, and in VPP. pe1 has its SIDs, and its routes to the site
    # of pe2 with their segments.
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    Then VPP command "show cradle sids" in namespace "pe1" should contain "SID fcbb:bbbb:1:40::/128 End.DT46 table 1"
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should contain "Segments:< fcbb:bbbb:3:40::"
    And VPP command "show ip6 fib table 1 2001:db8:2::/64" in namespace "pe1" should contain "Segments:< fcbb:bbbb:3:40::"
    # pe2 has its SIDs too. Its routes to the site of pe1 it may have taken
    # back itself: it was alive when the BGP session to pe1 broke, and a
    # BGP speaker without graceful restart withdraws what the neighbour
    # sent. That is BGP, in the kernel as in VPP, and not the engine.
    And VPP command "show cradle sids" in namespace "pe2" should contain "SID fcbb:bbbb:3:40::/128 End.DT46 table 1"
    When I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pe2.yaml" to namespace "pe2"
    # The new zebra-rs begins a resync: VPP removes nothing.
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 2 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 2 sessions"
    And VPP command "show cradle sids" in namespace "pe2" should contain "SID fcbb:bbbb:3:40::/128 End.DT46 table 1"
    And VPP command "show cradle sids" in namespace "pe2" should contain "SID fcbb:bbbb:3::/48 uN block 32"
    And BGP session in "pe1" to "2001:db8::3" should eventually be "Established"
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should eventually contain "Segments:< fcbb:bbbb:3:40::"
    And VPP command "show ip6 fib table 1 2001:db8:1::/64" in namespace "pe2" should eventually contain "Segments:< fcbb:bbbb:1:40::"
    And ping from "h1" to "10.1.2.2" should eventually succeed
    And ping from "h2" to "10.1.1.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed
    # No SID was taken out of VPP on the way: each was set again as it was.
    And VPP command "show cradle" in namespace "pe1" should contain "SIDs:          4, 8 set, 0 deleted"
    And VPP command "show cradle" in namespace "pe2" should contain "SIDs:          4, 8 set, 0 deleted"
    And VPP command "show cradle" in namespace "pe1" should contain "flushes:       0,"
    And VPP command "show cradle" in namespace "pe2" should contain "flushes:       0,"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A VRF that leaves BGP takes its SID out of VPP
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    When I apply command "delete router bgp vrf cust" in namespace "pe2"
    Then command "ip -6 route show" in namespace "pe2" should eventually not contain "End.DT46"
    And VPP command "show cradle sids" in namespace "pe2" should eventually not contain "End.DT46"
    And VPP command "show ip6 fib fcbb:bbbb:3:40::/128" in namespace "pe2" should eventually not contain "cradle-srv6-end-dt46"
    And VPP command "show sr localsids" in namespace "pe2" should eventually not contain "cradle.dt46"
    # pe1 loses the routes to the site of pe2, of both families.
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should eventually not contain "cradle refs"
    And VPP command "show ip6 fib table 1 2001:db8:2::/64" in namespace "pe1" should eventually not contain "cradle refs"
    And ping from "h1" to "10.1.2.2" should fail
    # The SIDs of IS-IS stay.
    And VPP command "show cradle sids" in namespace "pe2" should contain "SID fcbb:bbbb:3::/48 uN block 32"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "p"
    And I stop zebra-rs in namespace "pe2"
    And I stop VPP in namespace "pe1"
    And I stop VPP in namespace "p"
    And I stop VPP in namespace "pe2"
    And I delete namespace "h1"
    And I delete namespace "pe1"
    And I delete namespace "p"
    And I delete namespace "pe2"
    And I delete namespace "h2"
    Then the test environment should be clean

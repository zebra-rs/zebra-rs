@vpp_tilfa_srv6 @vpp_cradle @vpp
Feature: TI-LFA over SRv6 with VPP as the forwarding plane
  Phase 6 ("Remainder") of docs/design/vpp-zebra-rs-plan.md, the fast
  reroute with a repair of segments: the lab of the feature with the tag
  of TI-LFA over MPLS, @vpp_tilfa_mpls, with IPv6 and SRv6. The backup of a nexthop
  (`SetNexthop` with `backup_id`) is here a nexthop with segments which
  are inserted (`segs`, `encap_mode` 2): the packet keeps its header and
  gets a segment routing header behind it, with where it was going as
  the last segment. In VPP the backup is a path through the policy of
  those segments, behind the path of the nexthop in the entry of the
  two. When the interface of the nexthop goes down VPP takes it, for
  every route through the nexthop at once.

  Prerequisite: a VPP with the cradle plugin, as for the tag @vpp_cradle,
  and seg6 of Linux, as for every feature with SRv6.

  Test Topology:
  ```
   h1 ──tap── e2 r1 [VPP] e0 ──────memif────── e0 [VPP] r2
   2001:db8:1::2      2001:db8:12::1  2001:db8:12::2    e1 2001:db8:24::2
                 e1 2001:db8:13::1                       │
                 │                                     memif
               memif                                     │
                 │                                      e1 2001:db8:24::1
                 e0 2001:db8:13::2                       r4 [VPP] e2 ──tap── h2
                 r3 [VPP] e1 ───memif, metric 100─── e0                2001:db8:4::2
                     2001:db8:34::1      2001:db8:34::2
  ```

  - Each router is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs. IS-IS level 2 over IPv6 with an SRv6
    locator fcbb:bbbb:N::/48 and `fast-reroute: ti-lfa` on all four.
  - The metrics are those of the feature over MPLS: r1 and r4 reach each
    other through r2.
  - The repair of r1 for what goes through r2 to r4 is one segment, the
    End.X SID of r3 for its link to r4. r3 takes it off and sends the
    packet to r4 with the header still on it and no segment left; a host
    of Linux takes such a packet only when it is told to.
  - The repair of r4 the other way is its own link to r3, and has no
    segment.

  Config files:
  - r1.yaml … r4.yaml: IS-IS with an SRv6 locator and TI-LFA, and `system cradle`.

  Scenario: Four VPP routers come up in a ring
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
    And I connect VPP in namespace "r1" interface "e1" to VPP in namespace "r3" interface "e0" with memif
    And I connect VPP in namespace "r3" interface "e1" to VPP in namespace "r4" interface "e0" with memif
    And I connect VPP in namespace "r4" interface "e1" to VPP in namespace "r2" interface "e1" with memif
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
    And isis neighbor in namespace "r1" at level 2 on interface "e1" should be up
    And isis neighbor in namespace "r4" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "r4" at level 2 on interface "e1" should be up

  Scenario: The repairs of IS-IS are the backups of the nexthops in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r4"
    # What IS-IS computed on r1 for what goes through r2 to r4: the End.X
    # SID of r3 to r4, inserted. r3 gives its two End.X SIDs out in the
    # order its neighbours came up: the one for r4 is e000 or e001.
    Then show command "show isis route detail" in namespace "r1" should eventually contain "SID list { fcbb:bbbb:3:e00"
    And show command "show isis route detail" in namespace "r1" should contain "Encap: H.Insert"
    # In VPP: the nexthop of the repair, whose segments are a policy, and
    # the nexthop of the routes with it as its backup. Three routes go
    # through r2 to r4: its loopback, its locator and the prefix of h2.
    And VPP command "show cradle nexthops" in namespace "r1" should eventually contain "ifindex 8 segs fcbb:bbbb:3:e00"
    And VPP command "show cradle nexthops" in namespace "r1" should contain ":: insert, 0 routes"
    And VPP command "show cradle nexthops" in namespace "r1" should eventually contain ", in the FIB, 3 routes"
    And VPP command "show cradle" in namespace "r1" should eventually contain "1 with their backup in the FIB, 0 routes without one"
    And VPP command "show sr policies" in namespace "r1" should eventually contain "Type: Default"
    And VPP command "show sr policies" in namespace "r1" should contain "Behavior: SRH insertion"
    # A route goes through the entry of the nexthop and its backup, and
    # forwards by the nexthop: to r2, as it is.
    And VPP command "show ip6 fib table 0 2001:db8:4::/64" in namespace "r1" should eventually contain "recursive"
    And VPP command "show ip6 fib table 0 2001:db8:4::/64" in namespace "r1" should contain "via fd00::"
    And VPP command "show ip6 fib table 0 2001:db8:4::/64" in namespace "r1" should contain "memif1/0"
    And VPP command "show ip6 fib table 0 fcbb:bbbb:4::/48" in namespace "r1" should eventually contain "recursive"
    # r4 has repairs the other way: to r3 over the link no route takes,
    # with nothing put on.
    And VPP command "show cradle nexthops" in namespace "r4" should eventually contain "ifindex 8 backup"
    And VPP command "show ip6 fib table 0 2001:db8:1::/64" in namespace "r4" should eventually contain "recursive"
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "r4" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The hosts reach each other through r2
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    And VPP is running in namespace "r4"
    Then ping from "h1" to "2001:db8:4::2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed
    When I run VPP command "clear trace" in namespace "r2"
    And I run VPP command "trace add memif-input 100" in namespace "r2"
    Then ping from "h1" to "2001:db8:4::2" should succeed
    And VPP command "show trace max 100" in namespace "r2" should contain "2001:db8:1::2 -> 2001:db8:4::2"

  Scenario: When r2 is gone VPP takes the repairs on its own, with no zebra-rs on r1 and r4
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r3"
    And VPP is running in namespace "r4"
    # As over MPLS: nobody is there to give r1 and r4 other routes, and r3
    # keeps them as neighbours.
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r4"
    And I run VPP command "clear trace" in namespace "r3"
    And I run VPP command "trace add memif-input 100" in namespace "r3"
    And I stop zebra-rs in namespace "r2"
    And I stop VPP in namespace "r2"
    Then VPP command "show hardware-interfaces memif1/0" in namespace "r1" should eventually contain "down"
    # The entry of the nexthop forwards by the policy of the backup, and
    # with it every route through the nexthop.
    And VPP command "show ip6 fib table 0 2001:db8:4::/64" in namespace "r1" should eventually contain "Segments:< fcbb:bbbb:3:e00"
    And VPP command "show ip6 fib table 0 fcbb:bbbb:4::/48" in namespace "r1" should eventually contain "Segments:< fcbb:bbbb:3:e00"
    And VPP command "show ip6 fib table 0 2001:db8:1::/64" in namespace "r4" should eventually contain "memif1/0"
    # The hosts reach each other the long way round.
    And ping from "h1" to "2001:db8:4::2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed
    # r3 got the packet for its End.X SID, with the address of h2 as the
    # segment behind it, and sent it to r4 for that address.
    And VPP command "show trace max 100" in namespace "r3" should contain "2001:db8:1::2 -> fcbb:bbbb:3:e00"
    And VPP command "show trace max 100" in namespace "r3" should contain "Behavior: IPv6 L3 xconnect"
    And VPP command "show trace max 100" in namespace "r3" should contain "2001:db8:1::2 -> 2001:db8:4::2"
    And VPP command "show errors" in namespace "r1" should contain "sr-pl-rewrite-insert"
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: zebra-rs starts again, and the routes of the ring without r2 take the place of the repairs
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r4"
    When I start zebra-rs in namespace "r1" sweeping leftovers after 10 seconds
    And I start zebra-rs in namespace "r4" sweeping leftovers after 10 seconds
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r4.yaml" to namespace "r4"
    Then VPP command "show cradle" in namespace "r1" should eventually contain ", 2 sessions"
    And isis neighbor in namespace "r1" at level 2 on interface "e1" should be up
    # What is left is a line, and no route has a repair. The nexthops
    # with a backup and the policy of the repair go when the resync ends.
    And VPP command "show ip6 fib table 0 2001:db8:4::/64" in namespace "r1" should eventually contain "attached-nexthop"
    And VPP command "show ip6 fib table 0 2001:db8:4::/64" in namespace "r1" should contain "memif2/0"
    And VPP command "show cradle nexthops" in namespace "r1" should eventually not contain "backup"
    And VPP command "show cradle nexthops" in namespace "r1" should eventually not contain "insert"
    And VPP command "show cradle" in namespace "r1" should eventually not contain "with their backup in the FIB"
    And ping from "h1" to "2001:db8:4::2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "r4" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r3"
    And I stop zebra-rs in namespace "r4"
    And I stop VPP in namespace "r1"
    And I stop VPP in namespace "r3"
    And I stop VPP in namespace "r4"
    And I delete namespace "h1"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r3"
    And I delete namespace "r4"
    And I delete namespace "h2"
    Then the test environment should be clean

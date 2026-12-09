@vpp_tilfa_mpls @vpp_cradle @vpp
Feature: TI-LFA over SR-MPLS with VPP as the forwarding plane
  Phase 6 ("Remainder") of docs/design/vpp-zebra-rs-plan.md, the fast
  reroute: a nexthop with a backup. IS-IS of zebra-rs computes for a
  route the way it would take if the next router were gone (TI-LFA,
  RFC 9855), and gives the cradle plugin of VPP the nexthop of the route
  with that of the repair as its backup (`SetNexthop` with `backup_id`).
  The backup is for the time between a failure and the new routes of
  IS-IS, so it is VPP which has to switch, on its own: the plugin makes
  an entry in a table of its own for the nexthop, with the path of the
  backup behind that of the nexthop, and the routes go through that
  entry. When the interface of the nexthop goes down VPP takes the other
  path, for every route through the nexthop at once.

  Prerequisite: a VPP with the cradle plugin, as for the tag @vpp_cradle,
  and the mpls_router module of Linux.

  Test Topology:
  ```
   h1 ──tap── e2 r1 [VPP] e0 ──────memif────── e0 [VPP] r2
   10.1.1.2      10.1.1.1    10.0.12.1    10.0.12.2     e1 10.0.24.2
                 e1 10.0.13.1                            │
                 │                                     memif
               memif                                     │
                 │                                      e1 10.0.24.1
                 e0 10.0.13.2                            r4 [VPP] e2 ──tap── h2
                 r3 [VPP] e1 ───memif, metric 100─── e0           10.1.4.1   10.1.4.2
                          10.0.34.1          10.0.34.2
  ```

  - Each router is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs. IS-IS level 2 with SR-MPLS and
    `fast-reroute: ti-lfa` on all four. loop0 of rN is 192.168.1.N with
    the node SID 1600N.
  - Every link has metric 10 but the one between r3 and r4, which has
    100: r1 and r4 reach each other through r2, and r3 is no way round
    that IS-IS would take while r2 is there.
  - The repair of r1 for what goes through r2 to r4 is to r3, under the
    node SID of r3 and the adjacency SID of r3 for its link to r4. r3 is
    the neighbour, so it gets a packet under its own node SID: the label
    is one it pops to look at what is under it.
  - The loopback of a router is a tap in Linux, where an interface of VPP
    is no loopback. zebra-rs installs the label of a node SID on a host
    prefix whatever the interface is.

  Config files:
  - r1.yaml … r4.yaml: IS-IS with SR-MPLS and TI-LFA, and `system cradle`.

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
    And I add address "10.1.1.2/24" to interface "eth0" in namespace "h1"
    And I add route "default" via "10.1.1.1" in namespace "h1"
    And I add address "10.1.4.2/24" to interface "eth0" in namespace "h2"
    And I add route "default" via "10.1.4.1" in namespace "h2"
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
    And VPP is running in namespace "r3"
    And VPP is running in namespace "r4"
    # What IS-IS computed on r1 for what goes through r2 to r4: to r3,
    # under the node SID of r3 and its adjacency SID to r4, and for the
    # loopback of r4 its node SID under those.
    # r3 gives its two adjacency SIDs out in the order its neighbours came
    # up: the one for r4 is 15000 or 15001.
    Then show command "show isis route detail" in namespace "r1" should eventually contain "Labels imposed { 16003 1500"
    And show command "show isis route detail" in namespace "r1" should eventually contain " 16004 }"
    # In VPP: the nexthop of the repair, and the nexthop of the route with
    # it as its backup. No route names the first.
    And VPP command "show cradle nexthops" in namespace "r1" should eventually contain "via 10.0.13.2 ifindex 8 labels 16003 1500"
    And VPP command "show cradle nexthops" in namespace "r1" should eventually contain " 16004 pipe, 0 routes"
    And VPP command "show cradle nexthops" in namespace "r1" should eventually contain "via 10.0.12.2 ifindex 7 labels 16004 pipe backup"
    And VPP command "show cradle nexthops" in namespace "r1" should eventually contain ", in the FIB, 1 routes"
    And VPP command "show cradle" in namespace "r1" should eventually contain "2 with their backup in the FIB, 0 routes without one"
    # The route goes through the entry of the nexthop and its backup, an
    # address in a table of the plugin, and forwards by the nexthop: to
    # r2, under the node SID of r4.
    And VPP command "show ip fib 192.168.1.4/32" in namespace "r1" should eventually contain "recursive"
    And VPP command "show ip fib 192.168.1.4/32" in namespace "r1" should contain "via fd00::"
    And VPP command "show ip fib 192.168.1.4/32" in namespace "r1" should contain "mpls-label[@2]:[16004:255:0:eos]"
    And VPP command "show ip fib 192.168.1.4/32" in namespace "r1" should contain "mpls via 10.0.12.2 memif1/0"
    # The prefix of the host has no SID: to r2 as it is.
    And VPP command "show ip fib 10.1.4.0/24" in namespace "r1" should eventually contain "recursive"
    And VPP command "show ip fib 10.1.4.0/24" in namespace "r1" should contain "ipv4 via 10.0.12.2 memif1/0"
    # A route whose next router is where it ends has no repair, and is as
    # it was: no router is left to go round.
    And VPP command "show ip fib 192.168.1.2/32" in namespace "r1" should eventually contain "attached-nexthop"
    # r4 has repairs the other way: to r3 over the link no route takes.
    And VPP command "show cradle nexthops" in namespace "r4" should eventually contain "via 10.0.24.2 ifindex 8 labels 16001 pipe backup"
    And VPP command "show ip fib 10.1.1.0/24" in namespace "r4" should eventually contain "recursive"
    # r3 takes a packet under its own node SID: the label of a host prefix
    # on its loopback, which is a tap in Linux. What is under it is looked
    # up, a label as a label and a packet as a packet.
    And command "ip -f mpls route" in namespace "r3" should eventually contain "16003 via inet 192.168.1.3 dev loop0"
    And VPP command "show mpls fib 16003" in namespace "r3" should eventually contain "unicast lookup in MPLS-VRF:0"
    And VPP command "show mpls fib 16003" in namespace "r3" should contain "cradle-mpls-pop-ip"
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "r3" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "r4" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The hosts reach each other through r2
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    And VPP is running in namespace "r4"
    Then ping from "h1" to "10.1.4.2" should eventually succeed
    And ping from "h2" to "10.1.1.2" should eventually succeed
    When I run VPP command "clear trace" in namespace "r2"
    And I run VPP command "trace add memif-input 100" in namespace "r2"
    Then ping from "h1" to "10.1.4.2" should succeed
    And VPP command "show trace max 100" in namespace "r2" should contain "10.1.1.2 -> 10.1.4.2"

  Scenario: When r2 is gone VPP takes the repairs on its own, with no zebra-rs on r1 and r4
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r3"
    And VPP is running in namespace "r4"
    # The harness stops a zebra-rs with SIGKILL: VPP keeps what it was
    # given, and nobody is there to give r1 and r4 other routes. Their
    # hellos said a long hold time, so r3 keeps them as neighbours.
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r4"
    And I run VPP command "clear trace" in namespace "r3"
    And I run VPP command "trace add memif-input 100" in namespace "r3"
    # r2 goes, with its VPP: the links of r1 and r4 to it are down.
    And I stop zebra-rs in namespace "r2"
    And I stop VPP in namespace "r2"
    Then VPP command "show hardware-interfaces memif1/0" in namespace "r1" should eventually contain "down"
    # The entries of the nexthops forward by the backups, and with them
    # every route through them.
    And VPP command "show ip fib 192.168.1.4/32" in namespace "r1" should eventually contain "[16003:255:0:neos][1500"
    And VPP command "show ip fib 192.168.1.4/32" in namespace "r1" should contain ":255:0:neos][16004:255:0:eos]"
    And VPP command "show ip fib 192.168.1.4/32" in namespace "r1" should contain "mpls via 10.0.13.2 memif2/0"
    And VPP command "show ip fib 10.1.4.0/24" in namespace "r1" should eventually contain "[16003:255:0:neos][1500"
    And VPP command "show ip fib 10.1.4.0/24" in namespace "r1" should contain "mpls via 10.0.13.2 memif2/0"
    And VPP command "show ip fib 10.1.1.0/24" in namespace "r4" should eventually contain "ipv4 via 10.0.34.1 memif1/0"
    # The hosts reach each other the long way round.
    And ping from "h1" to "10.1.4.2" should eventually succeed
    And ping from "h2" to "10.1.1.2" should eventually succeed
    # r3 got the packet under its own node SID and under its adjacency
    # SID, and sent it to r4 without a label.
    And VPP command "show trace max 100" in namespace "r3" should contain "label 16003 ttl 255"
    And VPP command "show trace max 100" in namespace "r3" should contain "lookup-mpls-dst"
    And VPP command "show trace max 100" in namespace "r3" should contain "10.1.1.2 -> 10.1.4.2"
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
    # What is left is a line, r1, r3, r4: every route has one way and no
    # repair. The nexthops with a backup were not set again and go when
    # the resync ends, and their entries with them.
    And VPP command "show ip fib 10.1.4.0/24" in namespace "r1" should eventually contain "attached-nexthop"
    And VPP command "show ip fib 10.1.4.0/24" in namespace "r1" should contain "10.0.13.2 memif2/0"
    And VPP command "show cradle nexthops" in namespace "r1" should eventually not contain "backup"
    And VPP command "show cradle" in namespace "r1" should eventually not contain "with their backup in the FIB"
    And ping from "h1" to "10.1.4.2" should eventually succeed
    And ping from "h2" to "10.1.1.2" should eventually succeed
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

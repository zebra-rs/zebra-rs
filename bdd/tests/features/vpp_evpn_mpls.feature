@vpp_evpn_mpls @vpp_cradle @vpp
Feature: EVPN over MPLS with VPP as the forwarding plane of every PE
  Phase 4 ("L2 and single-homed EVPN") of docs/design/vpp-zebra-rs-plan.md,
  EVPN with the encapsulation of RFC 7432, which Linux cannot forward at
  all: it has nothing which takes a label off and gives the frame under it
  to a bridge. zebra-rs takes a label for the EVPN instance and gives the
  cradle plugin of VPP that label with the bridge domain it is popped into
  (`AddIlm`, pop-l2), and for each other PE its address and its label: as
  where the flooded frames go (`AddReplSlot`) and as where an address is
  (`AddFdbRemote`). VPP has an MPLS tunnel for each PE in the bridge
  domain, which sends a frame to the address of the PE under its label, by
  the route to that address and under the label of that route.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_cradle, and the
  mpls_router module of Linux, as for every feature with labels.

  Test Topology:
  ```
   h1 10.0.0.1          h2 10.0.0.2          h3 10.0.0.3
   eth0                 eth0                 eth0
    │ tap                │ tap                │ tap
   e1                   e1                   e1
   pe1 [VPP] e0 ─memif─ e0 pe2 [VPP] e2 ─memif─ e0 pe3 [VPP]
       10.0.12.1    10.0.12.2    10.0.23.1    10.0.23.2
   loop0 192.168.1.1    loop0 192.168.1.2    loop0 192.168.1.3
   node SID 16001       node SID 16002       node SID 16003
            bridge domain 100 = EVPN instance 100, on all three
  ```

  - Each PE is one namespace with one VPP, the linux-cp taps of its
    interfaces, the Linux bridge br100 with e1 in it, and one zebra-rs.
    IS-IS level 2 with SR-MPLS runs along the line, and iBGP EVPN between
    every two loopbacks.
  - pe1 and pe3 reach each other through pe2, under two labels: the node
    SID of the other and the label of the instance. pe2 takes the first
    off (penultimate hop popping).
  - pe2 is the neighbour of both, and IS-IS has no label to a neighbour's
    own address: zebra-rs gives the route to it without one. VPP sends
    nothing which has a label by a route which has none, so the plugin
    marks such a route as what it is, the end of a label-switched path
    (the implicit null label), and a frame to pe2 goes under the label of
    the instance alone.
  - A frame which comes in under the label of the instance says nothing of
    the PE it is from. It comes into the bridge domain at an interface
    which is there for that, in the group of the tunnels: it goes to the
    ports, and to no other PE.

  Config files:
  - pe1.yaml, pe2.yaml, pe3.yaml: IS-IS with a node SID, `e1` as a port of the engine, the EVPN instance 100 of the bridge br100 with `encapsulation mpls`, and `system cradle`.

  Scenario: Three VPP routers come up and zebra-rs finds the plugin
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "h2"
    And I create namespace "h3"
    And I create namespace "pe1"
    And I create namespace "pe2"
    And I create namespace "pe3"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I start VPP with the cradle plugin in namespace "pe3"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe2" interface "e2" to VPP in namespace "pe3" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "h2" interface "eth0" with a tap
    And I connect VPP in namespace "pe3" interface "e1" to namespace "h3" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "pe2"
    And I create VPP loopback "loop0" in namespace "pe3"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe3"
    # Addresses the feature can name.
    And I execute "ip link set eth0 address 00:00:5e:00:53:01" in namespace "h1"
    And I add address "10.0.0.1/24" to interface "eth0" in namespace "h1"
    And I execute "ip link set eth0 address 00:00:5e:00:53:02" in namespace "h2"
    And I add address "10.0.0.2/24" to interface "eth0" in namespace "h2"
    And I execute "ip link set eth0 address 00:00:5e:00:53:03" in namespace "h3"
    And I add address "10.0.0.3/24" to interface "eth0" in namespace "h3"
    And I execute "ip link add br100 type bridge" in namespace "pe1"
    And I execute "ip link set br100 up" in namespace "pe1"
    And I execute "ip link set e1 master br100" in namespace "pe1"
    And I execute "ip link add br100 type bridge" in namespace "pe2"
    And I execute "ip link set br100 up" in namespace "pe2"
    And I execute "ip link set e1 master br100" in namespace "pe2"
    And I execute "ip link add br100 type bridge" in namespace "pe3"
    And I execute "ip link set br100 up" in namespace "pe3"
    And I execute "ip link set e1 master br100" in namespace "pe3"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "pe2" should eventually contain "listening"
    And VPP command "show cradle" in namespace "pe3" should eventually contain "listening"
    When I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I start zebra-rs in namespace "pe3"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pe2.yaml" to namespace "pe2"
    And I apply config "pe3.yaml" to namespace "pe3"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe3" should eventually contain ", 1 sessions"

  Scenario: The label of the instance and a tunnel to each other PE are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    Then isis neighbor in namespace "pe1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "pe3" at level 2 on interface "e0" should be up
    And show command "show bgp summary" in namespace "pe2" should eventually contain "Established"
    # The bridge of Linux which the instance names is the bridge domain.
    And VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e1: tap1, bridge domain 100"
    # The label zebra-rs took for the instance. The frame under it comes in
    # at an interface which the bridge domain has for that, in the group
    # of the tunnels.
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "PMSI: ingress-replication endpoint:192.168.1.1 label:24000"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "1 labels at loop1"
    And VPP command "show mpls fib 24000" in namespace "pe1" should eventually contain "loop1-rx-dpo: ethernet"
    And VPP command "show mode" in namespace "pe1" should contain "l2 bridge loop1 bd_id 100 shg 1"
    # Each other PE with its label, from its inclusive multicast route: an
    # MPLS tunnel in the bridge domain, which the flooded frames go to.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "PE 192.168.1.2 label 24000: mpls-tunnel"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "PE 192.168.1.3 label 24000: mpls-tunnel"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "a slot, flooded to"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "PE 192.168.1.1 label 24000: mpls-tunnel"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "PE 192.168.1.3 label 24000: mpls-tunnel"
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "PE 192.168.1.1 label 24000: mpls-tunnel"
    # pe3 is behind pe2: the route to it has the label of IS-IS, and the
    # tunnel puts the label of the instance under that one.
    And VPP command "show ip fib 192.168.1.3/32" in namespace "pe1" should eventually contain "labels:[[16003 pipe"
    And VPP command "show mpls tunnel" in namespace "pe1" should eventually contain "[16003:255:0:neos]"
    And VPP command "show mpls tunnel" in namespace "pe1" should contain "[24000:255:0:eos]"
    And VPP command "show mpls fib 16003" in namespace "pe2" should eventually contain "labels:[[pop pipe"
    # pe2 is the neighbour: zebra-rs gives the route to it without a label,
    # and the plugin says what such a route is.
    And VPP command "show cradle nexthops" in namespace "pe1" should contain "via 10.0.12.2 ifindex"
    And VPP command "show ip fib 192.168.1.2/32" in namespace "pe1" should eventually contain "labels:[[implicit-null pipe"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe3" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The hosts reach each other, the neighbour under one label and the PE behind it under two
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    Then ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h1" to "10.0.0.3" should eventually succeed
    And ping from "h2" to "10.0.0.3" should eventually succeed
    And ping from "h3" to "10.0.0.1" should eventually succeed
    # What VPP learned on its port zebra-rs advertised, with the label of
    # the instance, and the others have it behind this PE.
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 00:00:5e:00:53:01 learned at tap1"
    And show command "show bgp evpn" in namespace "pe3" should eventually contain "[2]:[0]:[48]:[00:00:5e:00:53:01]"
    And VPP command "show cradle fdb" in namespace "pe3" should eventually contain "bridge domain 100: 00:00:5e:00:53:01 at PE 192.168.1.1 label 24000"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 00:00:5e:00:53:02 at PE 192.168.1.2 label 24000"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 00:00:5e:00:53:03 at PE 192.168.1.3 label 24000"
    # VPP put the labels on and took them off.
    And VPP command "show errors" in namespace "pe1" should contain "MPLS output packets encapsulated"
    And VPP command "show errors" in namespace "pe3" should contain "MPLS input packets decapsulated"
    # What comes in under the label goes to the ports alone: pe2 gives a
    # flooded frame of pe1 to h2 and not on to pe3, which has it from pe1.
    And VPP command "show mode" in namespace "pe2" should contain "l2 bridge loop1 bd_id 100 shg 1"
    And command "ping -c 3 -W 1 10.0.0.3" in namespace "h1" should not contain "DUP"
    And VPP command "show cradle" in namespace "pe1" should contain "2 tunnels, 2 made, 0 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A PE whose routes are withdrawn is flooded to no more, and its tunnel goes
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    # pe3 closes its session to pe1: every route of pe3 is withdrawn there.
    When I apply command "set router bgp neighbor 192.168.1.1 enabled false" in namespace "pe3"
    # zebra-rs deletes the slot of the PE without its label, and what was
    # behind it.
    Then VPP command "show cradle l2" in namespace "pe1" should eventually not contain "PE 192.168.1.3"
    And VPP command "show cradle" in namespace "pe1" should contain "DelReplSlot      1"
    And VPP command "show cradle" in namespace "pe1" should eventually contain "1 tunnels, 2 made, 1 removed, 0 failed"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually not contain "00:00:5e:00:53:03"
    And VPP command "show cradle l2" in namespace "pe3" should eventually not contain "PE 192.168.1.1"
    # The PE in between still has both, and h1 still reaches h2.
    And VPP command "show cradle l2" in namespace "pe1" should contain "PE 192.168.1.2 label 24000: mpls-tunnel"
    And ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h1" to "10.0.0.3" should fail
    # The session is back: so are the slot, the address and the tunnel.
    When I apply command "set router bgp neighbor 192.168.1.1 enabled true" in namespace "pe3"
    Then VPP command "show cradle l2" in namespace "pe1" should eventually contain "PE 192.168.1.3 label 24000: mpls-tunnel"
    And VPP command "show cradle" in namespace "pe1" should eventually contain "2 tunnels, 3 made, 1 removed, 0 failed"
    And ping from "h1" to "10.0.0.3" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe3" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A zebra-rs that is killed and starts again says the label and the PEs again, and VPP keeps its tunnels
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    # The harness stops a zebra-rs with SIGKILL: what it gave VPP stays.
    When I stop zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe1"
    And I apply config "pe1.yaml" to namespace "pe1"
    # The new zebra-rs begins a resync: VPP removes nothing.
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 2 sessions"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[2]:[0]:[48]:[00:00:5e:00:53:03]"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "PE 192.168.1.3 label 24000: mpls-tunnel"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "PE 192.168.1.2 label 24000: mpls-tunnel"
    And VPP command "show cradle l2" in namespace "pe1" should contain "1 labels at loop1"
    And ping from "h1" to "10.0.0.3" should eventually succeed
    And ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h3" to "10.0.0.1" should eventually succeed
    # The tunnels are the ones the last zebra-rs made.
    And VPP command "show cradle" in namespace "pe1" should contain "2 tunnels, 3 made, 1 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe1" should contain "flushes:       0,"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I stop zebra-rs in namespace "pe3"
    And I stop VPP in namespace "pe1"
    And I stop VPP in namespace "pe2"
    And I stop VPP in namespace "pe3"
    And I delete namespace "h1"
    And I delete namespace "h2"
    And I delete namespace "h3"
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    And I delete namespace "pe3"
    Then the test environment should be clean

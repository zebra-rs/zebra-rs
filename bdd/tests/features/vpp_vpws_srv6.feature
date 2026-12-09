@vpp_vpws_srv6 @vpp_cradle @vpp
Feature: EVPN VPWS over SRv6 with VPP as the forwarding plane
  Phase 5 ("Forwarding plugin") of docs/design/vpp-zebra-rs-plan.md, the
  VPWS part over SRv6: a `vpws` service of zebra-rs is a wire between a
  port of this PE and a port of one other PE (RFC 8214), as in the
  features of the tags @vpp_vpws_vxlan and @vpp_vpws_mpls. With
  `encapsulation srv6` each PE takes a SID of its locator for the service
  and advertises it (RFC 9252): End.DX2, and End.DX2V for the service of
  one VLAN. From the route of the other end zebra-rs tells the cradle
  plugin of VPP to cross-connect the port (`AddXconnect`), with the SID
  of the other PE and the SID of this one. VPP forwards: the plugin
  connects the port to an interface of its own which puts each frame in
  an IPv6 packet to the SID of the other PE, and makes the SID of this PE
  one of VPP, which gives the frame in a packet to it to the port. No
  address is looked at or learned.

  Prerequisite: a VPP with the cradle plugin, as for the tag @vpp_cradle.

  Test Topology:
  ```
   h1              pe1                                 pe2              h2
   eth0 ───tap──── e1 [VPP] e0 ───────memif─────── e0 [VPP] e1 ───tap──── eth0
   10.0.0.1/24        2001:db8:12::1/64   2001:db8:12::2/64            10.0.0.2/24
   eth0.30            loop0 2001:db8::1   loop0 2001:db8::2            eth0.30
   10.0.30.1/24       fcbb:bbbb:1::/48    fcbb:bbbb:2::/48             10.0.30.2/24
       eline1: all of e1, instance 100, pe1 101 ⇄ pe2 102
       eline2: VLAN 30 of e1, instance 200, pe1 201 ⇄ pe2 202
  ```

  - Each PE is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs.
  - IS-IS with SRv6 gives each PE the route to the locator of the other.
  - iBGP EVPN between the loopbacks.
  - Of the locator of a PE, function 0x40 is the SID of eline1 and 0x41
    the SID of eline2.

  Config files:
  - pe1.yaml, pe2.yaml: the two `vpws` services with `encapsulation srv6`, IS-IS and `system cradle`.

  Scenario: Two VPP routers come up and zebra-rs finds the plugin
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "h2"
    And I create namespace "pe1"
    And I create namespace "pe2"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "h2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "pe2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe2"
    And I add address "10.0.0.1/24" to interface "eth0" in namespace "h1"
    And I add address "10.0.0.2/24" to interface "eth0" in namespace "h2"
    And I execute "ip link add link eth0 name eth0.30 type vlan id 30" in namespace "h1"
    And I execute "ip addr add 10.0.30.1/24 dev eth0.30" in namespace "h1"
    And I execute "ip link set dev eth0.30 up" in namespace "h1"
    And I execute "ip link add link eth0 name eth0.30 type vlan id 30" in namespace "h2"
    And I execute "ip addr add 10.0.30.2/24 dev eth0.30" in namespace "h2"
    And I execute "ip link set dev eth0.30 up" in namespace "h2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "pe2" should eventually contain "listening"
    When I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pe2.yaml" to namespace "pe2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"

  Scenario: The two wires are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    Then isis neighbor in namespace "pe1" at level 2 on interface "e0" should be up
    And BGP session in "pe1" to "2001:db8::2" should eventually be "Established"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[1]:[00:00:00:00:00:00:00:00:00:00]:[102]"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[1]:[00:00:00:00:00:00:00:00:00:00]:[202]"
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[1]:[00:00:00:00:00:00:00:00:00:00]:[101]"
    # From that route: the port connected to what sends to the SID the
    # other PE advertised, and the SID of this PE for what comes back.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1: to SID fcbb:bbbb:2:40::, cradle-relay"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1 VLAN 30: to SID fcbb:bbbb:2:41::, cradle-relay"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1: to SID fcbb:bbbb:1:40::, cradle-relay"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1 VLAN 30: to SID fcbb:bbbb:1:41::, cradle-relay"
    And VPP command "show cradle l2" in namespace "pe1" should contain ", back to SID fcbb:bbbb:1:40::"
    And VPP command "show cradle l2" in namespace "pe1" should contain ", back to SID fcbb:bbbb:1:41::"
    # In VPP: the port and the sub-interface of the VLAN, which the plugin
    # made, are each connected to a relay of the plugin, which is of no
    # bridge domain and sends to the SID,
    And VPP command "show mode" in namespace "pe1" should contain "l2 xconnect tap1 cradle-relay"
    And VPP command "show mode" in namespace "pe1" should contain "l2 xconnect tap1.30 cradle-relay"
    And VPP command "show cradle relays" in namespace "pe1" should contain ": to SID fcbb:bbbb:2:40::"
    And VPP command "show cradle relays" in namespace "pe1" should contain ": to SID fcbb:bbbb:2:41::"
    # by the route IS-IS has to the locator of the other PE.
    And VPP command "show ip6 fib fcbb:bbbb:2:40::" in namespace "pe1" should eventually contain "fcbb:bbbb:2::/48"
    # The SIDs of this PE are SIDs of VPP, which the plugin made with the
    # cross-connects: zebra-rs did not set them as it sets its other SIDs.
    And VPP command "show cradle sids" in namespace "pe1" should contain "SID fcbb:bbbb:1:40::/128 End.DX2 of a cross-connect, at cradle-relay"
    And VPP command "show cradle sids" in namespace "pe1" should contain "SID fcbb:bbbb:1:41::/128 End.DX2V of a cross-connect, at cradle-relay"
    And VPP command "show sr localsids" in namespace "pe1" should contain "Cross-connect: of tap1"
    And VPP command "show sr localsids" in namespace "pe1" should contain "Cross-connect: of tap1.30"
    And VPP command "show ip6 fib fcbb:bbbb:1:41::/128" in namespace "pe1" should contain "cradle-srv6-end-dt2: cross-connect, at cradle-relay"
    # linux-cp is set to make a device of Linux for a sub-interface of VPP.
    # For this one it made none: Linux gets nothing of what is on a wire.
    And command "ip -br link" in namespace "pe1" should not contain "e1.30"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The hosts reach each other through the wires, and VPP learns no address
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # All of the port: untagged frames, ARP and all.
    Then ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h2" to "10.0.0.1" should eventually succeed
    # VLAN 30 of the same port, on the other wire. The tag crosses.
    And ping from "h1" to "10.0.30.2" should eventually succeed
    And ping from "h2" to "10.0.30.1" should eventually succeed
    # VPP is what put the frames in packets and took them out,
    And VPP command "show errors" in namespace "pe1" should contain "frames sent on"
    And VPP command "show errors" in namespace "pe2" should contain "frames sent on"
    # and it looked at no address to do so: a wire has no table.
    And VPP command "show l2fib all" in namespace "pe1" should contain "no l2fib entries"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually not contain "learned"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: An end which is withdrawn takes the wire with it, and the port is routed again
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # pe2 closes its session: its routes are withdrawn at pe1.
    When I apply command "set router bgp neighbor 2001:db8::1 enabled false" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe1" should eventually not contain "cross-connect"
    And VPP command "show cradle" in namespace "pe1" should contain "DelXconnect      2"
    # The port is an interface as any other again, the sub-interface which
    # was made for the VLAN is gone, and so are the relays and the SIDs.
    And VPP command "show mode" in namespace "pe1" should contain "l3 tap1"
    And VPP command "show mode" in namespace "pe1" should eventually not contain "xconnect"
    And VPP command "show interface" in namespace "pe1" should eventually not contain "tap1.30"
    And VPP command "show interface" in namespace "pe1" should eventually not contain "cradle-relay"
    And VPP command "show cradle relays" in namespace "pe1" should contain "relays: 0, 2 added, 2 deleted"
    And VPP command "show cradle sids" in namespace "pe1" should eventually not contain "End.DX2"
    And VPP command "show sr localsids" in namespace "pe1" should eventually not contain "Cross-connect"
    And ping from "h1" to "10.0.0.2" should fail
    # The session is back, and so are both wires.
    When I apply command "set router bgp neighbor 2001:db8::1 enabled true" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1: to SID fcbb:bbbb:2:40::, cradle-relay"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1 VLAN 30: to SID fcbb:bbbb:2:41::, cradle-relay"
    And VPP command "show cradle relays" in namespace "pe1" should eventually contain "relays: 2, 4 added, 2 deleted"
    And ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h1" to "10.0.30.2" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A zebra-rs that is killed and starts again says the wires again
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The harness stops a zebra-rs with SIGKILL: the cross-connects stay in
    # VPP, with their relays and their SIDs.
    When I stop zebra-rs in namespace "pe1"
    Then VPP command "show cradle l2" in namespace "pe2" should eventually not contain "cross-connect"
    And VPP command "show cradle l2" in namespace "pe1" should contain "cross-connect e1: to SID fcbb:bbbb:2:40::"
    And VPP command "show cradle sids" in namespace "pe1" should contain "End.DX2 of a cross-connect"
    When I start zebra-rs in namespace "pe1"
    And I apply config "pe1.yaml" to namespace "pe1"
    # The new zebra-rs begins a resync, and says both wires again once it
    # has the routes of pe2 again: VPP has a wire for each service, to the
    # SID of pe2 and back to a SID of this PE, and flushed nothing.
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 2 sessions"
    And BGP session in "pe1" to "2001:db8::2" should eventually be "Established"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1: to SID fcbb:bbbb:1:"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1 VLAN 30: to SID fcbb:bbbb:1:"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1: to SID fcbb:bbbb:2:40::, cradle-relay"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1 VLAN 30: to SID fcbb:bbbb:2:41::, cradle-relay"
    And VPP command "show cradle" in namespace "pe1" should contain "flushes:       0,"
    And ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h1" to "10.0.30.2" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I stop VPP in namespace "pe1"
    And I stop VPP in namespace "pe2"
    And I delete namespace "h1"
    And I delete namespace "h2"
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    Then the test environment should be clean

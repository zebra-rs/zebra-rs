@vpp_vpws_mpls @vpp_cradle @vpp
Feature: EVPN VPWS over MPLS with VPP as the forwarding plane of the PEs and of the router between them
  Phase 4 ("L2 and single-homed EVPN") of docs/design/vpp-zebra-rs-plan.md,
  the VPWS part over MPLS: a `vpws` service of zebra-rs is a wire between a
  port of this PE and a port of one other PE (RFC 8214). With
  `encapsulation mpls` each PE takes a label for the service and
  advertises it. From the route of the other end zebra-rs tells the cradle
  plugin of VPP to cross-connect the port (`AddXconnect`), with the
  address and the label of the other PE and the label of this one. VPP
  forwards: the plugin connects the port to an MPLS tunnel of VPP which
  carries frames, and gives what comes under the label of this PE to the
  port. No address is looked at or learned.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_cradle.

  Test Topology:
  ```
   h1              pe1                     p                      pe2              h2
   eth0 ───tap──── e1 [VPP] e0 ──memif── e0 [VPP] e2 ──memif── e0 [VPP] e1 ───tap──── eth0
   10.0.0.1/24        10.0.13.1/30   10.0.13.2/30 10.0.23.1/30   10.0.23.2/30      10.0.0.2/24
   eth0.30            loop0 192.168.1.1  loop0 192.168.1.3  loop0 192.168.1.2      eth0.30
   10.0.30.1/24       SID index 1        SID index 3        SID index 2            10.0.30.2/24
       eline1: all of e1, instance 100, pe1 101 ⇄ pe2 102
       eline2: VLAN 30 of e1, instance 200, pe1 201 ⇄ pe2 202
  ```

  - Each router is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs.
  - IS-IS with segment routing gives each router the label of each loop0.
    p has no BGP: it switches the label of a PE, and takes it off before
    that PE.
  - iBGP EVPN between the loopbacks of the PEs.

  Config files:
  - pe1.yaml, pe2.yaml: the two `vpws` services with `encapsulation mpls`, IS-IS and `system cradle`.
  - p.yaml: IS-IS and `system cradle`.

  Scenario: Three VPP routers come up and zebra-rs finds the plugin
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "h2"
    And I create namespace "pe1"
    And I create namespace "p"
    And I create namespace "pe2"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "p"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "p" interface "e0" with memif
    And I connect VPP in namespace "p" interface "e2" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "h2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "p"
    And I create VPP loopback "loop0" in namespace "pe2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "p"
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

  Scenario: The two wires are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "p"
    And VPP is running in namespace "pe2"
    Then isis neighbor in namespace "pe1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "pe2" at level 2 on interface "e0" should be up
    # The session between the loopbacks, and the route of the other end of
    # each service: the Ethernet tag is the number the other PE gave it.
    And show command "show bgp summary" in namespace "pe1" should eventually contain "Established"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[1]:[00:00:00:00:00:00:00:00:00:00]:[102]"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[1]:[00:00:00:00:00:00:00:00:00:00]:[202]"
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[1]:[00:00:00:00:00:00:00:00:00:00]:[101]"
    # From that route: the port connected to a tunnel to the other PE under
    # the label it advertised. zebra-rs took a label for each service, the
    # first two it has to give.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1: to PE 192.168.1.2 label 2400"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1 VLAN 30: to PE 192.168.1.2 label 2400"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1: to PE 192.168.1.1 label 2400"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1 VLAN 30: to PE 192.168.1.1 label 2400"
    And VPP command "show cradle l2" in namespace "pe1" should contain ", back under label 2400"
    # In VPP: the port and the sub-interface of the VLAN, which the plugin
    # made, are each connected to an MPLS tunnel which carries frames,
    And VPP command "show mode" in namespace "pe1" should contain "l2 xconnect tap1 mpls-tunnel"
    And VPP command "show mode" in namespace "pe1" should contain "l2 xconnect tap1.30 mpls-tunnel"
    And VPP command "show mode" in namespace "pe1" should contain "l2 xconnect mpls-tunnel0 tap1"
    # to the address of the other PE: under the label of the service goes
    # the label IS-IS has to that address, as p is in between.
    And VPP command "show mpls tunnel" in namespace "pe1" should contain "via 192.168.1.2 in fib:0"
    And VPP command "show mpls tunnel" in namespace "pe1" should eventually contain "[16002:255:0:neos]"
    And VPP command "show mpls tunnel" in namespace "pe1" should contain "[24000:255:0:eos]"
    And VPP command "show mpls tunnel" in namespace "pe1" should contain "[24001:255:0:eos]"
    And VPP command "show mpls fib 16002" in namespace "p" should eventually contain "labels:[[pop pipe"
    # What comes under a label of this PE is given to the tunnel of that
    # service as a frame which came in there, and so to the port.
    And VPP command "show mpls fib 24000" in namespace "pe1" should contain "-rx-dpo: ethernet"
    And VPP command "show mpls fib 24001" in namespace "pe1" should contain "-rx-dpo: ethernet"
    And VPP command "show cradle" in namespace "pe1" should contain "2 tunnels, 2 made, 0 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe2" should contain "2 tunnels, 2 made, 0 removed, 0 failed"
    # linux-cp is set to make a device of Linux for a sub-interface of VPP.
    # For this one it made none: Linux gets nothing of what is on a wire.
    And command "ip -br link" in namespace "pe1" should not contain "e1.30"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "p" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The hosts reach each other through the wires, and VPP learns no address
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "p"
    And VPP is running in namespace "pe2"
    # All of the port: untagged frames, ARP and all.
    Then ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h2" to "10.0.0.1" should eventually succeed
    # VLAN 30 of the same port, on the other wire. The tag crosses.
    And ping from "h1" to "10.0.30.2" should eventually succeed
    And ping from "h2" to "10.0.30.1" should eventually succeed
    # VPP is what put the labels on the frames, switched them and took
    # them off,
    And VPP command "show errors" in namespace "pe1" should contain "MPLS output packets encapsulated"
    And VPP command "show errors" in namespace "p" should contain "MPLS output packets encapsulated"
    And VPP command "show errors" in namespace "pe2" should contain "MPLS input packets decapsulated"
    # and it looked at no address to do so: a wire has no table.
    And VPP command "show l2fib all" in namespace "pe1" should contain "no l2fib entries"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually not contain "learned"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: An end which is withdrawn takes the wire with it, and the port is routed again
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "p"
    And VPP is running in namespace "pe2"
    # pe2 closes its session: its routes are withdrawn at pe1.
    When I apply command "set router bgp neighbor 192.168.1.1 enabled false" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe1" should eventually not contain "cross-connect"
    And VPP command "show cradle" in namespace "pe1" should contain "DelXconnect      2"
    And VPP command "show cradle" in namespace "pe1" should eventually contain "0 tunnels, 2 made, 2 removed, 0 failed"
    # The port is an interface as any other again, the sub-interface which
    # was made for the VLAN is gone, and so are the labels.
    And VPP command "show mode" in namespace "pe1" should contain "l3 tap1"
    And VPP command "show mode" in namespace "pe1" should eventually not contain "xconnect"
    And VPP command "show interface" in namespace "pe1" should eventually not contain "tap1.30"
    And VPP command "show mpls fib" in namespace "pe1" should eventually not contain "rx-dpo"
    And ping from "h1" to "10.0.0.2" should fail
    # The session is back, and so are both wires.
    When I apply command "set router bgp neighbor 192.168.1.1 enabled true" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1: to PE 192.168.1.2 label 2400"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1 VLAN 30: to PE 192.168.1.2 label 2400"
    And VPP command "show cradle" in namespace "pe1" should eventually contain "2 tunnels, 4 made, 2 removed, 0 failed"
    And ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h1" to "10.0.30.2" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A zebra-rs that is killed and starts again says the wires again, and VPP keeps them
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "p"
    And VPP is running in namespace "pe2"
    # The harness stops a zebra-rs with SIGKILL: the cross-connects stay in
    # VPP, with their tunnels and their labels.
    When I stop zebra-rs in namespace "pe1"
    Then VPP command "show cradle l2" in namespace "pe2" should eventually not contain "cross-connect"
    And VPP command "show cradle l2" in namespace "pe1" should contain "cross-connect e1: to PE 192.168.1.2 label 2400"
    When I start zebra-rs in namespace "pe1"
    And I apply config "pe1.yaml" to namespace "pe1"
    # The new zebra-rs begins a resync. It takes the same labels again and
    # says both wires again once it has the routes of pe2 again: VPP
    # removes nothing and makes nothing.
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 2 sessions"
    And VPP command "show cradle" in namespace "pe1" should eventually contain "AddXconnect      6"
    And VPP command "show cradle" in namespace "pe1" should contain "2 tunnels, 4 made, 2 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe1" should contain "flushes:       0,"
    And VPP command "show mpls fib 24000" in namespace "pe1" should contain "-rx-dpo: ethernet"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1: to PE 192.168.1.1 label 2400"
    And ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h1" to "10.0.30.2" should eventually succeed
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
    And I delete namespace "h2"
    And I delete namespace "pe1"
    And I delete namespace "p"
    And I delete namespace "pe2"
    Then the test environment should be clean

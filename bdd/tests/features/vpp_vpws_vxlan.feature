@vpp_vpws_vxlan @vpp_cradle @vpp
Feature: EVPN VPWS over VXLAN with VPP as the forwarding plane of both PEs
  Phase 4 ("L2 and single-homed EVPN") of docs/design/vpp-zebra-rs-plan.md,
  the VPWS part over VXLAN: a `vpws` service of zebra-rs is a wire between
  a port of this PE and a port of one other PE (RFC 8214). From the route of
  the other end zebra-rs tells the cradle plugin of VPP to cross-connect
  the port (`AddXconnect`), with the VNI the other PE takes the frames
  under, the VNI they come back under, and the address of this VTEP
  (`SetVtepSource`). VPP forwards: the plugin connects the port to a VXLAN
  tunnel and the tunnel to the port, and no address is looked at or learned.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_cradle, and with
  the vxlan plugin, which the harness enables.

  Test Topology:
  ```
   h1                 pe1                          pe2                 h2
   eth0 ─────tap───── e1  [VPP]  e0 ───memif─── e0  [VPP]  e1 ─────tap───── eth0
   10.0.0.1/24            10.0.12.1/30       10.0.12.2/30            10.0.0.2/24
   eth0.30                loop0 192.168.1.1  loop0 192.168.1.2       eth0.30
   10.0.30.1/24                                                      10.0.30.2/24
       eline1: all of e1, instance 100, pe1 101 (VNI 5001) ⇄ pe2 102 (VNI 100)
       eline2: VLAN 30 of e1, instance 200, pe1 201 ⇄ pe2 202, VNI 200
  ```

  - Each PE is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs.
  - eline1 has another VNI on each PE: each sends under the VNI of the
    other. A tunnel of VPP has one VNI, so there are two for the service.
  - eline2 is one VLAN of the same port. VPP has a sub-interface for it,
    which the plugin makes. The tag stays on the frame.
  - iBGP EVPN between the loopbacks, which are the VTEPs. A static route
    leads to the other one.

  Config files:
  - pe1.yaml, pe2.yaml: the two `vpws` services, and `system cradle`.

  Scenario: Two VPP routers come up and zebra-rs finds the plugin
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "pe1"
    And I create namespace "pe2"
    And I create namespace "h2"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "h2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "pe2"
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
    # The session between the loopbacks, and the route of the other end of
    # each service: the Ethernet tag is the number the other PE gave it.
    Then show command "show bgp summary" in namespace "pe1" should eventually contain "Established"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[1]:[00:00:00:00:00:00:00:00:00:00]:[102]"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[1]:[00:00:00:00:00:00:00:00:00:00]:[202]"
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[1]:[00:00:00:00:00:00:00:00:00:00]:[101]"
    # From that route: the address of this VTEP, and the port connected to
    # a tunnel under the VNI of the other PE. What comes back comes under
    # the VNI of this one, which is another: at a second tunnel.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "VTEP source 192.168.1.1"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "VTEP source 192.168.1.2"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1: to VTEP 192.168.1.2 VNI 100, vxlan_tunnel"
    And VPP command "show cradle l2" in namespace "pe1" should contain ", back under VNI 5001 at vxlan_tunnel"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1: to VTEP 192.168.1.1 VNI 5001, vxlan_tunnel"
    And VPP command "show cradle l2" in namespace "pe2" should contain ", back under VNI 100 at vxlan_tunnel"
    # The service of VLAN 30 has one VNI on both PEs, and so one tunnel.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1 VLAN 30: to VTEP 192.168.1.2 VNI 200, vxlan_tunnel"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1 VLAN 30: to VTEP 192.168.1.1 VNI 200, vxlan_tunnel"
    And VPP command "show cradle l2" in namespace "pe1" should contain ", back under VNI 200"
    # In VPP: the port and the sub-interface of the VLAN, which the plugin
    # made, are each connected to a tunnel, and no longer routed.
    And VPP command "show mode" in namespace "pe1" should contain "l2 xconnect tap1 vxlan_tunnel"
    And VPP command "show mode" in namespace "pe1" should contain "l2 xconnect tap1.30 vxlan_tunnel"
    And VPP command "show vxlan tunnel" in namespace "pe1" should contain "src 192.168.1.1 dst 192.168.1.2"
    And VPP command "show vxlan tunnel" in namespace "pe1" should contain "vni 100 "
    And VPP command "show vxlan tunnel" in namespace "pe1" should contain "vni 5001 "
    And VPP command "show vxlan tunnel" in namespace "pe1" should contain "vni 200 "
    And VPP command "show cradle" in namespace "pe1" should contain "3 tunnels, 3 made, 0 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe2" should contain "3 tunnels, 3 made, 0 removed, 0 failed"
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
    # VPP is what put the frames in the tunnels and took them out,
    And VPP command "show errors" in namespace "pe1" should contain "good packets encapsulated"
    And VPP command "show errors" in namespace "pe1" should contain "good packets decapsulated"
    And VPP command "show errors" in namespace "pe2" should contain "good packets decapsulated"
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
    When I apply command "set router bgp neighbor 192.168.1.1 enabled false" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe1" should eventually not contain "cross-connect"
    And VPP command "show cradle" in namespace "pe1" should contain "DelXconnect      2"
    And VPP command "show cradle" in namespace "pe1" should eventually contain "0 tunnels, 3 made, 3 removed, 0 failed"
    # The port is an interface as any other again, and the sub-interface
    # which was made for the VLAN is gone.
    And VPP command "show mode" in namespace "pe1" should contain "l3 tap1"
    And VPP command "show mode" in namespace "pe1" should eventually not contain "xconnect"
    And VPP command "show interface" in namespace "pe1" should eventually not contain "tap1.30"
    And ping from "h1" to "10.0.0.2" should fail
    # The session is back, and so are both wires.
    When I apply command "set router bgp neighbor 192.168.1.1 enabled true" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1: to VTEP 192.168.1.2 VNI 100, vxlan_tunnel"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "cross-connect e1 VLAN 30: to VTEP 192.168.1.2 VNI 200, vxlan_tunnel"
    And VPP command "show cradle" in namespace "pe1" should eventually contain "3 tunnels, 6 made, 3 removed, 0 failed"
    And ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h1" to "10.0.30.2" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A zebra-rs that is killed and starts again says the wires again, and VPP keeps them
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The harness stops a zebra-rs with SIGKILL: the cross-connects stay in
    # VPP, which goes on forwarding what the host sends.
    When I stop zebra-rs in namespace "pe1"
    Then VPP command "show cradle l2" in namespace "pe2" should eventually not contain "cross-connect"
    And VPP command "show cradle l2" in namespace "pe1" should contain "cross-connect e1: to VTEP 192.168.1.2 VNI 100, vxlan_tunnel"
    When I start zebra-rs in namespace "pe1"
    And I apply config "pe1.yaml" to namespace "pe1"
    # The new zebra-rs begins a resync, and says both again once it has
    # the routes of pe2 again: VPP removes nothing and makes nothing.
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 2 sessions"
    And VPP command "show cradle" in namespace "pe1" should eventually contain "AddXconnect      6"
    And VPP command "show cradle" in namespace "pe1" should contain "3 tunnels, 6 made, 3 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe1" should contain "flushes:       0,"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "cross-connect e1: to VTEP 192.168.1.1 VNI 5001, vxlan_tunnel"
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
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    And I delete namespace "h2"
    Then the test environment should be clean

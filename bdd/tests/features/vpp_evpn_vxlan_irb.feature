@vpp_evpn_vxlan_irb @vpp_cradle @vpp
Feature: EVPN symmetric IRB over VXLAN with VPP as the forwarding plane of both PEs
  Phase 4 ("L2 and single-homed EVPN") of docs/design/vpp-zebra-rs-plan.md,
  symmetric IRB (RFC 9135): each PE advertises the subnet of its customer as
  an IP prefix route of EVPN (type 5) with the L3 VNI of the VRF and the
  address of its router. zebra-rs gives the cradle plugin of VPP the VNI
  with the table of the VRF and the address of this router (`SetVni`, l3),
  the address of this VTEP (`SetVtepSource`), and a nexthop which names the
  other VTEP, the VNI and the address of the router there. VPP routes twice:
  the plugin makes a bridge domain of its own for the VNI, with a routed
  interface in the table of the VRF, and a VXLAN tunnel to the other VTEP.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_cradle, and with
  the vxlan plugin, which the harness enables.

  Test Topology:
  ```
   c1               pe1 (VRF cust)                  pe2 (VRF cust)               c2
   eth0 ────tap──── e1  [VPP]  e0 ───memif─── e0  [VPP]  e1 ────tap──── eth0
   10.1.1.2/24      .1      10.0.12.1/30   10.0.12.2/30      .1      10.2.2.2/24
                    loop0 192.168.1.1      loop0 192.168.1.2
                    router 02:00:00:00:01:ff   router 02:00:00:00:02:ff
                          L3 VNI 5000 of the VRF, on both
  ```

  Config files:
  - pe1.yaml, pe2.yaml: VRF cust with `e1` as a port of the engine, the VXLAN device of the L3 VNI in the VRF, the subnet as an IP prefix route of EVPN, and `system cradle`.

  Scenario: Two VPP routers come up and zebra-rs finds the plugin
    Given a clean test environment
    When I create namespace "c1"
    And I create namespace "pe1"
    And I create namespace "pe2"
    And I create namespace "c2"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "c1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "c2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "pe2"
    And I add address "10.1.1.2/24" to interface "eth0" in namespace "c1"
    And I add address "10.2.2.2/24" to interface "eth0" in namespace "c2"
    And I add route "default" via "10.1.1.1" in namespace "c1"
    And I add route "default" via "10.2.2.1" in namespace "c2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "pe2" should eventually contain "listening"
    When I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pe2.yaml" to namespace "pe2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"

  Scenario: The L3 VNI is in VPP with the table of the VRF, and the route of the other PE goes into it
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    Then VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e1: tap1, table 1"
    # The VNI: a bridge domain of the plugin's own with one routed
    # interface, which is in the table of the VRF and has the address of
    # this router.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "VTEP source 192.168.1.1"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "L3 VNI 5000: loop1, bridge domain 16777215 of VPP, table 1, this router 02:00:00:00:01:ff"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "L3 VNI 5000: loop1, bridge domain 16777215 of VPP, table 1, this router 02:00:00:00:02:ff"
    And VPP command "show mode" in namespace "pe1" should contain "l2 bridge loop1 bd_id 16777215 bvi shg 0"
    # The route of the other PE, with the VNI and the address of its router.
    And show command "show bgp summary" in namespace "pe1" should eventually contain "Established"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[5]:[0]:[24]:[10.2.2.0]"
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[5]:[0]:[24]:[10.1.1.0]"
    # From its nexthop: a tunnel of the VNI to the other VTEP, and the
    # router there behind it.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "VTEP 192.168.1.2: vxlan_tunnel0, the router 02:00:00:00:02:ff"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "VTEP 192.168.1.1: vxlan_tunnel0, the router 02:00:00:00:01:ff"
    And VPP command "show vxlan tunnel" in namespace "pe1" should contain "src 192.168.1.1 dst 192.168.1.2"
    And VPP command "show vxlan tunnel" in namespace "pe1" should contain "vni 5000"
    And VPP command "show l2fib all" in namespace "pe1" should contain "02:00:00:00:02:ff"
    And VPP command "show ip neighbor" in namespace "pe1" should contain "02:00:00:00:02:ff loop1"
    # The route in the table of the VRF: to the router at the other VTEP,
    # a frame from this router to that one, through the routed interface.
    And VPP command "show ip fib table 1 10.2.2.0/24" in namespace "pe1" should eventually contain "ipv4 via 192.168.1.2 loop1"
    And VPP command "show ip fib table 1 10.2.2.0/24" in namespace "pe1" should contain "0200000002ff0200000001ff0800"
    And VPP command "show ip fib table 1 10.1.1.0/24" in namespace "pe2" should eventually contain "0200000001ff0200000002ff0800"
    # The address of the VTEP is one of the underlay: the neighbour made no
    # route to it in the table of the customer.
    And VPP command "show ip fib table 1 192.168.1.2/32" in namespace "pe1" should eventually not contain "192.168.1.2/32"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The customers reach each other through the L3 VNI, and VPP is what forwards
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    Then ping from "c1" to "10.2.2.2" should eventually succeed
    And ping from "c2" to "10.1.1.2" should eventually succeed
    # Routed twice, once by each PE.
    And command "ping -c 1 -W 2 10.2.2.2" in namespace "c1" should eventually contain "ttl=62"
    And VPP command "show errors" in namespace "pe1" should contain "good packets encapsulated"
    And VPP command "show errors" in namespace "pe1" should contain "good packets decapsulated"
    And VPP command "show errors" in namespace "pe2" should contain "good packets decapsulated"
    And VPP command "show cradle" in namespace "pe1" should contain "1 tunnels, 1 made, 0 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A zebra-rs that is killed and starts again says the L3 VNI again, and VPP keeps its tunnel
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The harness stops a zebra-rs with SIGKILL: the VXLAN device stays in
    # Linux, and the VNI, the tunnel and the route in VPP.
    When I stop zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe1"
    And I apply config "pe1.yaml" to namespace "pe1"
    # The new zebra-rs begins a resync: VPP removes nothing.
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 2 sessions"
    # The device was there before the configuration of the new zebra-rs,
    # and the kernel has no VNI for it: the VNI and the address of the VTEP
    # are said again all the same. The new zebra-rs says them once or
    # twice, by whether it has read the device when it replays what it
    # holds to the engine: the count is no longer the one of the first
    # run. What is not said again goes when the resync ends, two minutes
    # on.
    And VPP command "show cradle" in namespace "pe1" should eventually not contain "SetVni           1"
    And VPP command "show cradle" in namespace "pe1" should eventually not contain "SetVtepSource    1"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[5]:[0]:[24]:[10.2.2.0]"
    And VPP command "show ip fib table 1 10.2.2.0/24" in namespace "pe1" should eventually contain "0200000002ff0200000001ff0800"
    And ping from "c1" to "10.2.2.2" should eventually succeed
    And ping from "c2" to "10.1.1.2" should eventually succeed
    And VPP command "show cradle l2" in namespace "pe1" should contain "L3 VNI 5000: loop1, bridge domain 16777215 of VPP, table 1, this router 02:00:00:00:01:ff"
    And VPP command "show cradle" in namespace "pe1" should contain "1 tunnels, 1 made, 0 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe1" should contain "flushes:       0,"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I stop VPP in namespace "pe1"
    And I stop VPP in namespace "pe2"
    And I delete namespace "c1"
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    And I delete namespace "c2"
    Then the test environment should be clean

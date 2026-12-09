@vpp_evpn_vxlan @vpp_cradle @vpp
Feature: EVPN over VXLAN with VPP as the forwarding plane of both PEs
  Phase 4 ("L2 and single-homed EVPN") of docs/design/vpp-zebra-rs-plan.md,
  the VXLAN part: zebra-rs gives the cradle plugin of VPP the bridge domain
  of a port (`SetPort`), its VNI (`SetVni`), the address of this VTEP
  (`SetVtepSource`), and from the routes of BGP the addresses behind the
  other VTEP (`AddFdbRemote`) and where to flood to (`AddReplSlot`). VPP
  bridges: the plugin makes a bridge domain and one VXLAN tunnel for each
  remote VTEP. What VPP learns at the port the plugin tells zebra-rs
  (`WatchFdb`), which advertises it.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_cradle, and with
  the vxlan plugin, which the harness enables.

  Test Topology:
  ```
   h1                 pe1                          pe2                 h2
   eth0 ─────tap───── e1  [VPP]  e0 ───memif─── e0  [VPP]  e1 ─────tap───── eth0
   10.0.0.1/24            10.0.12.1/30       10.0.12.2/30            10.0.0.2/24
   00:00:5e:00:53:01      loop0 192.168.1.1  loop0 192.168.1.2       00:00:5e:00:53:02
                          br100: e1, vxlan100 (VNI 100), in Linux
  ```

  - Each PE is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs. The hosts are in one subnet.
  - The bridge of Linux, br100, forwards nothing: no frame of a host gets
    to Linux. It is how zebra-rs is told that e1 is bridged and with which
    VNI: by the master of e1 and by the VXLAN device in the same bridge.
    The bridge domain of VPP has the number of the VNI.
  - iBGP EVPN between the loopbacks, which are the VTEPs. A static route
    leads to the other one.

  Config files:
  - pe1.yaml, pe2.yaml: `e1` as a port of the engine, the VXLAN device of VNI 100, EVPN with `advertise-all-vni`, and `system cradle`.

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
    # Addresses the feature can name.
    And I execute "ip link set eth0 address 00:00:5e:00:53:01" in namespace "h1"
    And I execute "ip link set eth0 address 00:00:5e:00:53:02" in namespace "h2"
    And I add address "10.0.0.1/24" to interface "eth0" in namespace "h1"
    And I add address "10.0.0.2/24" to interface "eth0" in namespace "h2"
    And I execute "ip link add br100 type bridge" in namespace "pe1"
    And I execute "ip link set br100 up" in namespace "pe1"
    And I execute "ip link set e1 master br100" in namespace "pe1"
    And I execute "ip link add br100 type bridge" in namespace "pe2"
    And I execute "ip link set br100 up" in namespace "pe2"
    And I execute "ip link set e1 master br100" in namespace "pe2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "pe2" should eventually contain "listening"
    When I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pe2.yaml" to namespace "pe2"
    # zebra-rs makes the VXLAN device, the feature puts it in the bridge.
    And I wait for interface "vxlan100" in namespace "pe1"
    And I wait for interface "vxlan100" in namespace "pe2"
    And I execute "ip link set vxlan100 master br100" in namespace "pe1"
    And I execute "ip link set vxlan100 master br100" in namespace "pe2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"

  Scenario: The bridge domain, its VNI and the tunnel to the other VTEP are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The port: the interface of VPP is in the bridge domain, and no longer
    # routed.
    Then VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e1: tap1, bridge domain 100"
    And VPP command "show cradle ports" in namespace "pe2" should eventually contain "port e1: tap1, bridge domain 100"
    And VPP command "show mode" in namespace "pe1" should contain "l2 bridge tap1 bd_id 100 shg 0"
    # The VNI of the bridge domain and the address of this VTEP.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "VTEP source 192.168.1.1"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "VTEP source 192.168.1.2"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "VNI 100, 1 ports"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "VNI 100, 1 ports"
    # The session between the loopbacks, and the route of each VTEP for
    # the frames which are flooded.
    And show command "show bgp summary" in namespace "pe1" should eventually contain "Established"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[3]:[0]:[32]:[192.168.1.2]"
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[3]:[0]:[32]:[192.168.1.1]"
    # From that route: a tunnel to the other VTEP, which is flooded to.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "VTEP 192.168.1.2: vxlan_tunnel0"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "VTEP 192.168.1.1: vxlan_tunnel0"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "a slot, flooded to"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "a slot, flooded to"
    And VPP command "show vxlan tunnel" in namespace "pe1" should contain "src 192.168.1.1 dst 192.168.1.2"
    And VPP command "show vxlan tunnel" in namespace "pe1" should contain "vni 100"
    And VPP command "show vxlan tunnel" in namespace "pe2" should contain "src 192.168.1.2 dst 192.168.1.1"
    # In the bridge domain of VPP: the port, and the tunnel in the group of
    # the tunnels, between which nothing is bridged.
    And VPP command "show bridge-domain 100 detail" in namespace "pe1" should contain "tap1"
    And VPP command "show bridge-domain 100 detail" in namespace "pe1" should contain "vxlan_tunnel0"
    And VPP command "show mode" in namespace "pe1" should contain "l2 bridge vxlan_tunnel0 bd_id 100 shg 1"
    And VPP command "show cradle" in namespace "pe1" should contain "1 tunnels, 1 made, 0 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The hosts reach each other, by the addresses VPP learned and zebra-rs advertised
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The first frame is an ARP request, which is flooded: to the tunnel.
    Then ping from "h1" to "10.0.0.2" should eventually succeed
    And ping from "h2" to "10.0.0.1" should eventually succeed
    # What VPP learned at its port, the plugin told zebra-rs.
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 00:00:5e:00:53:01 learned at tap1"
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 00:00:5e:00:53:02 learned at tap1"
    # zebra-rs advertised it,
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[2]:[0]:[48]:[00:00:5e:00:53:01]"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[2]:[0]:[48]:[00:00:5e:00:53:02]"
    # and the other one gave it to its VPP, behind the tunnel.
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 00:00:5e:00:53:01 at VTEP 192.168.1.1"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 00:00:5e:00:53:02 at VTEP 192.168.1.2"
    And VPP command "show cradle l2" in namespace "pe1" should contain "VTEP 192.168.1.2: vxlan_tunnel0, 1 addresses"
    And VPP command "show l2fib all" in namespace "pe1" should contain "00:00:5e:00:53:02"
    And VPP command "show l2fib all" in namespace "pe1" should contain "vxlan_tunnel0"
    And ping from "h1" to "10.0.0.2" should succeed
    # VPP is what put the frames in the tunnel and took them out. The
    # VXLAN device of Linux could not have: zebra-rs gave it no address.
    And VPP command "show errors" in namespace "pe1" should contain "good packets encapsulated"
    And VPP command "show errors" in namespace "pe1" should contain "good packets decapsulated"
    And command "bridge fdb show dev vxlan100" in namespace "pe1" should not contain "00:00:5e:00:53:02"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: An address VPP forgets is withdrawn, and advertised again when VPP learns it again
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # VPP forgets what it learned, as it does when an address is not heard
    # of for the age of the bridge domain. What zebra-rs set stays.
    When I run VPP command "l2fib flush-mac all" in namespace "pe1"
    Then VPP command "show cradle fdb" in namespace "pe2" should eventually not contain "00:00:5e:00:53:01"
    And VPP command "show cradle fdb" in namespace "pe1" should contain "bridge domain 100: 00:00:5e:00:53:02 at VTEP 192.168.1.2"
    And VPP command "show l2fib all" in namespace "pe1" should contain "00:00:5e:00:53:02"
    # The next frame of the host is learned from, and told of.
    And ping from "h1" to "10.0.0.2" should eventually succeed
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 00:00:5e:00:53:01 at VTEP 192.168.1.1"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A port that leaves its bridge is routed again, and what was learned at it is withdrawn
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    When I execute "ip link set e1 nomaster" in namespace "pe1"
    Then VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e1: tap1, table 0"
    And VPP command "show mode" in namespace "pe1" should contain "l3 tap1"
    # Linux tells of a port which leaves a bridge as it tells of a link
    # which is deleted, in the family of the bridge. The pair is still
    # there.
    And VPP command "show lcp" in namespace "pe1" should contain " e1 "
    And VPP command "show cradle fdb" in namespace "pe1" should eventually not contain "learned"
    And VPP command "show cradle fdb" in namespace "pe2" should eventually not contain "00:00:5e:00:53:01"
    And ping from "h1" to "10.0.0.2" should fail
    # The tunnel is of the bridge domain, not of the port.
    And VPP command "show cradle" in namespace "pe1" should contain "1 tunnels, 1 made, 0 removed, 0 failed"
    When I execute "ip link set e1 master br100" in namespace "pe1"
    Then VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e1: tap1, bridge domain 100"
    And ping from "h1" to "10.0.0.2" should eventually succeed
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 00:00:5e:00:53:01 at VTEP 192.168.1.1"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A zebra-rs that is killed and starts again is told what VPP learned, and VPP keeps its tunnel
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The harness stops a zebra-rs with SIGKILL: the devices stay in Linux,
    # and the bridge domain, the tunnel and the addresses in VPP.
    When I stop zebra-rs in namespace "pe1"
    Then VPP command "show cradle fdb" in namespace "pe2" should eventually not contain "00:00:5e:00:53:01"
    When I start zebra-rs in namespace "pe1"
    And I apply config "pe1.yaml" to namespace "pe1"
    # The new zebra-rs begins a resync: VPP removes nothing.
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 2 sessions"
    And VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e1: tap1, bridge domain 100"
    # The VXLAN device was there before the configuration of the new
    # zebra-rs, and the kernel has no VNI for it. zebra-rs says the VNI and
    # the address of the VTEP again all the same, once in each run: what
    # is not said again goes when the resync ends, two minutes on.
    And VPP command "show cradle" in namespace "pe1" should eventually contain "SetVni           2"
    And VPP command "show cradle" in namespace "pe1" should eventually contain "SetVtepSource    2"
    # WatchFdb begins with what VPP has learned: the host said nothing
    # since, and its address is advertised again.
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[2]:[0]:[48]:[00:00:5e:00:53:01]"
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 00:00:5e:00:53:01 at VTEP 192.168.1.1"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 00:00:5e:00:53:02 at VTEP 192.168.1.2"
    And ping from "h1" to "10.0.0.2" should eventually succeed
    # pe2 lost the routes with the session and made its tunnel again; pe1
    # has the one it had.
    And VPP command "show cradle" in namespace "pe1" should contain "1 tunnels, 1 made, 0 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe2" should contain "1 tunnels, 2 made, 1 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe1" should contain "flushes:       0,"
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

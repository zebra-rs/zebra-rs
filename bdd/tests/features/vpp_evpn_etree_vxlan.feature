@vpp_evpn_etree_vxlan @vpp_cradle @vpp
Feature: EVPN E-Tree over VXLAN with VPP as the forwarding plane
  Phase 5 ("Forwarding plugin") of docs/design/vpp-zebra-rs-plan.md, the
  part of EVPN E-Tree (RFC 8317) over VXLAN: the ports of a VNI are roots
  or leaves, and what a leaf sent reaches no leaf. zebra-rs knows the
  leaves from its configuration (`etree leaf-interface`) and those of the
  other PE from BGP, and gives the cradle plugin of VPP what follows for
  the frames: which port is a leaf (`SetEtreeRole`), which address of
  another PE is of a leaf there (`AddFdbRemote` with `etree_leaf`), and
  which PE has leaves alone in the VNI (`SetEtreeRemote`). A frame over
  VXLAN has nothing which says that a leaf sent it, so the last is what
  there is for the flooded frames: what comes from such a PE is of a
  leaf, and what a leaf sent is not flooded to it.

  Prerequisite: a VPP with the cradle plugin and the vxlan plugin, as
  for @vpp_evpn_vxlan.

  Test Topology:
  ```
   lf1 (leaf) ──tap── e1 pe1 [VPP] e0 ──memif── e0 pe2 [VPP] e1 ──tap── lf2 (leaf)
   10.0.0.11                 10.0.12.1/30    10.0.12.2/30                10.0.0.21
   rt1 (root) ──tap── e2     loop0 192.168.1.1     loop0 192.168.1.2 e2 ──tap── rt2 (root)
   10.0.0.12                                                             10.0.0.22
  ```

  - Each PE is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs; br100 with the ports and the VXLAN
    device of VNI 100 says which bridge domain a port is of, as in
    the feature of @vpp_evpn_vxlan.
  - e1 of each PE is a leaf and e2 a root. e2 of pe1 is not in br100 at
    first: pe1 has leaves alone in the VNI then, and pe2 a leaf and a
    root. Two scenarios put it in and take it out.
  - The hosts have the addresses 02:00:00:00:e<PE>:01 (leaf) and :02 (root).
  - What reaches a leaf from the other is counted in it, by filters of tc.

  Config files:
  - pe1.yaml, pe2.yaml: as a PE of the feature of @vpp_evpn_vxlan, with
    `etree leaf-interface e1`.

  Scenario: Two VPP routers come up, one with a leaf alone and one with a leaf and a root
    Given a clean test environment
    When I create namespace "lf1"
    And I create namespace "rt1"
    And I create namespace "lf2"
    And I create namespace "rt2"
    And I create namespace "pe1"
    And I create namespace "pe2"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "lf1" interface "eth0" with a tap
    And I connect VPP in namespace "pe1" interface "e2" to namespace "rt1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "lf2" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e2" to namespace "rt2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "pe2"
    And I execute "sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1" in namespace "lf1"
    And I execute "sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1" in namespace "rt1"
    And I execute "sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1" in namespace "lf2"
    And I execute "sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1" in namespace "rt2"
    And I execute "ip link set eth0 address 02:00:00:00:e1:01" in namespace "lf1"
    And I execute "ip link set eth0 address 02:00:00:00:e1:02" in namespace "rt1"
    And I execute "ip link set eth0 address 02:00:00:00:e2:01" in namespace "lf2"
    And I execute "ip link set eth0 address 02:00:00:00:e2:02" in namespace "rt2"
    And I add address "10.0.0.11/24" to interface "eth0" in namespace "lf1"
    And I add address "10.0.0.12/24" to interface "eth0" in namespace "rt1"
    And I add address "10.0.0.21/24" to interface "eth0" in namespace "lf2"
    And I add address "10.0.0.22/24" to interface "eth0" in namespace "rt2"
    And I execute "ip link add br100 type bridge" in namespace "pe1"
    And I execute "ip link set br100 up" in namespace "pe1"
    And I execute "ip link set e1 master br100" in namespace "pe1"
    And I execute "ip link add br100 type bridge" in namespace "pe2"
    And I execute "ip link set br100 up" in namespace "pe2"
    And I execute "ip link set e1 master br100" in namespace "pe2"
    And I execute "ip link set e2 master br100" in namespace "pe2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "pe2" should eventually contain "listening"
    When I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pe2.yaml" to namespace "pe2"
    And I wait for interface "vxlan100" in namespace "pe1"
    And I wait for interface "vxlan100" in namespace "pe2"
    And I execute "ip link set vxlan100 master br100" in namespace "pe1"
    And I execute "ip link set vxlan100 master br100" in namespace "pe2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"
    And show command "show bgp summary" in namespace "pe2" should eventually contain "Established"

  Scenario: The leaves and the PE which has leaves alone are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    Then show command "show bgp summary" in namespace "pe1" should eventually contain "Established"
    And VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e1: tap1, bridge domain 100"
    And VPP command "show cradle ports" in namespace "pe2" should eventually contain "port e2: tap2, bridge domain 100"
    # The leaf port: what comes in at it is of a leaf, and the feature of
    # the plugin is on its output.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "leaf port e1"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "leaf port e1"
    And VPP command "show cradle l2" in namespace "pe2" should eventually not contain "not a port of a bridge domain"
    And VPP command "show cradle relays" in namespace "pe1" should eventually contain "tap1: port leaf"
    And VPP command "show cradle relays" in namespace "pe2" should eventually contain "tap1: port leaf"
    And VPP command "show cradle relays" in namespace "pe2" should eventually not contain "tap2:"
    And VPP command "show interface features tap1" in namespace "pe2" should contain "cradle-etree-out"
    And VPP command "show interface features tap2" in namespace "pe2" should eventually not contain "cradle-etree-out"
    # pe1 has leaves alone in the VNI and says so with its route. For pe2
    # what comes in at the tunnel is of a leaf, and a relay of the plugin
    # is flooded to in the place of the tunnel: it sends on what no leaf
    # sent.
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "bridge domain 100: 192.168.1.1 has leaves alone"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "VTEP 192.168.1.1: vxlan_tunnel0, 0 addresses, a slot, flooded to through cradle-relay0"
    And VPP command "show cradle relays" in namespace "pe2" should contain "cradle-relay0: to vxlan_tunnel0, not-leaf"
    And VPP command "show cradle relays" in namespace "pe2" should contain "vxlan_tunnel0: core leaf peer 0"
    # pe2 has a root: nothing of the kind in pe1.
    And VPP command "show cradle l2" in namespace "pe1" should eventually not contain "has leaves alone"
    And VPP command "show cradle l2" in namespace "pe1" should contain "VTEP 192.168.1.2: vxlan_tunnel0, 0 addresses, a slot, flooded to"
    And VPP command "show cradle relays" in namespace "pe1" should contain "relays: 0,"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A leaf reaches a root, here and on the other PE
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    Then ping from "lf1" to "10.0.0.22" should eventually succeed
    And ping from "lf2" to "10.0.0.22" should eventually succeed
    # The address of a leaf is advertised as one, and is in the other PE
    # at a relay which sends on to the tunnel what no leaf sent.
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 02:00:00:00:e1:01 at VTEP 192.168.1.1, of a leaf"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:e2:01 at VTEP 192.168.1.2, of a leaf"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:e2:02 at VTEP 192.168.1.2"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually not contain "02:00:00:00:e2:02 at VTEP 192.168.1.2, of a leaf"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "vxlan_tunnel0: 1 addresses of leaves, at cradle-relay0"
    And VPP command "show cradle relays" in namespace "pe1" should contain "cradle-relay0: to vxlan_tunnel0, not-leaf"
    And VPP command "show l2fib all" in namespace "pe1" should contain "cradle-relay0"

  Scenario: What a leaf of the PE with leaves alone sent is flooded to the root and not to the leaf
    Given the test topology exists
    And VPP is running in namespace "pe2"
    When I execute "tc qdisc add dev eth0 clsact" in namespace "lf2"
    And I execute "tc filter add dev eth0 ingress pref 1 flower src_mac 02:00:00:00:e1:01 action pass" in namespace "lf2"
    And I execute "ip neigh flush dev eth0" in namespace "lf1"
    # The ARP request of lf1 for rt2 comes to pe2, which floods it: rt2
    # gets it, and the output of the leaf port drops it.
    Then ping from "lf1" to "10.0.0.22" should eventually succeed
    And VPP command "show errors" in namespace "pe2" should eventually contain "a leaf sent the frame to a leaf"
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "lf2" should eventually contain "Sent 0 bytes 0 pkt"

  Scenario: What a leaf sent does not go to the PE with leaves alone, flooded or to an address
    Given the test topology exists
    And VPP is running in namespace "pe2"
    When I execute "tc qdisc add dev eth0 clsact" in namespace "lf1"
    And I execute "tc filter add dev eth0 ingress pref 1 flower src_mac 02:00:00:00:e2:01 action pass" in namespace "lf1"
    And I execute "ip neigh flush dev eth0" in namespace "lf2"
    # The ARP request of lf2 for lf1: the relay which stands for the
    # tunnel in the flood list does not send it on.
    Then ping from "lf2" to "10.0.0.11" should fail
    And VPP command "show errors" in namespace "pe2" should eventually contain "the frame is from a leaf"
    # With the address of lf1 known to lf2, the echo request is to an
    # address of a leaf of pe1: the relay it is at in the L2 FIB does not
    # send it on either.
    When I execute "ip neigh replace 10.0.0.11 lladdr 02:00:00:00:e1:01 dev eth0" in namespace "lf2"
    Then ping from "lf2" to "10.0.0.11" should fail
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "lf1" should eventually contain "Sent 0 bytes 0 pkt"
    When I execute "ip neigh del 10.0.0.11 dev eth0" in namespace "lf2"
    Then command "ip neigh show dev eth0" in namespace "lf2" should not contain "02:00:00:00:e1:01"

  Scenario: What a root sent reaches the leaves of both PEs
    Given the test topology exists
    And VPP is running in namespace "pe2"
    When I execute "ip neigh flush dev eth0" in namespace "rt2"
    Then ping from "rt2" to "10.0.0.11" should eventually succeed
    And ping from "rt2" to "10.0.0.21" should eventually succeed

  Scenario: With a root of its own the other PE no longer has leaves alone
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # e2 of pe1 becomes a port of the VNI. No leaf: a root.
    When I execute "ip link set e2 master br100" in namespace "pe1"
    Then VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e2: tap2, bridge domain 100"
    And VPP command "show cradle l2" in namespace "pe2" should eventually not contain "has leaves alone"
    # The tunnel is flooded to itself again, and what comes in at it is
    # no longer of a leaf.
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "a slot, flooded to"
    And VPP command "show cradle l2" in namespace "pe2" should eventually not contain "flooded to through"
    And VPP command "show cradle relays" in namespace "pe2" should contain "vxlan_tunnel0: core peer 0"
    # The root of pe1 and the leaf of pe2 reach each other.
    And ping from "rt1" to "10.0.0.21" should eventually succeed
    And ping from "lf2" to "10.0.0.12" should eventually succeed
    # A leaf still does not reach the address of a leaf of the other PE:
    # the request of lf2 is flooded to pe1 now, which VXLAN cannot keep
    # from lf1, but the answer of lf1 is to an address of a leaf.
    And ping from "lf2" to "10.0.0.11" should fail
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "lf1" should eventually not contain "Sent 0 bytes 0 pkt"
    And VPP command "show errors" in namespace "pe1" should eventually contain "the frame is from a leaf"
    # A leaf and the root of its own PE
    And ping from "lf1" to "10.0.0.12" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Without that root the other PE has leaves alone again
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    When I execute "ip link set e2 nomaster" in namespace "pe1"
    Then VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e2: tap2, table 0"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "bridge domain 100: 192.168.1.1 has leaves alone"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "flooded to through cradle-relay"
    And VPP command "show cradle relays" in namespace "pe2" should contain "vxlan_tunnel0: core leaf peer 0"
    # counted from here on
    When I execute "tc filter del dev eth0 ingress pref 1" in namespace "lf1"
    And I execute "tc filter add dev eth0 ingress pref 1 flower src_mac 02:00:00:00:e2:01 action pass" in namespace "lf1"
    And I execute "ip neigh flush dev eth0" in namespace "lf2"
    Then ping from "lf2" to "10.0.0.11" should fail
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "lf1" should eventually contain "Sent 0 bytes 0 pkt"
    And ping from "lf1" to "10.0.0.22" should eventually succeed

  Scenario: A port which is no longer a leaf is a root
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    When I apply command "delete router bgp afi-safi evpn etree leaf-interface e1" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe2" should eventually not contain "leaf port e1"
    And VPP command "show cradle relays" in namespace "pe2" should eventually not contain "tap1: port leaf"
    And VPP command "show interface features tap1" in namespace "pe2" should eventually not contain "cradle-etree-out"
    # Its address is no longer one of a leaf for pe1, and lf2 reaches the
    # leaf of pe1 as a root does.
    And VPP command "show cradle fdb" in namespace "pe1" should eventually not contain "of a leaf"
    And ping from "lf2" to "10.0.0.11" should eventually succeed
    # A leaf again
    When I apply command "set router bgp afi-safi evpn etree leaf-interface e1" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe2" should eventually contain "leaf port e1"
    And VPP command "show cradle relays" in namespace "pe2" should eventually contain "tap1: port leaf"
    And VPP command "show interface features tap1" in namespace "pe2" should contain "cradle-etree-out"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "02:00:00:00:e2:01 at VTEP 192.168.1.2, of a leaf"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I stop VPP in namespace "pe1"
    And I stop VPP in namespace "pe2"
    And I delete namespace "lf1"
    And I delete namespace "rt1"
    And I delete namespace "lf2"
    And I delete namespace "rt2"
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    Then the test environment should be clean

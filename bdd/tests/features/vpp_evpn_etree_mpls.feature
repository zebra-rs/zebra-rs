@vpp_evpn_etree_mpls @vpp_cradle @vpp
Feature: EVPN E-Tree over MPLS with VPP as the forwarding plane
  Phase 5 ("Forwarding plugin") of docs/design/vpp-zebra-rs-plan.md, the
  part of EVPN E-Tree (RFC 8317) over MPLS: the ports of an instance are
  roots or leaves, and what a leaf sent reaches no leaf. Over MPLS a frame
  says that a leaf sent it (RFC 8317 4.2): each PE with a leaf gives a
  label for its leaves, and another PE puts that label under the label of
  the instance on what its own leaves sent and is flooded. So two PEs
  which both have leaves and roots keep the leaves apart, which VXLAN
  cannot do. zebra-rs takes the label and advertises it, and gives the
  cradle plugin of VPP what follows for the frames: which port is a leaf
  (`SetEtreeRole`), the label of the leaves of this PE
  (`SetEtreeLeafLabel`), the slot for the frames of the leaves to the
  other PE, with its label for them (`AddReplSlot` with
  `etree_leaf_label`), and which address of the other PE is of a leaf
  there (`AddFdbRemote` with `etree_leaf`).

  Prerequisite: a VPP with the cradle plugin, as for @vpp_evpn_mpls.

  Test Topology:
  ```
   lf1 (leaf) ──tap── e1 pe1 [VPP] e0 ──memif── e0 pe2 [VPP] e1 ──tap── lf2 (leaf)
   10.0.0.11                 10.0.12.1/30    10.0.12.2/30                10.0.0.21
   rt1 (root) ──tap── e2     loop0 192.168.1.1     loop0 192.168.1.2 e2 ──tap── rt2 (root)
   10.0.0.12                                                             10.0.0.22
  ```

  - Each PE is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs; br100 with the ports is EVI 100, as in
    the feature of @vpp_evpn_mpls.
  - IS-IS with SR-MPLS between the PEs, iBGP EVPN between the loopbacks.
  - e1 of each PE is a leaf and e2 a root.
  - Each PE has label 24000 for the instance and 24001 for its leaves:
    the first two of the labels zebra-rs gives to services.
  - The hosts have the addresses 02:00:00:00:e<PE>:01 (leaf) and :02 (root).
  - What reaches a host from a leaf of the other PE is counted in it, by
    filters of tc.

  Config files:
  - pe1.yaml, pe2.yaml: as a PE of the feature of @vpp_evpn_mpls, with
    `etree leaf-interface e1`.

  Scenario: Two VPP routers come up, each with a leaf and a root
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
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe2"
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
    And I execute "ip link set e2 master br100" in namespace "pe1"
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
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"
    And show command "show bgp summary" in namespace "pe2" should eventually contain "Established"


  Scenario: The leaves, their label and the slot for their frames are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    Then isis neighbor in namespace "pe1" at level 2 on interface "e0" should be up
    And show command "show bgp summary" in namespace "pe1" should eventually contain "Established"
    And VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e2: tap2, bridge domain 100"
    And VPP command "show cradle ports" in namespace "pe2" should eventually contain "port e2: tap2, bridge domain 100"
    # The leaf port: what comes in at it is of a leaf, and the feature of
    # the plugin is on its output.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "leaf port e1"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "leaf port e1"
    And VPP command "show cradle relays" in namespace "pe2" should eventually contain "tap1: port leaf"
    And VPP command "show interface features tap1" in namespace "pe2" should contain "cradle-etree-out"
    # The label this PE gave for its leaves: a frame which has it under
    # the label of the instance comes in at an interface of its own, which
    # says that a leaf sent it.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "label of the leaves 24001"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "label of the leaves 24001"
    And VPP command "show mpls fib 24000" in namespace "pe2" should eventually contain "under label 24001 at cradle-relay0"
    And VPP command "show cradle relays" in namespace "pe2" should contain "cradle-relay0: to nothing, drops everything"
    And VPP command "show cradle relays" in namespace "pe2" should contain "cradle-relay0: core leaf"
    # The slot for the frames of the leaves to the other PE, with the label
    # that PE gave for its leaves under the one of the instance. A relay
    # of the plugin is flooded to in its place and sends on what a leaf
    # port sent; the other slot of the PE gets the rest in the same way.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "PE 192.168.1.2 label 24000 and 24001, of the leaves: mpls-tunnel1, 0 addresses, a slot, flooded to through cradle-relay1"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "PE 192.168.1.2 label 24000: mpls-tunnel0, 0 addresses, a slot, flooded to through cradle-relay2"
    And VPP command "show cradle relays" in namespace "pe1" should contain "cradle-relay1: to mpls-tunnel1, only-leaf"
    And VPP command "show cradle relays" in namespace "pe1" should contain "cradle-relay2: to mpls-tunnel0, not-leaf"
    And VPP command "show mpls tunnel" in namespace "pe1" should contain "[24000 pipe ttl:255 exp:0][24001 pipe ttl:255 exp:0]"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "PE 192.168.1.1 label 24000 and 24001, of the leaves:"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A leaf and a root reach each other, here and on the other PE
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    Then ping from "lf1" to "10.0.0.22" should eventually succeed
    And ping from "lf1" to "10.0.0.12" should eventually succeed
    And ping from "rt1" to "10.0.0.21" should eventually succeed
    And ping from "rt1" to "10.0.0.22" should eventually succeed
    And ping from "lf2" to "10.0.0.12" should eventually succeed
    # The address of a leaf is advertised as one, and is in the other PE
    # at a relay which sends on to the tunnel what no leaf sent.
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:e2:01 at PE 192.168.1.2 label 24000, of a leaf"
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 02:00:00:00:e1:01 at PE 192.168.1.1 label 24000, of a leaf"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:e2:02 at PE 192.168.1.2 label 24000"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually not contain "02:00:00:00:e2:02 at PE 192.168.1.2 label 24000, of a leaf"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "addresses of leaves, at cradle-relay"

  Scenario: What a leaf sent is flooded to the other PE with the label of its leaves, and kept from them
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    When I execute "tc qdisc add dev eth0 clsact" in namespace "lf2"
    And I execute "tc filter add dev eth0 ingress pref 1 flower src_mac 02:00:00:00:e1:01 action pass" in namespace "lf2"
    And I execute "tc qdisc add dev eth0 clsact" in namespace "rt2"
    And I execute "tc filter add dev eth0 ingress pref 1 protocol arp flower src_mac 02:00:00:00:e1:01 dst_mac ff:ff:ff:ff:ff:ff action pass" in namespace "rt2"
    And I execute "ip neigh flush dev eth0" in namespace "lf1"
    # The ARP request of lf1 for lf2: pe1 sends it by the slot of the
    # leaves, and pe2, which has a leaf and a root, gives it to the root
    # alone.
    Then ping from "lf1" to "10.0.0.21" should fail
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "rt2" should eventually not contain "Sent 0 bytes 0 pkt"
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "lf2" should eventually contain "Sent 0 bytes 0 pkt"
    And VPP command "show interface cradle-relay0" in namespace "pe2" should contain "rx packets"
    And VPP command "show errors" in namespace "pe2" should eventually contain "a leaf sent the frame to a leaf"
    # The other slot did not send it too.
    And VPP command "show errors" in namespace "pe1" should eventually contain "the frame is from a leaf"
    # With the address of lf2 known to lf1, the echo request is to an
    # address of a leaf of pe2: the relay it is at in the L2 FIB of pe1
    # does not send it on.
    When I execute "ip neigh replace 10.0.0.21 lladdr 02:00:00:00:e2:01 dev eth0" in namespace "lf1"
    Then ping from "lf1" to "10.0.0.21" should fail
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "lf2" should eventually contain "Sent 0 bytes 0 pkt"
    When I execute "ip neigh del 10.0.0.21 dev eth0" in namespace "lf1"
    # The leaf still reaches the root.
    Then ping from "lf1" to "10.0.0.22" should eventually succeed

  Scenario: What a root sent goes by the other slot and reaches the leaves
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    When I execute "ip neigh flush dev eth0" in namespace "rt1"
    Then ping from "rt1" to "10.0.0.21" should eventually succeed
    And VPP command "show errors" in namespace "pe1" should eventually contain "the frame is not from a leaf port"

  Scenario: A PE without a leaf has no label for leaves, and its port is a root
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    When I apply command "delete router bgp afi-safi evpn etree leaf-interface e1" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe2" should eventually not contain "leaf port e1"
    And VPP command "show cradle relays" in namespace "pe2" should eventually not contain "tap1: port leaf"
    And VPP command "show interface features tap1" in namespace "pe2" should eventually not contain "cradle-etree-out"
    # pe2 withdraws its label for leaves, and pe1 has no slot for the
    # frames of its leaves to it: they go by the one slot, as all others.
    And VPP command "show cradle l2" in namespace "pe2" should eventually not contain "label of the leaves"
    And VPP command "show mpls fib 24000" in namespace "pe2" should eventually not contain "under label"
    And VPP command "show cradle l2" in namespace "pe1" should eventually not contain "of the leaves:"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "PE 192.168.1.2 label 24000: mpls-tunnel0, 2 addresses, a slot, flooded to"
    And VPP command "show cradle l2" in namespace "pe1" should eventually not contain "flooded to through"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually not contain "of a leaf"
    # lf2 is a root now, and the leaf of pe1 reaches it.
    And ping from "lf1" to "10.0.0.21" should eventually succeed
    # A leaf again
    When I apply command "set router bgp afi-safi evpn etree leaf-interface e1" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe2" should eventually contain "leaf port e1"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "label of the leaves"
    And VPP command "show mpls fib 24000" in namespace "pe2" should eventually contain "under label"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "of the leaves: mpls-tunnel"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "02:00:00:00:e2:01 at PE 192.168.1.2 label 24000, of a leaf"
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

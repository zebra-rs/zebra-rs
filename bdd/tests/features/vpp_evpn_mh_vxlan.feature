@vpp_evpn_mh_vxlan @vpp_cradle @vpp
Feature: EVPN multihoming over VXLAN with VPP as the forwarding plane
  Phase 5 ("Forwarding plugin") of docs/design/vpp-zebra-rs-plan.md, the
  part of the Ethernet segments over VXLAN: a device which is attached to
  two PEs. zebra-rs elects the designated forwarder of the segment and
  knows the other PE of it from BGP, and gives the cradle plugin of VPP
  what follows for the frames: the port of the segment
  (`SetEthernetSegment`), where this PE is not the designated forwarder
  (`SetEsRole`), the address of the other PE (`SetEsPeers`), and on a PE
  which an address behind the segment is remote for, the PEs of the
  segment (`SetEsNhg`) and the address behind them (`AddFdbRemote` with
  the segment).

  Prerequisite: a VPP with the cradle plugin and the vxlan plugin, as
  for @vpp_evpn_vxlan.

  Test Topology:
  ```
                                   ┌─memif─ e0 pe2 [VPP] e1 ──tap── eth0 ┐
   c1                pe1           │        10.0.12.2/30                  │ bond0
   eth0 ────tap──── e1 [VPP] e0 ───┘        loop0 192.168.1.2 (DF)        ├─ ce
   10.0.0.1/24               e2 ───┐                                      │ 10.0.0.2/24
   02:00:00:00:c1:01               └─memif─ e0 pe3 [VPP] e1 ──tap── eth1 ┘ 02:00:00:00:ce:02
                     loop0 192.168.1.1      10.0.13.2/30
                                            loop0 192.168.1.3
  ```

  - Each PE is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs; br100 with e1 and the VXLAN device of
    VNI 100 says which bridge domain e1 is of, as in @vpp_evpn_vxlan.
  - ce is one device with one address: a bond over its two links, which
    sends on the one to pe3 and receives on both. e1 of pe2 and e1 of pe3
    are the two ports of Ethernet segment 00:00:00:00:00:00:00:00:00:01.
  - iBGP EVPN between the three loopbacks, which are the VTEPs. pe2 and
    pe3 reach each other through pe1.
  - Of pe2 and pe3, pe2 is the designated forwarder of VNI 100.
  - The redundancy of the segment is all-active, and single-active in the
    last scenario.
  - What reaches ce on which link is counted in ce, by filters of tc.

  Config files:
  - pe1.yaml: as a PE of @vpp_evpn_vxlan, with two neighbors.
  - pe2.yaml, pe3.yaml: `ethernet-segment` es1 on `e1`, `vtep-source`.

  Scenario: Three VPP routers come up, two of them with a link to the same device
    Given a clean test environment
    When I create namespace "c1"
    And I create namespace "ce"
    And I create namespace "pe1"
    And I create namespace "pe2"
    And I create namespace "pe3"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I start VPP with the cradle plugin in namespace "pe3"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e2" to VPP in namespace "pe3" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "c1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "ce" interface "eth0" with a tap
    And I connect VPP in namespace "pe3" interface "e1" to namespace "ce" interface "eth1" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "pe2"
    And I create VPP loopback "loop0" in namespace "pe3"
    And I execute "ip link set eth0 address 02:00:00:00:c1:01" in namespace "c1"
    And I add address "10.0.0.1/24" to interface "eth0" in namespace "c1"
    # The device with two links: it sends on eth1, to pe3, and takes what
    # comes on either.
    And I execute "sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1" in namespace "ce"
    And I execute "ip link add bond0 type bond mode active-backup all_slaves_active 1" in namespace "ce"
    And I execute "ip link set bond0 address 02:00:00:00:ce:02" in namespace "ce"
    And I execute "ip link set eth0 down" in namespace "ce"
    And I execute "ip link set eth1 down" in namespace "ce"
    And I execute "ip link set eth0 master bond0" in namespace "ce"
    And I execute "ip link set eth1 master bond0" in namespace "ce"
    And I execute "ip link set bond0 type bond primary eth1" in namespace "ce"
    And I execute "ip link set eth0 up" in namespace "ce"
    And I execute "ip link set eth1 up" in namespace "ce"
    And I execute "ip link set bond0 up" in namespace "ce"
    And I add address "10.0.0.2/24" to interface "bond0" in namespace "ce"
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
    And I wait for interface "vxlan100" in namespace "pe1"
    And I wait for interface "vxlan100" in namespace "pe2"
    And I wait for interface "vxlan100" in namespace "pe3"
    And I execute "ip link set vxlan100 master br100" in namespace "pe1"
    And I execute "ip link set vxlan100 master br100" in namespace "pe2"
    And I execute "ip link set vxlan100 master br100" in namespace "pe3"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe3" should eventually contain ", 1 sessions"
    And show command "show bgp summary" in namespace "pe2" should eventually contain "Established"

  Scenario: The segment, its other PE and where this PE does not forward are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    Then show command "show bgp summary" in namespace "pe1" should eventually contain "Established"
    And VPP command "show cradle ports" in namespace "pe2" should eventually contain "port e1: tap1, bridge domain 100"
    And VPP command "show cradle ports" in namespace "pe3" should eventually contain "port e1: tap1, bridge domain 100"
    # The routes of the segment: each of the two has the one of the other.
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[4]:[00:00:00:00:00:00:00:00:00:01]:[32]:[192.168.1.3]"
    And show command "show bgp evpn" in namespace "pe3" should eventually contain "[4]:[00:00:00:00:00:00:00:00:00:01]:[32]:[192.168.1.2]"
    # The port of the segment: a relay of the plugin is flooded to in its
    # place, and sends on to the port what the rules of the segment allow.
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "segment 00:00:00:00:00:00:00:00:00:01: index 0, ports e1 (cradle-relay0), peers 192.168.1.3"
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "segment 00:00:00:00:00:00:00:00:00:01: index 0, ports e1 (cradle-relay0), peers 192.168.1.2"
    And VPP command "show bridge-domain 100 detail" in namespace "pe2" should contain "cradle-relay0"
    # pe2 is the designated forwarder. pe3 is not: what another PE sent
    # over does not go on to its port.
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "bridge domain 100: not the designated forwarder"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain "cradle-relay0: to tap1, not-core not-segment 0 not-peer"
    And VPP command "show cradle relays" in namespace "pe2" should eventually contain "cradle-relay0: to tap1, not-segment 0 not-peer"
    And VPP command "show cradle l2" in namespace "pe2" should contain "VNI 100, 1 ports"
    # What comes in at the port is of the segment, and what comes in at a
    # tunnel is from that VTEP.
    And VPP command "show cradle relays" in namespace "pe2" should contain "tap1: port segment 0"
    And VPP command "show cradle relays" in namespace "pe2" should contain "core peer"
    # pe1 is not of the segment, and knows its two PEs.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "the routers of segment 00:00:00:00:00:00:00:00:00:01: VTEP 192.168.1.2, VTEP 192.168.1.3"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "2 with a tunnel"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe3" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: What the device sends to one PE does not come back to it from the other
    Given the test topology exists
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    # A frame with the address of ce itself which comes in at ce is one
    # which came back.
    When I execute "tc qdisc add dev eth0 clsact" in namespace "ce"
    And I execute "tc filter add dev eth0 ingress pref 1 flower src_mac 02:00:00:00:ce:02 action drop" in namespace "ce"
    # ce sends on its link to pe3. Its ARP request is flooded by pe3, to
    # pe1 and to pe2: pe2 is the designated forwarder and would give it to
    # its port, but it came from the other PE of the segment.
    Then ping from "ce" to "10.0.0.1" should eventually succeed
    And VPP command "show errors" in namespace "pe2" should eventually contain "a router of the segment sent the fr"
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "ce" should eventually contain "Sent 0 bytes 0 pkt"
    # pe3 learned the address at its port, which is of the segment:
    # zebra-rs advertised it with the segment.
    And VPP command "show cradle fdb" in namespace "pe3" should eventually contain "bridge domain 100: 02:00:00:00:ce:02 learned at tap1"
    And show command "show bgp evpn" in namespace "pe1" should eventually contain "[2]:[0]:[48]:[02:00:00:00:ce:02]"
    # pe2 has the same segment, and the address at its own port of it.
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 02:00:00:00:ce:02 set at tap1"
    # For pe1 the address is behind the segment: behind both PEs.
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:ce:02 at segment 00:00:00:00:00:00:00:00:00:01"
    And VPP command "show l2fib all" in namespace "pe1" should contain "cradle-relay0"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Of a frame which is flooded, the device gets one copy: from the designated forwarder
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    # The ARP requests which reach ce, on each of its links.
    When I execute "tc qdisc add dev eth1 clsact" in namespace "ce"
    And I execute "tc filter add dev eth0 ingress pref 3 protocol arp flower dst_mac ff:ff:ff:ff:ff:ff action pass" in namespace "ce"
    And I execute "tc filter add dev eth1 ingress pref 3 protocol arp flower dst_mac ff:ff:ff:ff:ff:ff action pass" in namespace "ce"
    And I execute "ip neigh flush dev eth0" in namespace "c1"
    # The request of c1 is flooded by pe1 to both PEs. The echo request is
    # for an address behind the segment: pe1 sends it to one of the two.
    Then ping from "c1" to "10.0.0.2" should eventually succeed
    And command "tc -s filter show dev eth0 ingress pref 3" in namespace "ce" should not contain "Sent 0 bytes 0 pkt"
    And command "tc -s filter show dev eth1 ingress pref 3" in namespace "ce" should eventually contain "Sent 0 bytes 0 pkt"
    And VPP command "show errors" in namespace "pe3" should contain "another router sent the frame over"
    And VPP command "show errors" in namespace "pe1" should contain "frames sent on"
    And ping from "ce" to "10.0.0.1" should succeed
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "ce" should eventually contain "Sent 0 bytes 0 pkt"

  Scenario: When the designated forwarder is gone, the other PE of the segment is the one
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe3"
    # The routes of pe2 go with its zebra-rs. pe3 is the only PE of the
    # segment which is left: it forwards, and has no other PE to tell from.
    When I stop zebra-rs in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe3" should eventually not contain "not the designated forwarder"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain "cradle-relay0: to tap1, not-segment 0"
    And VPP command "show cradle relays" in namespace "pe3" should eventually not contain "not-peer"
    # For pe1 the address is behind one PE now: nothing was said of the
    # address, the segment lost a PE.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "the routers of segment 00:00:00:00:00:00:00:00:00:01: VTEP 192.168.1.3, cradle-relay0, 1 with a tunnel, 1 addresses"
    When I execute "ip neigh flush dev eth0" in namespace "c1"
    Then ping from "c1" to "10.0.0.2" should eventually succeed
    And command "tc -s filter show dev eth1 ingress pref 3" in namespace "ce" should not contain "Sent 0 bytes 0 pkt"
    # pe2 comes back and is the designated forwarder again.
    When I start zebra-rs in namespace "pe2"
    And I apply config "pe2.yaml" to namespace "pe2"
    Then VPP command "show cradle" in namespace "pe2" should eventually contain ", 2 sessions"
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "bridge domain 100: not the designated forwarder"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain "cradle-relay0: to tap1, not-core not-segment 0 not-peer"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "2 with a tunnel"
    And ping from "c1" to "10.0.0.2" should eventually succeed
    And ping from "ce" to "10.0.0.1" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe3" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: With single-active redundancy the PE which is not the designated forwarder passes nothing
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    When I apply command "set router bgp afi-safi evpn ethernet-segment es1 redundancy-mode single-active" in namespace "pe2"
    And I apply command "set router bgp afi-safi evpn ethernet-segment es1 redundancy-mode single-active" in namespace "pe3"
    # The port of pe3 is blocked, in both directions: VPP drops what comes
    # in at it where it drops a frame nothing forwards, and sends nothing
    # out of it, as with a port the spanning tree blocks.
    Then VPP command "show cradle l2" in namespace "pe3" should eventually contain "ports e1 (cradle-relay0, blocked)"
    And VPP command "show cradle l2" in namespace "pe3" should contain "bridge domain 100: not the designated forwarder, single-active"
    And VPP command "show cradle relays" in namespace "pe3" should contain "cradle-relay0: to tap1, drops everything"
    And VPP command "show cradle l2" in namespace "pe2" should eventually not contain "blocked"
    # For pe1 the segment has a first PE, which gets everything, and one
    # which is there for when the first is gone.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "VTEP 192.168.1.2, VTEP 192.168.1.3, single-active"
    And VPP command "show cradle relays" in namespace "pe1" should eventually contain "cradle-relay0: to the first of"
    # ce still sends on its link to pe3.
    When I execute "ip neigh flush dev bond0" in namespace "ce"
    Then ping from "ce" to "10.0.0.1" should fail
    And VPP command "show errors" in namespace "pe3" should contain "L2 feature forwarding disabled"
    # On its link to pe2 it is reached, and by one PE.
    When I execute "ip link set bond0 type bond primary eth0" in namespace "ce"
    Then ping from "ce" to "10.0.0.1" should eventually succeed
    And ping from "c1" to "10.0.0.2" should eventually succeed
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 02:00:00:00:ce:02 learned at tap1"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:ce:02 at segment 00:00:00:00:00:00:00:00:00:01"
    # The link of pe2 to ce goes down: pe3 is the designated forwarder and
    # its port passes again, the port of pe2 is the one which is blocked,
    # and pe1 has one PE left for the segment.
    When I execute "ip link set e1 down" in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe3" should eventually not contain "blocked"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "the routers of segment 00:00:00:00:00:00:00:00:00:01: VTEP 192.168.1.3, single-active"
    When I execute "ip link set bond0 type bond primary eth1" in namespace "ce"
    And I execute "ip neigh flush dev bond0" in namespace "ce"
    And I execute "ip neigh flush dev eth0" in namespace "c1"
    Then ping from "c1" to "10.0.0.2" should eventually succeed
    And ping from "ce" to "10.0.0.1" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe3" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I stop zebra-rs in namespace "pe3"
    And I stop VPP in namespace "pe1"
    And I stop VPP in namespace "pe2"
    And I stop VPP in namespace "pe3"
    And I delete namespace "c1"
    And I delete namespace "ce"
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    And I delete namespace "pe3"
    Then the test environment should be clean

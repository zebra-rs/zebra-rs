@vpp_evpn_mh_mpls @vpp_cradle @vpp
Feature: EVPN multihoming over MPLS with VPP as the forwarding plane
  Phase 5 ("Forwarding plugin") of docs/design/vpp-zebra-rs-plan.md, the
  part of the Ethernet segments over MPLS (RFC 7432 8.3): a device which is
  attached to two PEs. A label says nothing of the PE a frame is from, so
  each PE of a segment gives a label for the segment, and the other puts
  it under the label of the instance on what the device sent it. zebra-rs
  gives the cradle plugin of VPP the label of this PE for the segment
  (`SetEthernetSegment`), a slot for the frames of the segment to the
  other PE with the label of that one (`AddReplSlot` with the segment),
  where this PE is not the designated forwarder (`SetEsRole`), and on a PE
  which an address behind the segment is remote for, the PEs of the
  segment (`SetEsNhg`) and the address behind them.

  Prerequisite: a VPP with the cradle plugin and the mpls_router module of
  Linux, as for @vpp_evpn_mpls.

  Test Topology:
  ```
                                   ┌─memif─ e0 pe2 [VPP] e1 ──tap── eth0 ┐
   c1                pe1           │        10.0.12.2/30                  │ bond0
   eth0 ────tap──── e1 [VPP] e0 ───┘        loop0 192.168.1.2 (DF)        ├─ ce
   10.0.0.1/24               e2 ───┐        node SID 16002                │ 10.0.0.2/24
   02:00:00:00:c1:01               └─memif─ e0 pe3 [VPP] e1 ──tap── eth1 ┘ 02:00:00:00:ce:02
                     loop0 192.168.1.1      10.0.13.2/30
                     node SID 16001         loop0 192.168.1.3, node SID 16003
  ```

  - Each PE is one namespace with one VPP, the linux-cp taps of its
    interfaces, the bridge br100 of Linux with e1 in it, and one zebra-rs.
    IS-IS level 2 with SR-MPLS runs on the two links, and iBGP EVPN between
    every two loopbacks. pe2 and pe3 reach each other through pe1.
  - ce is one device with one address: a bond over its two links, which
    sends on the one to pe3 and receives on both. e1 of pe2 and e1 of pe3
    are the two ports of Ethernet segment 00:00:00:00:00:00:00:00:00:01.
  - Of pe2 and pe3, pe2 is the designated forwarder of the instance 100.
  - What reaches ce on which link is counted in ce, by filters of tc.

  Config files:
  - pe1.yaml: as a PE of @vpp_evpn_mpls, with two links.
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
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe3"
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
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe3" should eventually contain ", 1 sessions"
    And show command "show bgp summary" in namespace "pe2" should eventually contain "Established"

  Scenario: The label of the segment and the slot for its frames are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    Then isis neighbor in namespace "pe1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "pe1" at level 2 on interface "e2" should be up
    And show command "show bgp summary" in namespace "pe1" should eventually contain "Established"
    And VPP command "show cradle ports" in namespace "pe2" should eventually contain "port e1: tap1, bridge domain 100"
    And VPP command "show cradle ports" in namespace "pe3" should eventually contain "port e1: tap1, bridge domain 100"
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[4]:[00:00:00:00:00:00:00:00:00:01]:[32]:[192.168.1.3]"
    And show command "show bgp evpn" in namespace "pe3" should eventually contain "[4]:[00:00:00:00:00:00:00:00:00:01]:[32]:[192.168.1.2]"
    # The label this PE gave for the segment. A frame which comes with it
    # under the label of the instance comes in at an interface of its own,
    # which says that it is from the segment.
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "segment 00:00:00:00:00:00:00:00:00:01: index 0, label 24000, 1 slots, ports e1 (cradle-relay0, the label at cradle-relay1), peers 192.168.1.3"
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "segment 00:00:00:00:00:00:00:00:00:01: index 0, label 24000, 1 slots, ports e1 (cradle-relay0, the label at cradle-relay1), peers 192.168.1.2"
    And VPP command "show cradle relays" in namespace "pe2" should contain "cradle-relay1: core segment 0"
    And VPP command "show mpls fib 24001" in namespace "pe2" should eventually contain "cradle-mpls-pop-l2: bridge domain index 1, at loop1"
    And VPP command "show mpls fib 24001" in namespace "pe2" should contain "under label 24000 at cradle-relay1"
    And VPP command "show mpls fib 24001" in namespace "pe2" should contain "loop1-rx-dpo: ethernet"
    # The slot for the frames of the segment to the other PE: a tunnel with
    # the label of that PE for the segment under its label of the
    # instance. The slot of that PE which is of no segment gets the frames
    # of everything else.
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "PE 192.168.1.2 label 24001 and 24000, of segment 00:00:00:00:00:00:00:00:00:01: mpls-tunnel"
    And VPP command "show mpls tunnel" in namespace "pe3" should eventually contain "labels:[[24001 pipe ttl:255 exp:0][24000 pipe ttl:255 exp:0]]"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain ", only-segment 0"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain ", not-segment 0"
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "a slot, of 1 groups, flooded to through cradle-relay"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "PE 192.168.1.3 label 24001 and 24000, of segment 00:00:00:00:00:00:00:00:00:01: mpls-tunnel"
    # The slot to pe1, which is not of the segment, is as without one.
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "PE 192.168.1.1 label 24000: mpls-tunnel0"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "a slot, flooded to"
    # pe3 is not the designated forwarder. A label does not say that a
    # frame is from this PE's own ports, so nothing which is flooded goes
    # to the port of the segment from here: the designated forwarder gets
    # it over the core and gives it to the device.
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "bridge domain 100: not the designated forwarder"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain "cradle-relay0: to tap1, drops everything"
    And VPP command "show cradle relays" in namespace "pe2" should eventually contain "cradle-relay0: to tap1, not-segment 0"
    # pe1 is not of the segment, and knows its two PEs with their labels.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "the routers of segment 00:00:00:00:00:00:00:00:00:01: PE 192.168.1.2 label 24001, PE 192.168.1.3 label 24001"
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
    # ce sends on its link to pe3. Its ARP request is flooded by pe3: to
    # pe1 under the label of the instance, and to pe2 with the label of the
    # segment under that. pe2 is the designated forwarder and would give
    # it to its port, but the label says where the frame is from.
    Then ping from "ce" to "10.0.0.1" should eventually succeed
    And VPP command "show errors" in namespace "pe2" should eventually contain "the frame is from a segment whose f"
    And VPP command "show interface cradle-relay1" in namespace "pe2" should contain "rx packets"
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "ce" should eventually contain "Sent 0 bytes 0 pkt"
    And VPP command "show cradle fdb" in namespace "pe3" should eventually contain "bridge domain 100: 02:00:00:00:ce:02 learned at tap1"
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
    And VPP command "show errors" in namespace "pe3" should contain "the relay sends nothing on"
    And VPP command "show errors" in namespace "pe1" should contain "frames sent on"
    And ping from "ce" to "10.0.0.1" should succeed
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "ce" should eventually contain "Sent 0 bytes 0 pkt"

  Scenario: When the designated forwarder is gone, the other PE of the segment is the one
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe3"
    # The routes of pe2 go with its zebra-rs. pe3 is the only PE of the
    # segment which is left: it forwards, and has no PE to send the frames
    # of the segment to with a label of their own.
    When I stop zebra-rs in namespace "pe2"
    Then VPP command "show cradle l2" in namespace "pe3" should eventually not contain "not the designated forwarder"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain "cradle-relay0: to tap1, not-segment 0"
    And VPP command "show cradle l2" in namespace "pe3" should eventually not contain "of segment 00:00:00:00:00:00:00:00:00:01: mpls-tunnel"
    And VPP command "show cradle relays" in namespace "pe3" should eventually not contain "only-segment"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "the routers of segment 00:00:00:00:00:00:00:00:00:01: PE 192.168.1.3 label 24001, cradle-relay0, 1 with a tunnel, 1 addresses"
    When I execute "ip neigh flush dev eth0" in namespace "c1"
    Then ping from "c1" to "10.0.0.2" should eventually succeed
    And command "tc -s filter show dev eth1 ingress pref 3" in namespace "ce" should not contain "Sent 0 bytes 0 pkt"
    # pe2 comes back and is the designated forwarder again.
    When I start zebra-rs in namespace "pe2"
    And I apply config "pe2.yaml" to namespace "pe2"
    Then VPP command "show cradle" in namespace "pe2" should eventually contain ", 2 sessions"
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "bridge domain 100: not the designated forwarder"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain "cradle-relay0: to tap1, drops everything"
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain ", of segment 00:00:00:00:00:00:00:00:00:01: mpls-tunnel"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain ", of segment 00:00:00:00:00:00:00:00:00:01: mpls-tunnel"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "2 with a tunnel"
    And ping from "c1" to "10.0.0.2" should eventually succeed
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

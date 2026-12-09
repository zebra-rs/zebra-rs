@vpp_evpn_mh_srv6 @vpp_cradle @vpp
Feature: EVPN multihoming over SRv6 with VPP as the forwarding plane
  Phase 5 ("Forwarding plugin") of docs/design/vpp-zebra-rs-plan.md, the
  part of the Ethernet segments over SRv6: a device which is attached to
  two PEs, as in the feature of @vpp_evpn_mh_vxlan, with the PEs reached
  by SIDs as in the feature of @vpp_evpn_srv6. What zebra-rs gives the
  cradle plugin of VPP for the segment is the same; the PEs of the
  segment are named by their End.DT2U SIDs (`SetEsNhg`).

  As over VXLAN, a frame does not say which segment it is of: a PE tells
  what another PE of the segment sent over by who sent the packet (RFC
  8365 8.3.1). Over VXLAN that is the tunnel the frame came in at. Over
  SRv6 every frame comes in at the one interface the bridge domain has
  for its SIDs, and the plugin looks at the source address of the packet
  as it takes the frame out.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_evpn_srv6.

  Test Topology:
  ```
                                   ┌─memif─ e0 pe2 [VPP] e1 ──tap── eth0 ┐
   c1                pe1           │        2001:db8:12::2/64             │ bond0
   eth0 ────tap──── e1 [VPP] e0 ───┘        loop0 2001:db8::2 (DF)        ├─ ce
   10.0.0.1/24               e2 ───┐                                      │ 10.0.0.2/24
   02:00:00:00:c1:01               └─memif─ e0 pe3 [VPP] e1 ──tap── eth1 ┘ 02:00:00:00:ce:02
                     loop0 2001:db8::1      2001:db8:13::2/64
                                            loop0 2001:db8::3
  ```

  - As in the feature of @vpp_evpn_mh_vxlan: ce is a bond which sends on
    its link to pe3 and receives on both, e1 of pe2 and e1 of pe3 are the
    ports of Ethernet segment 00:00:00:00:00:00:00:00:00:01, and pe2 is
    the designated forwarder of VNI 100.
  - IS-IS with SRv6 carries the locators fcbb:bbbb:<PE>::/48, iBGP EVPN
    runs between the three loopbacks. pe2 and pe3 reach each other
    through pe1.
  - Of a locator, function 0x40 is the End.DT2M SID of VNI 100 and 0x41
    its End.DT2U SID.

  Config files:
  - pe1.yaml: as a PE of the feature of @vpp_evpn_srv6, with two neighbors.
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

  Scenario: The segment, its other PE and the SIDs of its PEs are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    Then BGP session in "pe1" to "2001:db8::2" should eventually be "Established"
    And BGP session in "pe1" to "2001:db8::3" should eventually be "Established"
    And VPP command "show cradle ports" in namespace "pe2" should eventually contain "port e1: tap1, bridge domain 100"
    And VPP command "show cradle ports" in namespace "pe3" should eventually contain "port e1: tap1, bridge domain 100"
    # The port of the segment, and the other PE by the address its packets
    # come from.
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "segment 00:00:00:00:00:00:00:00:00:01: index 0, ports e1 (cradle-relay1), peers 2001:db8::3"
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "segment 00:00:00:00:00:00:00:00:00:01: index 0, ports e1 (cradle-relay1), peers 2001:db8::2"
    # pe2 is the designated forwarder. pe3 is not: what another PE sent
    # over does not go on to its port.
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "bridge domain 100: not the designated forwarder"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain "cradle-relay1: to tap1, not-core not-segment 0 not-peer"
    And VPP command "show cradle relays" in namespace "pe2" should eventually contain "cradle-relay1: to tap1, not-segment 0 not-peer"
    # What comes in at the port is of the segment. What was sent to a SID
    # comes in at one interface, and each frame says who sent it.
    And VPP command "show cradle relays" in namespace "pe2" should contain "tap1: port segment 0"
    And VPP command "show cradle relays" in namespace "pe2" should contain "cradle-relay0: core, as each frame says"
    # The flooded frames go to the End.DT2M SIDs of the two other PEs.
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "SID fcbb:bbbb:1:40::: cradle-relay"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "SID fcbb:bbbb:3:40::: cradle-relay"
    And VPP command "show cradle l2" in namespace "pe2" should contain "0 addresses, a slot, flooded to"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe3" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: What the device sends to one PE does not come back to it from the other
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    And VPP is running in namespace "pe3"
    # A frame with the address of ce itself which comes in at ce is one
    # which came back.
    When I execute "tc qdisc add dev eth0 clsact" in namespace "ce"
    And I execute "tc filter add dev eth0 ingress pref 1 flower src_mac 02:00:00:00:ce:02 action drop" in namespace "ce"
    # ce sends on its link to pe3. Its ARP request is flooded by pe3, to
    # pe1 and to pe2: pe2 is the designated forwarder and would give it to
    # its port, but the packet is from the other PE of the segment.
    Then ping from "ce" to "10.0.0.1" should eventually succeed
    And VPP command "show errors" in namespace "pe2" should eventually contain "a router of the segment sent the fr"
    And command "tc -s filter show dev eth0 ingress pref 1" in namespace "ce" should eventually contain "Sent 0 bytes 0 pkt"
    And VPP command "show cradle fdb" in namespace "pe3" should eventually contain "bridge domain 100: 02:00:00:00:ce:02 learned at tap1"
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 02:00:00:00:ce:02 set at tap1"
    # For pe1 the address is behind the segment: behind the End.DT2U SIDs
    # of both PEs, and a flow takes one of them.
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:ce:02 at segment 00:00:00:00:00:00:00:00:00:01"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "2 with a tunnel, 1 addresses"
    And VPP command "show cradle l2" in namespace "pe1" should contain "SID fcbb:bbbb:2:41::"
    And VPP command "show cradle l2" in namespace "pe1" should contain "SID fcbb:bbbb:3:41::"
    And VPP command "show cradle relays" in namespace "pe1" should eventually contain ": to one of cradle-relay"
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
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain "cradle-relay1: to tap1, not-segment 0"
    And VPP command "show cradle relays" in namespace "pe3" should eventually not contain "not-peer"
    # For pe1 the address is behind one PE now.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "the routers of segment 00:00:00:00:00:00:00:00:00:01: SID fcbb:bbbb:3:41::, cradle-relay"
    When I execute "ip neigh flush dev eth0" in namespace "c1"
    Then ping from "c1" to "10.0.0.2" should eventually succeed
    And command "tc -s filter show dev eth1 ingress pref 3" in namespace "ce" should not contain "Sent 0 bytes 0 pkt"
    # pe2 comes back, with other SIDs of its locator, and is the designated
    # forwarder again.
    When I start zebra-rs in namespace "pe2"
    And I apply config "pe2.yaml" to namespace "pe2"
    Then VPP command "show cradle" in namespace "pe2" should eventually contain ", 2 sessions"
    And VPP command "show cradle l2" in namespace "pe3" should eventually contain "bridge domain 100: not the designated forwarder"
    And VPP command "show cradle relays" in namespace "pe3" should eventually contain "cradle-relay1: to tap1, not-core not-segment 0 not-peer"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "2 with a tunnel"
    And ping from "c1" to "10.0.0.2" should eventually succeed
    And ping from "ce" to "10.0.0.1" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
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

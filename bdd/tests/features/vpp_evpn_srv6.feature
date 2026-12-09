@vpp_evpn_srv6 @vpp_cradle @vpp
Feature: EVPN over SRv6 with VPP as the forwarding plane
  Phase 5 ("Forwarding plugin") of docs/design/vpp-zebra-rs-plan.md, the
  part of EVPN over SRv6 (RFC 9252): a bridge domain whose other PEs are
  reached with SIDs. zebra-rs takes two SIDs of its locator for a VNI and
  gives the cradle plugin of VPP what follows: the SIDs as local SIDs of
  the bridge domain (`AddLocalSid` with End.DT2M and End.DT2U), the
  End.DT2M SID of the other PE as where the flooded frames go
  (`AddReplSlot` with a SID) and each address of the other PE with its
  End.DT2U SID (`AddFdbRemote` with a SID).

  VPP has neither behaviour and no interface which puts a frame in a
  packet to a SID, so both are of the plugin: a behaviour which takes the
  frame out of its packet and gives it to the bridge domain, and a relay
  in the bridge domain for each SID of another PE, which puts the IPv6
  header in front of the frame.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_l3vpn_srv6.

  Test Topology:
  ```
   c1 ──tap── e1 pe1 [VPP] e0 ──────memif────── e0 pe2 [VPP] e1 ──tap── c2
   10.0.0.1          2001:db8:12::1/64   2001:db8:12::2/64          10.0.0.2
   02:00:00:00:c1:01 loop0 2001:db8::1   loop0 2001:db8::2  02:00:00:00:c2:01
                     fcbb:bbbb:1::/48    fcbb:bbbb:2::/48
  ```

  - Each PE is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs; br100 with e1 and the VXLAN device of
    VNI 100 says which bridge domain e1 is of and that there is a VNI:
    nothing is sent with VXLAN.
  - IS-IS with SRv6 between the PEs carries the locators, iBGP EVPN runs
    between the loopbacks.
  - Of the locator of a PE, function 0x40 is the End.DT2M SID of VNI 100
    and 0x41 its End.DT2U SID: the first two zebra-rs gives to services.

  Config files:
  - pe1.yaml, pe2.yaml: IS-IS with SRv6, EVPN with `encapsulation: srv6`.

  Scenario: Two VPP routers come up, each with a host
    Given a clean test environment
    When I create namespace "c1"
    And I create namespace "c2"
    And I create namespace "pe1"
    And I create namespace "pe2"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "c1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "c2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "pe2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe2"
    And I execute "sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1" in namespace "c1"
    And I execute "sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1" in namespace "c2"
    And I execute "ip link set eth0 address 02:00:00:00:c1:01" in namespace "c1"
    And I execute "ip link set eth0 address 02:00:00:00:c2:01" in namespace "c2"
    And I add address "10.0.0.1/24" to interface "eth0" in namespace "c1"
    And I add address "10.0.0.2/24" to interface "eth0" in namespace "c2"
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
    And I wait for interface "vxlan100" in namespace "pe1"
    And I wait for interface "vxlan100" in namespace "pe2"
    And I execute "ip link set vxlan100 master br100" in namespace "pe1"
    And I execute "ip link set vxlan100 master br100" in namespace "pe2"
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 1 sessions"
    And isis neighbor in namespace "pe1" at level 2 on interface "e0" should be up

  Scenario: The SID of the bridge domain and the one of the other PE are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    Then BGP session in "pe1" to "2001:db8::2" should eventually be "Established"
    And VPP command "show cradle ports" in namespace "pe1" should eventually contain "port e1: tap1, bridge domain 100"
    And VPP command "show cradle ports" in namespace "pe2" should eventually contain "port e1: tap1, bridge domain 100"
    # The SID for the frames which are flooded: a local SID of VPP with a
    # behaviour of the plugin. What is sent to it comes in at a relay of
    # the bridge domain, which nothing is sent to.
    And VPP command "show cradle sids" in namespace "pe1" should eventually contain "SID fcbb:bbbb:1:40::/128 End.DT2M bridge domain 100"
    And VPP command "show cradle sids" in namespace "pe2" should eventually contain "SID fcbb:bbbb:2:40::/128 End.DT2M bridge domain 100"
    And VPP command "show sr localsids" in namespace "pe1" should contain "cradle.dt2"
    And VPP command "show ip6 fib fcbb:bbbb:1:40::/128" in namespace "pe1" should contain "cradle-srv6-end-dt2: bridge domain index"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "SIDs at cradle-relay0"
    And VPP command "show cradle relays" in namespace "pe1" should contain "cradle-relay0: to nothing, drops everything"
    And VPP command "show cradle relays" in namespace "pe1" should contain "cradle-relay0: core, as each frame says"
    # The SID of the other PE for them: a relay which is flooded to, and
    # which puts a frame in a packet to the SID.
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "SID fcbb:bbbb:2:40::: cradle-relay1, 0 addresses, a slot, flooded to"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "SID fcbb:bbbb:1:40::: cradle-relay1, 0 addresses, a slot, flooded to"
    And VPP command "show cradle relays" in namespace "pe1" should contain "cradle-relay1: to SID fcbb:bbbb:2:40::"
    # The packets are sent from the address of this router, and the SID is
    # reached by the route of IS-IS to the locator.
    And VPP command "show cradle" in namespace "pe1" should eventually contain "sent from 2001:db8::1"
    And VPP command "show ip6 fib fcbb:bbbb:2::/48" in namespace "pe1" should eventually contain "memif"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The hosts reach each other, by the addresses VPP learned and zebra-rs advertised with a SID
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The first frames are flooded, to the End.DT2M SID of the other PE.
    Then ping from "c1" to "10.0.0.2" should eventually succeed
    And VPP command "show interface cradle-relay0" in namespace "pe2" should contain "rx packets"
    And VPP command "show interface cradle-relay1" in namespace "pe1" should contain "tx packets"
    # VPP learned the address of the host at the port, zebra-rs advertised
    # it with an End.DT2U SID of its own, which it took for that.
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:c1:01 learned at tap1"
    And VPP command "show cradle sids" in namespace "pe1" should eventually contain "SID fcbb:bbbb:1:41::/128 End.DT2U bridge domain 100"
    And show command "show bgp evpn" in namespace "pe2" should eventually contain "[2]:[0]:[48]:[02:00:00:00:c1:01]"
    # For the other PE the address is behind that SID: at a second relay
    # in the L2 FIB.
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 02:00:00:00:c1:01 at SID fcbb:bbbb:1:41::"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:c2:01 at SID fcbb:bbbb:2:41::"
    And VPP command "show cradle l2" in namespace "pe1" should eventually contain "SID fcbb:bbbb:2:41::: cradle-relay2, 1 addresses"
    And VPP command "show cradle relays" in namespace "pe1" should contain "cradle-relay2: to SID fcbb:bbbb:2:41::"
    And VPP command "show l2fib all" in namespace "pe1" should contain "cradle-relay2"
    And ping from "c2" to "10.0.0.1" should eventually succeed
    And VPP command "show interface cradle-relay2" in namespace "pe1" should eventually contain "tx packets"
    And VPP command "show cradle" in namespace "pe1" should contain "2 tunnels, 2 made, 0 removed, 0 failed"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: An address VPP forgets is withdrawn, and advertised again when VPP learns it again
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    When I run VPP command "l2fib flush-mac all" in namespace "pe1"
    Then VPP command "show cradle fdb" in namespace "pe2" should eventually not contain "02:00:00:00:c1:01"
    And VPP command "show cradle fdb" in namespace "pe1" should contain "bridge domain 100: 02:00:00:00:c2:01 at SID fcbb:bbbb:2:41::"
    And ping from "c1" to "10.0.0.2" should eventually succeed
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 02:00:00:00:c1:01 at SID fcbb:bbbb:1:41::"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A zebra-rs that is killed and starts again takes SIDs again, and the hosts reach each other
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The harness stops a zebra-rs with SIGKILL: VPP keeps what it has.
    When I stop zebra-rs in namespace "pe1"
    Then VPP command "show cradle fdb" in namespace "pe2" should eventually not contain "02:00:00:00:c1:01"
    And VPP command "show cradle l2" in namespace "pe2" should eventually not contain "SID fcbb:bbbb:1:40::"
    And VPP command "show cradle sids" in namespace "pe1" should contain "SID fcbb:bbbb:1:40::/128 End.DT2M bridge domain 100"
    When I start zebra-rs in namespace "pe1"
    And I apply config "pe1.yaml" to namespace "pe1"
    # The new zebra-rs begins a resync: VPP removes nothing. It gives out
    # the SIDs of its locator anew, and the VNI does not get the two it
    # had: what the zebra-rs before it set which is not set again stays a
    # local SID of VPP until the resync ends, two minutes on, and nothing
    # is sent to it.
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 2 sessions"
    And BGP session in "pe1" to "2001:db8::2" should eventually be "Established"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "SID fcbb:bbbb:1:"
    And VPP command "show cradle l2" in namespace "pe2" should eventually contain "a slot, flooded to"
    And VPP command "show cradle fdb" in namespace "pe2" should eventually contain "bridge domain 100: 02:00:00:00:c1:01 at SID fcbb:bbbb:1:"
    And VPP command "show cradle fdb" in namespace "pe1" should eventually contain "bridge domain 100: 02:00:00:00:c2:01 at SID fcbb:bbbb:2:41::"
    And ping from "c1" to "10.0.0.2" should eventually succeed
    And ping from "c2" to "10.0.0.1" should eventually succeed
    And VPP command "show cradle" in namespace "pe1" should contain "flushes:       0,"
    # One call of the new zebra-rs fails, and is said in the log of VPP.
    # The VXLAN device was there before its configuration and the kernel
    # has no VNI for it yet: zebra-rs takes a SID for VNI 0 first, which
    # is no bridge domain, and VPP refuses it.
    And VPP command "show log" in namespace "pe1" should contain "AddLocalSid failed with status 3: SID fcbb:bbbb:1:40::/128: 0 is not the id of a bridge domain"
    And VPP command "show cradle" in namespace "pe1" should contain ", 1 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I stop VPP in namespace "pe1"
    And I stop VPP in namespace "pe2"
    And I delete namespace "c1"
    And I delete namespace "c2"
    And I delete namespace "pe1"
    And I delete namespace "pe2"
    Then the test environment should be clean

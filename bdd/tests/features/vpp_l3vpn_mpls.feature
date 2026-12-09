@vpp_l3vpn_mpls @vpp_cradle @vpp
Feature: An L3VPN over SR-MPLS with VPP as the forwarding plane of every router
  Phase 3 ("MPLS and SRv6 L3") of docs/design/vpp-zebra-rs-plan.md, the MPLS
  half: the labels. zebra-rs gives the cradle plugin of VPP what it gives
  the kernel — the incoming labels (`AddIlm`) and the nexthops with the
  labels to put on (`SetNexthop`) — and VPP forwards by them: a PE puts two
  labels on a packet of the VPN, the P router takes the outer one off, and
  the other PE takes the label of the VRF off and looks the packet up in
  the table of the VRF.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_cradle, and the
  mpls_router module of Linux, as for every feature with labels.

  Test Topology:
  ```
   h1          pe1 (VRF cust)            p               pe2 (VRF cust)         h2
   eth0 ─tap─ e1  [VPP]  e0 ─memif─ e0 [VPP] e1 ─memif─ e0  [VPP]  e1 ─tap─ eth0
   10.1.1.2      .1   10.0.12.1    .2      10.0.23.1    .2      10.1.2.1     10.1.2.2
   2001:db8:1::2                                                             2001:db8:2::2
                 loop0 192.168.1.1   loop0 192.168.1.2   loop0 192.168.1.3
                 node SID 16001      node SID 16002      node SID 16003
                      e2 ───────────────── memif ───────────────── e2
                      2001:db8:12::1                   2001:db8:12::2
  ```

  - Each router is one namespace with one VPP, the linux-cp taps of its
    interfaces, and one zebra-rs. IS-IS level 2 with SR-MPLS runs between
    the three, over IPv4.
  - IPv4 of the VPN: iBGP VPNv4 between the loopbacks of the PEs. A packet
    goes through p under two labels, the node SID of the other PE and the
    label of the VRF; p takes the first off (penultimate hop popping).
  - IPv6 of the VPN: zebra-rs has no IPv4-mapped next hop for VPNv6 (6VPE),
    and IS-IS no node SID for an IPv6 prefix, so an IPv6 route of the VPN
    needs a next hop that is reached without a label of its own. That is
    what e2 is for: iBGP VPNv6 between the two addresses of that link, and a
    packet goes over it under the label of the VRF alone.
  - zebra-rs has one label for a VRF, for both families; VPP has an entry
    for a label which is for one family. The plugin's node
    `cradle-mpls-pop-ip` is in between: it looks at the packet under the
    label.
  - The plugin enables MPLS on every interface linux-cp has a pair for,
    from the first label on, as zebra-rs enables it on every link in Linux.
    linux-cp then enables it on the tap as well, which is how the BGP
    session between the loopbacks, whose packets Linux sends with a label,
    gets through VPP.

  Config files:
  - pe1.yaml, pe2.yaml: IS-IS with a node SID, VRF cust with `e1` as a port of the engine, VPNv4 between the loopbacks and VPNv6 over `e2`, and `system cradle`.
  - p.yaml: IS-IS with a node SID on both links, and `system cradle`.
  - pe1_uniform.yaml, pe2_uniform.yaml: the same PEs with `mpls ttl propagate uniform`.

  Scenario: Three VPP routers come up and zebra-rs finds the plugin
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "pe1"
    And I create namespace "p"
    And I create namespace "pe2"
    And I create namespace "h2"
    And I start VPP with the cradle plugin in namespace "pe1"
    And I start VPP with the cradle plugin in namespace "p"
    And I start VPP with the cradle plugin in namespace "pe2"
    And I connect VPP in namespace "pe1" interface "e0" to VPP in namespace "p" interface "e0" with memif
    And I connect VPP in namespace "p" interface "e1" to VPP in namespace "pe2" interface "e0" with memif
    And I connect VPP in namespace "pe1" interface "e2" to VPP in namespace "pe2" interface "e2" with memif
    And I connect VPP in namespace "pe1" interface "e1" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "pe2" interface "e1" to namespace "h2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "pe1"
    And I create VPP loopback "loop0" in namespace "p"
    And I create VPP loopback "loop0" in namespace "pe2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "p"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "pe2"
    And I add address "10.1.1.2/24" to interface "eth0" in namespace "h1"
    And I add address "2001:db8:1::2/64" to interface "eth0" in namespace "h1"
    And I add route "default" via "10.1.1.1" in namespace "h1"
    And I add route "::/0" via "2001:db8:1::1" in namespace "h1"
    And I add address "10.1.2.2/24" to interface "eth0" in namespace "h2"
    And I add address "2001:db8:2::2/64" to interface "eth0" in namespace "h2"
    And I add route "default" via "10.1.2.1" in namespace "h2"
    And I add route "::/0" via "2001:db8:2::1" in namespace "h2"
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

  Scenario: IS-IS comes up and its labels are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "p"
    And VPP is running in namespace "pe2"
    Then isis neighbor in namespace "pe1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "pe2" at level 2 on interface "e0" should be up
    # What Linux has, VPP has: the node SID of the other PE is swapped ...
    And command "ip -f mpls route" in namespace "pe1" should eventually contain "16003 as to 16003 via inet 10.0.12.2 dev e0"
    And VPP command "show mpls fib 16003" in namespace "pe1" should eventually contain "labels:[[16003 pipe ttl:255 exp:0]]"
    And VPP command "show mpls fib 16003" in namespace "pe1" should contain "10.0.12.2 memif1/0"
    And VPP command "show mpls fib 16003" in namespace "pe1" should contain "cradle refs"
    # ... and p, the hop before that PE, takes it off.
    And command "ip -f mpls route" in namespace "p" should eventually contain "16003 via inet 10.0.23.2 dev e1"
    And VPP command "show mpls fib 16003" in namespace "p" should eventually contain "labels:[[pop pipe"
    And VPP command "show mpls fib 16003" in namespace "p" should contain "10.0.23.2 memif2/0"
    And VPP command "show mpls fib 16001" in namespace "p" should eventually contain "10.0.12.1 memif1/0"
    # A route to the loopback of the other PE puts that label on.
    And VPP command "show ip fib 192.168.1.3/32" in namespace "pe1" should eventually contain "labels:[[16003 pipe ttl:255 exp:0]]"
    # MPLS is enabled on what linux-cp has a pair for: on p the two links
    # and the loopback.
    And VPP command "show cradle" in namespace "p" should contain "MPLS enabled on 3 interfaces"
    And VPP command "show mpls interface" in namespace "p" should contain "memif1/0"
    And command "sysctl net.mpls.conf.e0.input" in namespace "p" should eventually contain "= 1"
    And VPP command "show cradle" in namespace "p" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The routes of the VPN are in the table of the VRF, under the labels
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The sessions: VPNv4 between the loopbacks, through labels; VPNv6 on e2.
    Then BGP session in "pe1" to "192.168.1.3" should eventually be "Established"
    And BGP session in "pe1" to "2001:db8:12::2" should eventually be "Established"
    And show command "show bgp vpnv4" in namespace "pe1" should eventually contain "10.1.2.0/24"
    And show command "show bgp vpnv6" in namespace "pe1" should eventually contain "2001:db8:2::/64"
    # IPv4: through p, the node SID of pe2 and the label of the VRF.
    And command "ip route show vrf cust" in namespace "pe1" should eventually contain "encap mpls  16003/24000 via 10.0.12.2 dev e0 proto bgp"
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should eventually contain "labels:[[16003 pipe ttl:255 exp:0][24000 pipe ttl:255 exp:0]]"
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should contain "10.0.12.2 memif1/0"
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should contain "cradle refs"
    # IPv6: to the neighbour, the label of the VRF alone.
    And VPP command "show ip6 fib table 1 2001:db8:2::/64" in namespace "pe1" should eventually contain "labels:[[24000 pipe ttl:255 exp:0]]"
    And VPP command "show ip6 fib table 1 2001:db8:2::/64" in namespace "pe1" should contain "2001:db8:12::2 memif2/0"
    # Not in the default table: there the default route covers it.
    And VPP command "show ip fib 10.1.2.0/24" in namespace "pe1" should contain "0.0.0.0/0"
    # The label of the VRF: one label, popped into the table of the VRF,
    # whichever family is under it. Only as the last label of a packet.
    And VPP command "show mpls fib 24000" in namespace "pe2" should eventually contain "cradle-mpls-pop-ip: ip4 table 1, ip6 table 1, pipe"
    And VPP command "show mpls fib 24000" in namespace "pe2" should contain "24000:eos/21"
    And VPP command "show mpls fib 24000" in namespace "pe2" should eventually not contain "24000:neos/21"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The hosts reach each other through the VPN, and VPP is what forwards
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "p"
    And VPP is running in namespace "pe2"
    Then ping from "h1" to "10.1.2.2" should eventually succeed
    And ping from "h2" to "10.1.1.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed
    # The address of the other PE in the VRF: VPP answers that itself.
    And ping from "h1" to "10.1.2.1" should eventually succeed
    # The two PEs are the two hops the customer sees: the labels have a TTL
    # of their own (pipe), p does not count.
    And command "ping -c 1 -W 2 10.1.2.2" in namespace "h1" should eventually contain "ttl=62"
    And command "ping -c 1 -W 2 2001:db8:2::2" in namespace "h1" should eventually contain "ttl=62"
    # By VPP: p forwards a label, and pe2 pops the label of the VRF for a
    # packet of either family.
    When I run VPP command "clear trace" in namespace "p"
    And I run VPP command "trace add memif-input 100" in namespace "p"
    And I run VPP command "clear trace" in namespace "pe2"
    And I run VPP command "trace add memif-input 100" in namespace "pe2"
    Then ping from "h1" to "10.1.2.2" should succeed
    And ping from "h1" to "2001:db8:2::2" should succeed
    And VPP command "show trace max 100" in namespace "p" should contain "label 16003 ttl 255"
    And VPP command "show trace max 100" in namespace "p" should contain "mpls-output"
    And VPP command "show trace max 100" in namespace "pe2" should contain "the packet is IPv4"
    And VPP command "show trace max 100" in namespace "pe2" should contain "ip4-mpls-label-disposition-pipe"
    And VPP command "show trace max 100" in namespace "pe2" should contain "the packet is IPv6"
    And VPP command "show trace max 100" in namespace "pe2" should contain "ipv6 via 2001:db8:2::2 tap1"
    # Not by the kernel of a PE.
    And command "nstat -asz --json IpForwDatagrams" in namespace "pe1" should eventually contain '"IpForwDatagrams":0}'
    And command "nstat -asz --json IpForwDatagrams" in namespace "pe2" should eventually contain '"IpForwDatagrams":0}'

  Scenario: A zebra-rs that is killed and starts again keeps the labels, and has the other TTL model for its own
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    # The harness stops a zebra-rs with SIGKILL: its routes and labels stay
    # in the kernel, and in VPP.
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pe2"
    And I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pe2"
    And I apply config "pe1_uniform.yaml" to namespace "pe1"
    And I apply config "pe2_uniform.yaml" to namespace "pe2"
    # The new zebra-rs begins a resync: VPP removes nothing.
    Then VPP command "show cradle" in namespace "pe1" should eventually contain ", 2 sessions"
    And VPP command "show cradle" in namespace "pe2" should eventually contain ", 2 sessions"
    # A label the earlier run left is a leftover to the new one, which
    # knows no more of it than the kernel's dump says. It is held, for the
    # kernel and for VPP, until a label of the new run takes its place or
    # the leftovers are swept, two minutes on: the label of the VRF of the
    # earlier run is still what that run made it.
    And command "ip -f mpls route" in namespace "pe2" should eventually contain "24000 dev cust proto bgp"
    And VPP command "show mpls fib 24000" in namespace "pe2" should contain "cradle-mpls-pop-ip: ip4 table 1, ip6 table 1, pipe"
    # The VRF gets the next label from the new run, in the model that run
    # is configured with: the packet gets the TTL of the label.
    And command "ip -f mpls route" in namespace "pe2" should eventually contain "24001 dev cust proto bgp"
    And VPP command "show mpls fib 24001" in namespace "pe2" should eventually contain "cradle-mpls-pop-ip: ip4 table 1, ip6 table 1, uniform"
    And VPP command "show mpls fib 24001" in namespace "pe1" should eventually contain "cradle-mpls-pop-ip: ip4 table 1, ip6 table 1, uniform"
    # A label of IS-IS is the same label again, and was a swap all along:
    # what the new run sends replaces what is there, now with the TTL of
    # the packet on the label.
    And VPP command "show mpls fib 16003" in namespace "pe1" should eventually contain "labels:[[16003 uniform ttl:0 exp:0]]"
    And VPP command "show mpls fib 16003" in namespace "pe1" should contain "10.0.12.2 memif1/0"
    # The routes of the VPN, under the new label of the other PE.
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should eventually contain "labels:[[16003 uniform ttl:0 exp:0][24001 uniform ttl:0 exp:0]]"
    And VPP command "show ip fib table 1 10.1.1.0/24" in namespace "pe2" should eventually contain "labels:[[16001 uniform ttl:0 exp:0][24001 uniform ttl:0 exp:0]]"
    And VPP command "show ip6 fib table 1 2001:db8:2::/64" in namespace "pe1" should eventually contain "labels:[[24001 uniform ttl:0 exp:0]]"
    And VPP command "show cradle" in namespace "pe1" should contain "flushes:       0,"
    And VPP command "show cradle" in namespace "pe2" should contain "flushes:       0,"
    And ping from "h1" to "10.1.2.2" should eventually succeed
    And ping from "h2" to "10.1.1.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed
    # The customer still counts two hops. p takes its label off without a
    # TTL model, the contract has none for a label that is popped on the
    # way, so the hop of p is not handed on to the label under it.
    And command "ping -c 1 -W 2 10.1.2.2" in namespace "h1" should eventually contain "ttl=62"
    And VPP command "show cradle" in namespace "pe1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "pe2" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A VRF that leaves BGP takes its label out of VPP
    Given the test topology exists
    And VPP is running in namespace "pe1"
    And VPP is running in namespace "pe2"
    When I apply command "delete router bgp vrf cust" in namespace "pe2"
    Then command "ip -f mpls route" in namespace "pe2" should eventually not contain "24001"
    And VPP command "show mpls fib 24001" in namespace "pe2" should eventually not contain "cradle-mpls-pop-ip"
    # pe1 loses the routes to the site of pe2, of both families.
    And VPP command "show ip fib table 1 10.1.2.0/24" in namespace "pe1" should eventually not contain "cradle refs"
    And VPP command "show ip6 fib table 1 2001:db8:2::/64" in namespace "pe1" should eventually not contain "cradle refs"
    And ping from "h1" to "10.1.2.2" should fail
    # The labels of IS-IS stay.
    And VPP command "show mpls fib 16001" in namespace "pe2" should contain "cradle refs"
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
    And I delete namespace "pe1"
    And I delete namespace "p"
    And I delete namespace "pe2"
    And I delete namespace "h2"
    Then the test environment should be clean

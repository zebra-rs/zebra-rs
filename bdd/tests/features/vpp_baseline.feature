@vpp_baseline @vpp
Feature: zebra-rs is the control plane of stock VPP through linux-cp and linux-nl
  Phase 0 ("Baseline") of docs/design/vpp-zebra-rs-plan.md: fd.io VPP as
  the data plane of a router, with nothing of zebra-rs changed and no
  plugin of ours in VPP. zebra-rs installs in the kernel as it always
  does. Two VPP plugins do the rest: linux-cp gives the control plane a
  Linux tap for each VPP interface and hands it what VPP does not forward
  itself; linux-nl mirrors link state, addresses, neighbours and routes
  from the kernel into VPP, which forwards.

  The gate of the phase is that IS-IS, OSPF and BGP sessions come up over
  the taps and that pings forward through VPP.

  Prerequisite: VPP v26.06 or later (for `lcp osi-proto`) with the
  plugins linux_cp, linux_nl, memif, tap, ping, osi and ppp. The harness
  runs `/usr/bin/vpp`; for a VPP that is not installed, set
  `ZEBRA_VPP_BIN` to its `vpp` binary (`vppctl` is taken from the same
  directory) and `ZEBRA_VPP_PLUGIN_PATH` to its plugin directory.
  `make all` leaves the features tagged `@vpp` out on a host without VPP.

  Test Topology:
  ```
   h1                     r1                                 r2                     h2
   eth0 ───── tap ───── e1  [VPP]  e0 ───── memif ───── e0  [VPP]  e1 ───── tap ───── eth0
   10.0.1.2/24      10.0.1.1     10.0.12.1/30      10.0.12.2     10.0.2.1      10.0.2.2/24
   2001:db8:1::2    ::1          2001:db8:12::1    ::2           ::1           2001:db8:2::2
                    loop0 192.168.1.1/32                loop0 192.168.1.2/32
                          2001:db8::1/128                     2001:db8::2/128
  ```

  - A router is ONE namespace holding one VPP, the linux-cp taps of its
    interfaces (`e0`, `e1`, `loop0`) and one zebra-rs. zebra-rs sees only
    the taps: it assigns the addresses, and linux-nl copies them to the
    VPP interfaces `memif1/0`, `tap1` and `loop0`.
  - IS-IS (level 2, point-to-point) and OSPFv2 run over `e0` and carry
    `loop0`. IS-IS also carries the IPv6 subnet of the host.
  - iBGP (AS 65000) runs between the `loop0` addresses and carries the
    IPv4 subnet of the host. The next hop of its routes is the far
    `loop0`, which is on no link: zebra-rs installs them with the
    attached next hop that resolves to, `via 10.0.12.x dev e0`. VPP needs
    that: it does not answer ARP for an address that is not on the
    receiving interface, as a Linux neighbour does for its loopback.
    See bdd/vpp-lab/README.md and the `@bgp_recursive_nexthop` feature.
  - The first packet to a new destination is lost while VPP resolves the
    neighbour, so the first ping of each destination is a polled one.
  - Every scenario but the first and the last opens with `VPP is running`:
    a VPP that is gone ends the scenario there, with VPP's last words,
    instead of at a ping that times out.

  Config files:
  - r1.yaml: addresses of loop0, e0 and e1; IS-IS, OSPFv2 and iBGP to 192.168.1.2, originating 10.0.1.0/24.
  - r2.yaml: the mirror image; iBGP to 192.168.1.1, originating 10.0.2.0/24.

  Scenario: Two VPP routers come up with a linux-cp tap for each interface
    Given a clean test environment
    # All four namespaces before the VPPs: a tap to a host names the
    # host's namespace.
    When I create namespace "h1"
    And I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "h2"
    And I start VPP in namespace "r1"
    And I start VPP in namespace "r2"
    And I connect VPP in namespace "r1" interface "e0" to VPP in namespace "r2" interface "e0" with memif
    And I connect VPP in namespace "r1" interface "e1" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "r2" interface "e1" to namespace "h2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "r1"
    And I create VPP loopback "loop0" in namespace "r2"
    # IS-IS is not IP: without this VPP drops its frames and no hello
    # reaches the tap.
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r2"
    And I add address "10.0.1.2/24" to interface "eth0" in namespace "h1"
    And I add address "2001:db8:1::2/64" to interface "eth0" in namespace "h1"
    And I add route "default" via "10.0.1.1" in namespace "h1"
    And I add route "::/0" via "2001:db8:1::1" in namespace "h1"
    And I add address "10.0.2.2/24" to interface "eth0" in namespace "h2"
    And I add address "2001:db8:2::2/64" to interface "eth0" in namespace "h2"
    And I add route "default" via "10.0.2.1" in namespace "h2"
    And I add route "::/0" via "2001:db8:2::1" in namespace "h2"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    # The pairs, VPP interface and tap.
    Then VPP command "show lcp phy memif1/0" in namespace "r1" should contain " e0 "
    And VPP command "show lcp phy tap1" in namespace "r1" should contain " e1 "
    And VPP command "show lcp phy loop0" in namespace "r1" should contain " loop0 "
    And VPP command "show lcp phy memif1/0" in namespace "r2" should contain " e0 "
    And VPP command "show lcp phy tap1" in namespace "r2" should contain " e1 "
    And VPP command "show lcp phy loop0" in namespace "r2" should contain " loop0 "
    # The taps were brought up in Linux, and only there.
    And VPP command "show interface address memif1/0" in namespace "r1" should eventually contain "memif1/0 (up)"
    And VPP command "show interface address tap1" in namespace "r1" should eventually contain "tap1 (up)"
    And VPP command "show interface address loop0" in namespace "r1" should eventually contain "loop0 (up)"
    And VPP command "show interface address memif1/0" in namespace "r2" should eventually contain "memif1/0 (up)"
    And VPP command "show interface address tap1" in namespace "r2" should eventually contain "tap1 (up)"
    And VPP command "show interface address loop0" in namespace "r2" should eventually contain "loop0 (up)"

  Scenario: The addresses zebra-rs gave the taps are on the VPP interfaces
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    Then VPP command "show interface address memif1/0" in namespace "r1" should eventually contain "L3 10.0.12.1/30"
    And VPP command "show interface address memif1/0" in namespace "r1" should eventually contain "L3 2001:db8:12::1/64"
    And VPP command "show interface address tap1" in namespace "r1" should eventually contain "L3 10.0.1.1/24"
    And VPP command "show interface address tap1" in namespace "r1" should eventually contain "L3 2001:db8:1::1/64"
    And VPP command "show interface address loop0" in namespace "r1" should eventually contain "L3 192.168.1.1/32"
    And VPP command "show interface address loop0" in namespace "r1" should eventually contain "L3 2001:db8::1/128"
    And VPP command "show interface address memif1/0" in namespace "r2" should eventually contain "L3 10.0.12.2/30"
    And VPP command "show interface address memif1/0" in namespace "r2" should eventually contain "L3 2001:db8:12::2/64"
    And VPP command "show interface address tap1" in namespace "r2" should eventually contain "L3 10.0.2.1/24"
    And VPP command "show interface address tap1" in namespace "r2" should eventually contain "L3 2001:db8:2::1/64"
    And VPP command "show interface address loop0" in namespace "r2" should eventually contain "L3 192.168.1.2/32"
    And VPP command "show interface address loop0" in namespace "r2" should eventually contain "L3 2001:db8::2/128"

  Scenario: IS-IS, OSPF and BGP come up over the tap of the memif link
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    Then isis neighbor in namespace "r1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "e0" should be up
    And show command "show ospf neighbor" in namespace "r1" should eventually contain "Full"
    And show command "show ospf neighbor" in namespace "r1" should contain "e0:10.0.12.1"
    And show command "show ospf neighbor" in namespace "r2" should eventually contain "Full"
    And show command "show ospf neighbor" in namespace "r2" should contain "e0:10.0.12.2"
    And BGP session in "r1" to "192.168.1.2" should eventually be "Established"
    And BGP session in "r2" to "192.168.1.1" should eventually be "Established"

  Scenario: What zebra-rs installs in the kernel is in VPP's FIB
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    # BGP: the IPv4 subnet of the far host, in the kernel and, mirrored by
    # linux-nl, in VPP by way of the memif. The next hop of the BGP path
    # is the far loop0; what is installed is the neighbour that reaches
    # it, which VPP can resolve on the link.
    Then show command "show ip route" in namespace "r1" should eventually contain "via 192.168.1.2 (recursive)"
    And kernel route "10.0.2.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev e0 proto bgp"
    And kernel route "10.0.2.0/24" in namespace "r1" should eventually not contain "192.168.1.2"
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 memif1/0"
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should contain "lcp-rt-dynamic"
    And kernel route "10.0.1.0/24" in namespace "r2" should eventually contain "via 10.0.12.1 dev e0 proto bgp"
    And kernel route "10.0.1.0/24" in namespace "r2" should eventually not contain "192.168.1.1"
    And VPP command "show ip fib 10.0.1.0/24" in namespace "r2" should eventually contain "via 10.0.12.1 memif1/0"
    # IS-IS: the far loopback, and the IPv6 subnet of the far host by way
    # of the neighbour's link-local address.
    And kernel route "192.168.1.2/32" in namespace "r1" should eventually contain "via 10.0.12.2 dev e0"
    And VPP command "show ip fib 192.168.1.2/32" in namespace "r1" should eventually contain "via 10.0.12.2 memif1/0"
    And kernel route "2001:db8:2::/64" in namespace "r1" should eventually contain "dev e0 proto isis"
    And VPP command "show ip6 fib 2001:db8:2::/64" in namespace "r1" should eventually contain "via fe80::"
    And VPP command "show ip6 fib 2001:db8:2::/64" in namespace "r1" should contain "memif1/0"
    And kernel route "2001:db8:1::/64" in namespace "r2" should eventually contain "dev e0 proto isis"
    And VPP command "show ip6 fib 2001:db8:1::/64" in namespace "r2" should eventually contain "via fe80::"

  Scenario: The hosts reach each other and the far loopback through both VPPs
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    # h1 -> h2: IPv4 by the BGP route, IPv6 by the IS-IS route.
    Then ping from "h1" to "10.0.2.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed
    # h1 -> loop0 of r2.
    And ping from "h1" to "192.168.1.2" should eventually succeed
    And ping from "h1" to "2001:db8::2" should eventually succeed
    # And back.
    And ping from "h2" to "10.0.1.2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed

  Scenario: Transit is forwarded by VPP and not by the kernel of a router
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    When I run VPP command "clear trace" in namespace "r1"
    And I run VPP command "clear trace" in namespace "r2"
    And I run VPP command "trace add memif-input 100" in namespace "r1"
    And I run VPP command "trace add memif-input 100" in namespace "r2"
    Then ping from "h1" to "10.0.2.2" should succeed
    And ping from "h1" to "2001:db8:2::2" should succeed
    # r2 took the echo requests off the memif and rewrote them for h2,
    # out of its tap: VPP's own IP forwarding path.
    And VPP command "show trace max 100" in namespace "r2" should contain "ip4-rewrite"
    And VPP command "show trace max 100" in namespace "r2" should contain "ipv4 via 10.0.2.2 tap1"
    And VPP command "show trace max 100" in namespace "r2" should contain "ip6-rewrite"
    And VPP command "show trace max 100" in namespace "r2" should contain "ipv6 via 2001:db8:2::2 tap1"
    # r1 did the same with the replies, for h1.
    And VPP command "show trace max 100" in namespace "r1" should contain "ipv4 via 10.0.1.2 tap1"
    And VPP command "show trace max 100" in namespace "r1" should contain "ipv6 via 2001:db8:1::2 tap1"
    # The kernel of a router forwards as well (zebra-rs turns forwarding
    # on) and has the same routes, but no packet came its way.
    And command "nstat -asz --json IpForwDatagrams" in namespace "r1" should eventually contain '"IpForwDatagrams":0}'
    And command "nstat -asz --json Ip6OutForwDatagrams" in namespace "r1" should eventually contain '"Ip6OutForwDatagrams":0}'
    And command "nstat -asz --json IpForwDatagrams" in namespace "r2" should eventually contain '"IpForwDatagrams":0}'
    And command "nstat -asz --json Ip6OutForwDatagrams" in namespace "r2" should eventually contain '"Ip6OutForwDatagrams":0}'

  Scenario: A tap taken down in Linux takes the VPP interface down, and up again
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    When I make namespace "r1" interface "e1" down
    Then VPP command "show interface address tap1" in namespace "r1" should eventually contain "tap1 (dn)"
    And ping from "h1" to "10.0.2.2" should fail
    When I make namespace "r1" interface "e1" up
    Then VPP command "show interface address tap1" in namespace "r1" should eventually contain "tap1 (up)"
    And ping from "h1" to "10.0.2.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed

  Scenario: A VLAN device made in Linux on a tap becomes a VPP sub-interface
    Given the test topology exists
    And VPP is running in namespace "r1"
    When I execute "ip link add link e0 name e0.100 type vlan id 100" in namespace "r1"
    Then VPP command "show lcp phy memif1/0.100" in namespace "r1" should eventually contain " e0.100 "
    When I add address "10.0.100.1/24" to interface "e0.100" in namespace "r1"
    Then VPP command "show interface address memif1/0.100" in namespace "r1" should eventually contain "L3 10.0.100.1/24"
    When I execute "ip link del e0.100" in namespace "r1"
    Then VPP command "show interface" in namespace "r1" should eventually not contain "memif1/0.100"
    And VPP command "show lcp" in namespace "r1" should eventually not contain "e0.100"
    # The link under it is as it was.
    And VPP command "show lcp phy memif1/0" in namespace "r1" should contain " e0 "
    And ping from "h1" to "10.0.2.2" should eventually succeed

  # The VPPs after the daemons and before the namespaces: deleting a
  # namespace does not end the VPP in it. Stopping a VPP removes its taps,
  # among them the `eth0` of its host.
  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop VPP in namespace "r1"
    And I stop VPP in namespace "r2"
    And I delete namespace "h1"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "h2"
    Then the test environment should be clean

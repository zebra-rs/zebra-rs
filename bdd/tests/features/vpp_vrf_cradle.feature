@vpp_vrf_cradle @vpp_cradle @vpp
Feature: An interface zebra-rs puts in a VRF is in that VRF's table in VPP
  Phase 2 ("L3 spine") of docs/design/vpp-zebra-rs-plan.md, the ports:
  `SetPort` with the VRF binding. VPP's linux-nl plugin mirrors links,
  addresses and neighbours from the kernel, and does not look at the
  master of an interface: with it alone, an interface enslaved to a VRF
  in Linux stays in VPP's default table. The cradle plugin moves it.
  zebra-rs tells the engine which VRF each of its ports is in, and the
  plugin binds the VPP interface to the table with the id of the VRF's
  table in Linux, takes the interface's addresses along, and puts the
  routes zebra-rs has for that VRF in the same table.

  Prerequisite: a VPP with the cradle plugin, as for @vpp_cradle.

  Test Topology:
  ```
   h1                       r1 (VRF blue)                      h2
   eth0 ───── tap ───── e1   [VPP]   e2 ───── tap ───── eth0        lo
   10.1.1.2/24       10.1.1.1      10.1.2.1         10.1.2.2/24     10.99.0.1/24
   2001:db8:1::2     ::1           2001:db8:2::1    ::2             2001:db8:99::1/64
  ```

  - r1 is one namespace with one VPP, the linux-cp taps `e1` and `e2` of
    its two interfaces, and one zebra-rs. Both taps are in VRF `blue`.
  - `interface … ebpf enabled` is what makes an interface a port of the
    engine in zebra-rs; the leaf is named after the engine zebra-rs was
    written for.
  - zebra-rs has two static routes in the VRF, to the prefixes on the
    loopback of h2.
  - Linux drops the global IPv6 addresses of an interface that is
    enslaved to a VRF; zebra-rs puts them back, and linux-nl copies them
    to VPP once more, into the table the interface is then in.

  Config files:
  - r1.yaml: VRF blue, `e1` and `e2` in it as ports of the engine, the two static routes, and `system cradle`.

  Scenario: The interfaces of a VRF are in its table in VPP, with their addresses
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "r1"
    And I create namespace "h2"
    And I start VPP with the cradle plugin in namespace "r1"
    And I connect VPP in namespace "r1" interface "e1" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "r1" interface "e2" to namespace "h2" interface "eth0" with a tap
    And I add address "10.1.1.2/24" to interface "eth0" in namespace "h1"
    And I add address "2001:db8:1::2/64" to interface "eth0" in namespace "h1"
    And I add route "default" via "10.1.1.1" in namespace "h1"
    And I add route "::/0" via "2001:db8:1::1" in namespace "h1"
    And I add address "10.1.2.2/24" to interface "eth0" in namespace "h2"
    And I add address "2001:db8:2::2/64" to interface "eth0" in namespace "h2"
    And I add address "10.99.0.1/24" to interface "lo" in namespace "h2"
    And I add address "2001:db8:99::1/64" to interface "lo" in namespace "h2"
    And I add route "default" via "10.1.2.1" in namespace "h2"
    And I add route "::/0" via "2001:db8:2::1" in namespace "h2"
    And I start zebra-rs in namespace "r1"
    And I apply config "r1.yaml" to namespace "r1"
    # Linux: the taps are slaves of the VRF device. The name is looked for
    # with the blanks `ip -br` puts after it: "e1" alone is also a byte of
    # one MAC address of a tap in sixty-four.
    Then command "ip -br link show master blue" in namespace "r1" should eventually contain "e1  "
    And command "ip -br link show master blue" in namespace "r1" should eventually contain "e2  "
    # VPP: the plugin has both as ports, in a table that is not the
    # default one, and the addresses of both families went along.
    # The count of tables is left out on purpose: it is two when zebra-rs
    # named a port before it knew of the VRF, the default table being one
    # then, and one when it did not. Both happen.
    And VPP command "show cradle" in namespace "r1" should eventually contain "ports:         2, "
    And VPP command "show cradle" in namespace "r1" should eventually contain ", 4 moves of an interface"
    And VPP command "show interface address tap1" in namespace "r1" should eventually contain "L3 10.1.1.1/24 ip4 table-id"
    And VPP command "show interface address tap1" in namespace "r1" should eventually contain "L3 2001:db8:1::1/64 ip6 table-id"
    And VPP command "show interface address tap2" in namespace "r1" should eventually contain "L3 10.1.2.1/24 ip4 table-id"
    And VPP command "show interface address tap2" in namespace "r1" should eventually contain "L3 2001:db8:2::1/64 ip6 table-id"
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: The routes of the VRF are in its table and VPP forwards by them
    Given the test topology exists
    And VPP is running in namespace "r1"
    # The static routes of the VRF, from zebra-rs, and not in the default
    # table: there the prefix is covered by the default route, which drops.
    Then VPP command "show cradle" in namespace "r1" should eventually contain "routes:        1 ip4, 1 ip6"
    And VPP command "show ip fib 10.99.0.0/24" in namespace "r1" should contain "0.0.0.0/0"
    And VPP command "show ip6 fib 2001:db8:99::/64" in namespace "r1" should contain "::/0"
    # Through the VRF: the far prefixes, and the router's own addresses.
    And ping from "h1" to "10.99.0.1" should eventually succeed
    And ping from "h1" to "2001:db8:99::1" should eventually succeed
    And ping from "h1" to "10.1.1.1" should eventually succeed
    And ping from "h1" to "2001:db8:1::1" should eventually succeed
    And ping from "h2" to "10.1.1.2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed
    # By VPP, not by the kernel of the router.
    When I run VPP command "clear trace" in namespace "r1"
    And I run VPP command "trace add tap-input 100" in namespace "r1"
    Then ping from "h1" to "10.99.0.1" should succeed
    And VPP command "show trace max 100" in namespace "r1" should contain "ip4-rewrite"
    And VPP command "show trace max 100" in namespace "r1" should contain "ipv4 via 10.1.2.2 tap2"
    And command "nstat -asz --json IpForwDatagrams" in namespace "r1" should eventually contain '"IpForwDatagrams":0}'

  Scenario: A zebra-rs that starts again leaves the interfaces in their table
    Given the test topology exists
    And VPP is running in namespace "r1"
    # What VPP was told of ports so far: two, each moved into the table
    # once for IPv4 and once for IPv6.
    Then VPP command "show cradle" in namespace "r1" should contain "ports:         2, "
    And VPP command "show cradle" in namespace "r1" should contain ", 4 moves of an interface"
    When I stop zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r1"
    And I apply config "r1.yaml" to namespace "r1"
    # The new zebra-rs begins a resync and names its ports again. It knows
    # each of them before it knows the VRF device, which Linux made after
    # them: it waits for that, and does not say "no VRF" meanwhile.
    Then VPP command "show cradle" in namespace "r1" should eventually contain ", 2 sessions"
    And show command "show ebpf" in namespace "r1" should eventually contain "features: resync"
    And show command "show ebpf" in namespace "r1" should eventually contain "2 attached"
    And the zebra-rs log in namespace "r1" should contain "attached port e1 (ifindex"
    And the zebra-rs log in namespace "r1" should not contain "vrf 0)"
    # Nothing moved, and nothing was removed.
    And VPP command "show cradle" in namespace "r1" should contain "ports:         2, "
    And VPP command "show cradle" in namespace "r1" should contain ", 4 moves of an interface"
    And VPP command "show cradle" in namespace "r1" should contain "flushes:       0,"
    And VPP command "show interface address tap1" in namespace "r1" should contain "L3 10.1.1.1/24 ip4 table-id"
    And VPP command "show interface address tap2" in namespace "r1" should contain "L3 2001:db8:2::1/64 ip6 table-id"
    And VPP command "show cradle" in namespace "r1" should eventually contain "routes:        1 ip4, 1 ip6"
    And ping from "h1" to "10.99.0.1" should succeed
    And ping from "h1" to "2001:db8:99::1" should succeed
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: An interface that leaves the VRF goes back to the default table
    Given the test topology exists
    And VPP is running in namespace "r1"
    When I apply command "delete interface e1 vrf" in namespace "r1"
    Then command "ip -br link show master blue" in namespace "r1" should eventually not contain "e1  "
    And VPP command "show interface address tap1" in namespace "r1" should eventually contain "L3 10.1.1.1/24"
    And VPP command "show interface address tap1" in namespace "r1" should eventually not contain "table-id"
    # The other one stays, and so do the routes of the VRF.
    And VPP command "show interface address tap2" in namespace "r1" should contain "L3 10.1.2.1/24 ip4 table-id"
    And VPP command "show cradle" in namespace "r1" should contain "routes:        1 ip4, 1 ip6"
    # h1 is now outside the VRF, where nothing leads to h2.
    And ping from "h1" to "10.1.1.1" should eventually succeed
    And ping from "h1" to "10.99.0.1" should fail
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop VPP in namespace "r1"
    And I delete namespace "h1"
    And I delete namespace "r1"
    And I delete namespace "h2"
    Then the test environment should be clean

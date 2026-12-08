@vpp_cradle @vpp
Feature: zebra-rs programs VPP's FIB through the cradle plugin of VPP
  Phase 2 ("L3 spine") of docs/design/vpp-zebra-rs-plan.md. The routers
  are those of @vpp_baseline, where VPP's linux-nl plugin copied the
  routes zebra-rs installed in the kernel. Here zebra-rs programs VPP
  itself: VPP runs the cradle plugin, a gRPC server for the `cradle.v1`
  contract inside VPP, and zebra-rs treats it as an engine it does not
  run (`system cradle enabled` with the socket of the plugin as
  `grpc-endpoint`). Every route zebra-rs installs in the kernel it also
  sends there, and the plugin puts it into VPP's FIB under a source of
  its own, `cradle`. linux-nl runs with `no-route-sync`: links,
  addresses and neighbours still come from the kernel, routes do not.

  The gate of the phase is that the sessions come up and pings forward
  through VPP as in the baseline, with the routes of the protocols in
  VPP's FIB from zebra-rs and none of them from linux-nl.

  Prerequisite: a VPP built from the tree that has `src/plugins/cradle`
  (fd.io's VPP has no such plugin), named by `ZEBRA_VPP_BIN` and
  `ZEBRA_VPP_PLUGIN_PATH` as for @vpp_baseline. `make all` leaves this
  feature out where the plugin is not found; `make vpp_cradle` fails at
  the first VPP step with the reason.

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
    interfaces (`e0`, `e1`, `loop0`) and one zebra-rs, as in the baseline.
  - The plugin listens on `/run/zebra-rs-bdd/vpp/vpp_cradle_<router>/cradle.sock`,
    which the configuration of the router names.
  - zebra-rs names itself on every call (gRPC metadata
    `cradle-client-instance`). VPP outlives zebra-rs and keeps what one
    zebra-rs process programmed. The next one asks the plugin what it can
    do (`GetCapabilities`) and begins a resync (`ResyncBegin`) before it
    changes anything: VPP forwards by what it holds while zebra-rs learns
    its routes again and sends them. When zebra-rs sweeps the leftovers
    of the earlier run from the kernel, it ends the resync (`ResyncEnd`),
    and the plugin removes what it was not sent again.
  - zebra-rs does not wait for the plugin: the calls go to a queue which
    one task sends in order, a run of routes as one batch (Phase 2b).
  - zebra-rs is started with `--claim-main-bgp`: it is the only BGP
    speaker of the namespace. Without it a `proto bgp` route its last
    run left in the kernel comes back as a kernel route, which outranks
    the BGP route and is not sent to the engine.
  - The first packet to a new destination is lost while VPP resolves the
    neighbour, so the first ping of each destination is a polled one.

  Config files:
  - r1.yaml: r1 of @vpp_baseline, and `system cradle` with the socket of the plugin of r1.
  - r2.yaml: the mirror image.
  - r2-no-network.yaml: r2.yaml without the `network` statement of BGP.

  Scenario: Two VPP routers with the cradle plugin come up and zebra-rs finds the plugin
    Given a clean test environment
    When I create namespace "h1"
    And I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "h2"
    And I start VPP with the cradle plugin in namespace "r1"
    And I start VPP with the cradle plugin in namespace "r2"
    And I connect VPP in namespace "r1" interface "e0" to VPP in namespace "r2" interface "e0" with memif
    And I connect VPP in namespace "r1" interface "e1" to namespace "h1" interface "eth0" with a tap
    And I connect VPP in namespace "r2" interface "e1" to namespace "h2" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "r1"
    And I create VPP loopback "loop0" in namespace "r2"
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
    # The plugin is there, and has found linux-cp, whose pairs tell it
    # which VPP interface an interface of Linux is.
    Then VPP command "show cradle" in namespace "r1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "r2" should eventually contain "listening"
    And VPP command "show cradle" in namespace "r1" should contain "with linux-nl"
    When I start zebra-rs in namespace "r1" claiming the BGP routes of the main table
    And I start zebra-rs in namespace "r2" claiming the BGP routes of the main table
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    # zebra-rs asks the plugin for its statistics every second, and names
    # itself when it does: the plugin has its first client.
    Then VPP command "show cradle" in namespace "r1" should eventually contain ", 1 sessions"
    And VPP command "show cradle" in namespace "r2" should eventually contain ", 1 sessions"
    And VPP command "show interface address memif1/0" in namespace "r1" should eventually contain "L3 10.0.12.1/30"
    And VPP command "show interface address memif1/0" in namespace "r2" should eventually contain "L3 10.0.12.2/30"

  Scenario: IS-IS, OSPF and BGP come up over the tap of the memif link
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    Then isis neighbor in namespace "r1" at level 2 on interface "e0" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "e0" should be up
    And show command "show ospf neighbor" in namespace "r1" should eventually contain "Full"
    And show command "show ospf neighbor" in namespace "r2" should eventually contain "Full"
    And BGP session in "r1" to "192.168.1.2" should eventually be "Established"
    And BGP session in "r2" to "192.168.1.1" should eventually be "Established"

  Scenario: The routes of the protocols are in VPP's FIB from zebra-rs and not from linux-nl
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    # BGP: the IPv4 subnet of the far host. In the kernel as always, and in
    # VPP under the source of the plugin, by the neighbour on the memif
    # the far loop0 resolves to.
    Then kernel route "10.0.2.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev e0 proto bgp"
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 memif1/0"
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should contain "cradle refs"
    And VPP command "show ip fib 10.0.1.0/24" in namespace "r2" should eventually contain "via 10.0.12.1 memif1/0"
    And VPP command "show ip fib 10.0.1.0/24" in namespace "r2" should contain "cradle refs"
    # IGP: the far loopback, and the IPv6 subnet of the far host by the
    # link-local address of the neighbour.
    And VPP command "show ip fib 192.168.1.2/32" in namespace "r1" should eventually contain "via 10.0.12.2 memif1/0"
    And VPP command "show ip fib 192.168.1.2/32" in namespace "r1" should contain "cradle refs"
    And VPP command "show ip6 fib 2001:db8:2::/64" in namespace "r1" should eventually contain "via fe80::"
    And VPP command "show ip6 fib 2001:db8:2::/64" in namespace "r1" should contain "memif1/0"
    And VPP command "show ip6 fib 2001:db8:2::/64" in namespace "r1" should contain "cradle refs"
    And VPP command "show ip6 fib 2001:db8:1::/64" in namespace "r2" should eventually contain "cradle refs"
    # linux-nl saw the same routes arrive in the kernel and left them
    # there: nothing in either table is its own. (Its sources are
    # `lcp-rt` for a static route and `lcp-rt-dynamic` for a protocol's.)
    And VPP command "show ip fib" in namespace "r1" should eventually not contain "lcp-rt refs"
    And VPP command "show ip fib" in namespace "r1" should eventually not contain "lcp-rt-dynamic refs"
    And VPP command "show ip6 fib" in namespace "r1" should eventually not contain "lcp-rt-dynamic refs"
    And VPP command "show ip fib" in namespace "r2" should eventually not contain "lcp-rt-dynamic refs"
    # The addresses are still linux-nl's work: the connected routes.
    And VPP command "show ip fib 10.0.12.0/30" in namespace "r1" should contain "interface refs"
    # Nothing zebra-rs sent was refused, and zebra-rs logged no failure.
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"
    And VPP command "show cradle" in namespace "r2" should contain ", 0 failed, 0 refused, 0 invalid"
    And the zebra-rs log in namespace "r1" should not contain "fib: cradle add_route"
    And the zebra-rs log in namespace "r1" should not contain "fib: cradle set_nexthop"
    And the zebra-rs log in namespace "r2" should not contain "fib: cradle add_route"
    And the zebra-rs log in namespace "r2" should not contain "fib: cradle set_nexthop"

  Scenario: The hosts reach each other through both VPPs
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    Then ping from "h1" to "10.0.2.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed
    And ping from "h1" to "192.168.1.2" should eventually succeed
    And ping from "h1" to "2001:db8::2" should eventually succeed
    And ping from "h2" to "10.0.1.2" should eventually succeed
    And ping from "h2" to "2001:db8:1::2" should eventually succeed
    # By VPP's own forwarding path and by no kernel of a router.
    When I run VPP command "clear trace" in namespace "r2"
    And I run VPP command "trace add memif-input 100" in namespace "r2"
    Then ping from "h1" to "10.0.2.2" should succeed
    And ping from "h1" to "2001:db8:2::2" should succeed
    And VPP command "show trace max 100" in namespace "r2" should contain "ip4-rewrite"
    And VPP command "show trace max 100" in namespace "r2" should contain "ipv4 via 10.0.2.2 tap1"
    And VPP command "show trace max 100" in namespace "r2" should contain "ipv6 via 2001:db8:2::2 tap1"
    And command "nstat -asz --json IpForwDatagrams" in namespace "r1" should eventually contain '"IpForwDatagrams":0}'
    And command "nstat -asz --json IpForwDatagrams" in namespace "r2" should eventually contain '"IpForwDatagrams":0}'

  Scenario: A route BGP withdraws leaves VPP's FIB, and comes back
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    When I apply config "r2-no-network.yaml" to namespace "r2"
    Then kernel route "10.0.2.0/24" in namespace "r1" should eventually be gone
    # What `show ip fib <prefix>` then prints is the route that covers
    # the prefix, the default route of the table, which drops.
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should eventually not contain "memif1/0"
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should contain "0.0.0.0/0"
    And ping from "h1" to "10.0.2.2" should fail
    # IPv6 is IS-IS's and is as it was.
    And ping from "h1" to "2001:db8:2::2" should succeed
    When I apply config "r2.yaml" to namespace "r2"
    Then VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 memif1/0"
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should contain "cradle refs"
    And ping from "h1" to "10.0.2.2" should eventually succeed

  Scenario: VPP keeps forwarding without zebra-rs, and a new zebra-rs takes over what is there
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    # The harness stops a daemon with SIGKILL: zebra-rs has no chance to
    # take anything back.
    When I stop zebra-rs in namespace "r1"
    # What it programmed is still in VPP. (The neighbours of r1 will take
    # their own routes back once their timers run out; this is r1.)
    Then VPP command "show ip fib 192.168.1.2/32" in namespace "r1" should contain "cradle refs"
    And VPP command "show ip6 fib 2001:db8:2::/64" in namespace "r1" should contain "cradle refs"
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should contain "via 10.0.12.2 memif1/0"
    And VPP command "show cradle" in namespace "r1" should contain ", 1 sessions"
    # While r1 has no control plane, r2 stops announcing the subnet of its
    # host. Nobody tells r1.
    When I apply config "r2-no-network.yaml" to namespace "r2"
    And I start zebra-rs in namespace "r1" claiming the BGP routes of the main table and sweeping leftovers after 30 seconds
    And I apply config "r1.yaml" to namespace "r1"
    # Another process, another name. Its first word is the begin of a
    # resync: the plugin removes nothing.
    Then VPP command "show cradle" in namespace "r1" should eventually contain ", 2 sessions"
    And VPP command "show logging" in namespace "r1" should contain "it keeps what the last one programmed until its resync ends"
    And VPP command "show cradle" in namespace "r1" should contain "flushes:       0,"
    # Not the routes zebra-rs will learn again, and not the one it will
    # not: until the leftover sweep VPP forwards by all of them.
    And VPP command "show ip fib 192.168.1.2/32" in namespace "r1" should contain "cradle refs"
    And VPP command "show ip6 fib 2001:db8:2::/64" in namespace "r1" should contain "cradle refs"
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should contain "via 10.0.12.2 memif1/0"
    And BGP session in "r1" to "192.168.1.2" should eventually be "Established"
    # The sweep: zebra-rs takes the leftovers of the earlier run out of
    # the kernel and ends the resync, and the plugin removes the route it
    # was not sent again.
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should eventually not contain "memif1/0"
    And kernel route "10.0.2.0/24" in namespace "r1" should eventually be gone
    And VPP command "show cradle" in namespace "r1" should eventually not contain "one is open"
    And VPP command "show cradle" in namespace "r1" should contain "resyncs:       2,"
    And VPP command "show logging" in namespace "r1" should contain "the resync ended"
    # The others are there, and nothing was ever removed for a new client.
    And VPP command "show ip fib 192.168.1.2/32" in namespace "r1" should eventually contain "cradle refs"
    And VPP command "show ip6 fib 2001:db8:2::/64" in namespace "r1" should eventually contain "cradle refs"
    And VPP command "show cradle" in namespace "r1" should contain "flushes:       0,"
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"
    # r2 announces the subnet again.
    When I apply config "r2.yaml" to namespace "r2"
    Then VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 memif1/0"
    And VPP command "show ip fib 10.0.2.0/24" in namespace "r1" should contain "cradle refs"
    And ping from "h1" to "10.0.2.2" should eventually succeed
    And ping from "h1" to "2001:db8:2::2" should eventually succeed
    And ping from "h2" to "10.0.1.2" should eventually succeed
    # r2 never had another client.
    And VPP command "show cradle" in namespace "r2" should contain ", 1 sessions"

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

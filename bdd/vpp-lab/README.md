# vpp-lab — zebra-rs as the control plane of stock VPP

The manual lab of Phase 0 of `docs/design/vpp-zebra-rs-plan.md`: two VPP
routers, each with an unmodified zebra-rs that installs its routes in the
kernel, and a host behind each. Nothing of the cradle contract is involved.
VPP's own plugins do the work:

- **linux-cp** makes a Linux tap for a VPP interface and hands the tap what
  VPP does not forward itself: packets to the router's own addresses, OSPF,
  BGP, and IS-IS once OSI is enabled.
- **linux-nl** listens to netlink in the namespace of the taps and mirrors
  link state, addresses, neighbours and routes into VPP.

The regression distilled from it is the `@vpp_baseline` BDD feature.

With `VPP_CRADLE=1` the same lab is that of Phase 2: zebra-rs programs
VPP's FIB itself, through the cradle plugin of VPP, see
[With the cradle plugin](#with-the-cradle-plugin).

```
 vl-h1                  vl-r1                              vl-r2                  vl-h2
 eth0 ───── tap ───── e1  [VPP]  e0 ───── memif ───── e0  [VPP]  e1 ───── tap ───── eth0
 10.0.1.2/24      10.0.1.1     10.0.12.1/30      10.0.12.2     10.0.2.1      10.0.2.2/24
 2001:db8:1::2    ::1          2001:db8:12::1    ::2           ::1           2001:db8:2::2
                  loop0 192.168.1.1/32                loop0 192.168.1.2/32
                        2001:db8::1/128                     2001:db8::2/128
```

A router is one network namespace that holds one VPP, the taps linux-cp
creates for it (`e0`, `e1`, `loop0`) and one zebra-rs. zebra-rs sees only the
taps: it assigns the addresses, linux-nl copies them to the VPP interfaces.

| Protocol | Runs over | Carries |
|---|---|---|
| IS-IS (level 2, point-to-point) | `e0` | `loop0` of both families, the IPv6 subnet of the host |
| OSPFv2 (point-to-point) | `e0` | `loop0` |
| iBGP, AS 65000, between the `loop0` addresses | `e0` | the IPv4 subnet of the host |

## Running it

VPP needs these plugins: `linux_cp`, `linux_nl`, `memif`, `tap`, `ping`, and
for IS-IS `osi` and `ppp`. `lcp osi-proto` needs VPP 26.06 or later.

```
sudo VPP_BIN=/path/to/vpp \
     VPP_PLUGIN_PATH=/path/to/vpp_plugins \
     ZEBRA_BIN=/path/to/zebra-rs \
     ZEBRA_YANG=/path/to/zebra-rs/yang \
     ./setup-topo.sh
...
sudo ./teardown-topo.sh
```

`VPP_PLUGIN_PATH` and `ZEBRA_YANG` are only needed for binaries that are not
installed. `vppctl` is taken from the directory of `VPP_BIN`. Sockets, logs
and pid files are under `/run/vpp-lab/<router>/`.

```
# zebra-rs
sudo ip netns exec vl-r1 vtyctl show "show isis neighbor"
sudo ip netns exec vl-r1 vtyctl show "show ospf neighbor"
sudo ip netns exec vl-r1 vtyctl show "show bgp summary"

# what the kernel got and what linux-nl made of it in VPP
sudo ip -n vl-r1 route
sudo vppctl -s /run/vpp-lab/r1/cli.sock show ip fib 10.0.2.0/24
sudo vppctl -s /run/vpp-lab/r1/cli.sock show lcp
sudo vppctl -s /run/vpp-lab/r1/cli.sock show interface address

# through VPP
sudo ip netns exec vl-h1 ping 10.0.2.2
sudo ip netns exec vl-h1 ping 2001:db8:2::2
sudo ip netns exec vl-h1 ping 192.168.1.2
```

## Without route mirroring

`VPP_EXTRA_CONF` is appended to the `startup.conf` of both VPPs. With the
VPP of the private branch, which has the option:

```
sudo VPP_BIN=... VPP_EXTRA_CONF='linux-nl { no-route-sync }' ./setup-topo.sh
```

linux-nl then mirrors everything but routes: the addresses, the neighbours
and the VLAN devices are in VPP as before, IS-IS and OSPF come up, zebra-rs
installs its routes in the kernel, and VPP's FIB has none of them
(`vppctl show ip fib 192.168.1.2/32` gives the default route). Until
something else writes routes into VPP, which is Phase 2 of the plan, only
what is on a link works: the BGP session between the loopbacks stays in
`Connect`, because VPP drops a packet for one of its own addresses when it
has no route to the source (`show errors`: "ip4 source lookup miss"), and
the hosts do not reach each other. Stock VPP does not know the option and
does not start with it.

## With the cradle plugin

With a VPP built from the private branch, which has the plugin
(`src/plugins/cradle`, whose `cradle.rst` says what it does):

```
sudo VPP_BIN=... VPP_PLUGIN_PATH=... VPP_CRADLE=1 ./setup-topo.sh
```

Each VPP then loads `cradle_plugin.so`, which serves the cradle contract on
`/run/vpp-lab/<router>/cradle.sock`, and runs with
`linux-nl { no-route-sync }`. Each zebra-rs gets `system cradle enabled`
with that socket as its `grpc-endpoint`, which makes VPP an engine it does
not manage, and `system cradle probe`, so that a VPP which restarts is
programmed again. It is started with `--claim-main-bgp`. The routes of the
protocols go to the kernel and to VPP: links, addresses and neighbours
reach VPP through linux-nl as before, routes through the plugin only.

```
# the plugin: its server, its client, what it was given
sudo vppctl -s /run/vpp-lab/r1/cli.sock show cradle
sudo vppctl -s /run/vpp-lab/r1/cli.sock show cradle nexthops

# a route of zebra-rs: source "cradle", and none from linux-nl ("lcp-rt")
sudo vppctl -s /run/vpp-lab/r1/cli.sock show ip fib 10.0.2.0/24

# what zebra-rs sees of the engine
sudo ip netns exec vl-r1 vtyctl show "show ebpf"
```

What it showed (2026-12-08, the same VPP master, debug build):

- Everything of the baseline works: the three protocols, iBGP between the
  loopbacks, host to host over both families, with every route in VPP from
  zebra-rs and no call refused.
- **Kill zebra-rs, VPP keeps forwarding** by what it has, and goes on
  when zebra-rs is started again. The new zebra-rs is a new client to the
  plugin and begins a resync before it changes anything (`show cradle`:
  `resyncs: 2, 0 routes removed, one is open`, `flushes: 0`), so the plugin
  keeps what the last one programmed. zebra-rs sends its routes as the
  protocols come up, and ends the resync when it sweeps the leftovers of
  the earlier run from the kernel (`--leftover-sweep-time`, 120 s by
  default): the plugin then removes what it was not sent again. Pings
  between the hosts, 100 a second over both families, lost nothing while
  zebra-rs of `r1` was killed, was down for 3 s and came back.

  That is what `r1` does. The pings also need `r2` to keep its routes back
  to `h1`, and it does not: it learned them from the zebra-rs which was
  killed, and takes them out when its sessions go down, BGP at once and
  IS-IS after its hold time. Graceful restart is what keeps them; for the
  measurement `r2` had static routes for the subnets of `h1`.
- **Without `--claim-main-bgp` the BGP route is missing in VPP after that
  restart.** The killed zebra-rs leaves its route in the kernel under
  `proto bgp`. The new one, not told that this protocol number is its own,
  takes it for a route of somebody else: a kernel route, which outranks
  the BGP route it learns a moment later and is not sent to the engine.
  The kernel forwards, VPP has no route.
- **Restart a VPP under a running zebra-rs:** zebra-rs notices
  (`engine_start_time`) and sends everything again, but the taps were made
  anew under their old names and zebra-rs does not put the configured
  addresses on them again (`addr_reinstall: … No such device`), so nothing
  comes up until zebra-rs is restarted too. The same happens with stock
  VPP: it is zebra-rs and the taps, not the plugin.

The regressions distilled from it are the `@vpp_cradle` and
`@vpp_vrf_cradle` BDD features, which need the private VPP
(`ZEBRA_VPP_BIN`, `ZEBRA_VPP_PLUGIN_PATH`) and are left out of `make all`
where the plugin is not found.

## What the VPP configuration has to say

`setup-topo.sh` writes it; these are the lines that are there for a reason.

- `plugin ppp_plugin.so { enable }` next to `osi_plugin.so`: the osi plugin
  does not start without ppp.
- `lcp osi-proto enable 0x83`: without it VPP drops IS-IS frames and no hello
  reaches the tap.
- `buffers { ... page-size default }`: a VPP that runs as root otherwise
  raises the hugepage count of the host for its buffers and leaves it raised
  when it exits.
- `unix { poll-sleep-usec 100 }`: a VPP polls, so without it each one keeps a
  core at 100%.
- `api-segment { prefix ... }`, `runtime-dir`, and the socket paths: unique
  for each VPP. VPP releases that still keep their binary API in shared
  memory name files in `/dev/shm` after the prefix, and `teardown-topo.sh`
  removes those; VPP master, which this was run on, makes none.
- `linux-cp { lcp-sync lcp-auto-subint }`: what is done to a VPP interface
  (state, addresses, a sub-interface) is done to its tap as well.

## Findings (2026-12-08, VPP master, debug build)

What worked:

- IS-IS, OSPFv2 and BGP come up over the taps, and zebra-rs needs no change
  for it. (For iBGP between the `loop0` addresses it needed one to
  forward: see below.)
- The routes zebra-rs installs in the kernel are in VPP's FIB a moment
  later, under the source `lcp-rt-dynamic`.
- `h1 -> h2` forwards over IPv4 (the BGP route) and IPv6 (the IS-IS route),
  and `h1` reaches the `loop0` addresses of `r2`. The first packet to a new
  destination is lost while VPP resolves the neighbour.
- Transit does not touch the kernel of a router: `e1` of `vl-r1` counted no
  packet while 20 pings crossed, and an echo request traces in `r2` as
  `memif-input -> ethernet-input -> ip4-input -> ip4-lookup -> ip4-rewrite
  -> tap1-output -> tap1-tx`.

What did not, and was fixed in zebra-rs:

- **iBGP between the `loop0` addresses did not forward.** The next hop of
  such a route is the far `loop0`, on no link of the router. zebra-rs
  installed `10.0.2.0/24 via 192.168.1.2 dev e0 onlink`: the BGP next hop
  itself, as if it were on the link, with only the interface taken from
  the route that resolves it. Between two Linux routers one hop apart that
  works, because Linux answers an ARP request for any address it has, on
  any interface. VPP answers only for an address of the interface the
  request came in on (`arp-reply: RX interface is unnumbered to different
  subnet`), so the adjacency never resolved and the packets were dropped.
  Past the first hop it did not forward between Linux routers either: the
  far router never sees the request.

  The RIB now installs a BGP route with the attached next hop its next hop
  resolves to, `10.0.2.0/24 via 10.0.12.2 dev e0`, and the lab peers
  between the `loop0` addresses. `show ip route` names both:

  ```
  B  *> 10.0.2.0/24 [200/0] via 192.168.1.2 (recursive), 00:00:12
                            via 10.0.12.2, e0
  ```

  The `@bgp_recursive_nexthop` BDD feature has the kernel-only case with
  the next hop two hops away, an IGP reroute and a link failure.

How Linux and VPP stay in step, with linux-nl and without it. "Yes" means
that the change reaches the other side:

| Done in Linux, in the namespace of the taps | with linux-nl | without |
|---|---|---|
| `ip link set e1 up` / `down` | yes | no, VPP keeps its state |
| `ip addr add` on a tap | yes | no, and VPP then does not accept IP on the interface |
| `ip link set e1 mtu` | yes | not tried |
| a VLAN device on a tap | yes: sub-interface, pair and address | no, tagged traffic is dropped |
| `ip route add` | yes | no |

| Done in VPP (`lcp-sync`, `lcp-auto-subint`) | with or without linux-nl |
|---|---|
| `set interface state` | yes |
| `set interface ip address` | yes |
| `create sub-interfaces` | yes: the VLAN device appears on the tap |

linux-nl has no switch for one kind of object: it mirrors links, addresses,
neighbours and routes, or it is not loaded.

Seen and not looked into:

- linux-nl prints `ip6_add_del_interface_address: failed to add X which
  conflicts with X` when the addresses of zebra-rs are mirrored, and
  `lcp_netlink_del_link: Unable to del link e0.100: -31` when a VLAN device
  is deleted in Linux. Neither changes what is forwarded.
- A VLAN device made in Linux takes about a second and a half to be up as a
  VPP sub-interface.
- `vppctl` exits 0 when VPP refuses a command; the refusal is in the text.

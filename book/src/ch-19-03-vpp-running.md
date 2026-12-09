# Running zebra-rs with VPP

## Order of start

1. **Start VPP**, with the startup configuration of
   [Configuring VPP and zebra-rs](ch-19-02-vpp-configuration.md). The
   plugin's socket appears when VPP is up.
2. **Make the interfaces and their taps** (`lcp create …`, or a
   `unix { exec … }` file), and bring the taps up.
3. **Start zebra-rs** in the namespace of the taps, with `system cradle`
   pointing at the socket:

   ```shell
   ZEBRA_CRADLE_BFD_ENDPOINT=unix:/run/vpp/cradle.sock zebra-rs --claim-main-bgp
   ```

   The configuration is read from `/etc/zebra-rs/zebra-rs.conf` as usual
   ([Command Line Options](ch-00-05-command-line-options.md)).

zebra-rs puts the configured addresses on the taps. linux-nl copies them
to the VPP interfaces. zebra-rs sends its routes to VPP as the protocols
learn them.

## A two-router lab

`bdd/vpp-lab/` in the zebra-rs tree builds a complete lab by hand: two
routers, each one network namespace with a VPP and a zebra-rs, joined by a
memif link, and a host behind each over a tap:

```text
 vl-h1                  vl-r1                              vl-r2                  vl-h2
 eth0 ───── tap ───── e1  [VPP]  e0 ───── memif ───── e0  [VPP]  e1 ───── tap ───── eth0
 10.0.1.2/24      10.0.1.1     10.0.12.1/30      10.0.12.2     10.0.2.1      10.0.2.2/24
                  loop0 192.168.1.1/32                loop0 192.168.1.2/32
```

The routers run IS-IS, OSPFv2, and iBGP between their loopbacks. With
`VPP_CRADLE=1`, each VPP loads the cradle plugin, and each zebra-rs gets
`system cradle` with that VPP's socket and `--claim-main-bgp`:

```shell
cd bdd/vpp-lab
sudo VPP_BIN=/path/to/vpp/build-root/build-vpp-native/vpp/bin/vpp \
     VPP_PLUGIN_PATH=/path/to/vpp/build-root/build-vpp-native/vpp/lib/x86_64-linux-gnu/vpp_plugins \
     ZEBRA_BIN=/path/to/zebra-rs \
     VPP_CRADLE=1 \
     ./setup-topo.sh

sudo ip netns exec vl-h1 ping 10.0.2.2
sudo ./teardown-topo.sh
```

`setup-topo.sh` is the startup configuration and the interface commands of
the previous section, written out. Sockets, logs and pid files are under
`/run/vpp-lab/<router>/`. `bdd/vpp-lab/README.md` explains each line.

## Checking it works

### In VPP: `show cradle`

`show cradle` shows the plugin's server, the calls it has executed, the
client, and what it holds:

```text
vpp# show cradle
socket:        /run/vpp/cradle.sock
server:        listening
calls:         35 executed, 35 ok, 0 failed, 0 refused, 0 invalid
  GetStats         24
  SetNexthop       2
  AddRoute         5
  SetNeighbor      1
  ResyncBegin      1
  WatchFdb         2
main thread:   34 wakeups, 33 slices, longest 152 us
gRPC threads:  on CPU 0-8, 10-11
pending:       0 now, 2 at most
client:        instance 1796807420046865028, 1 sessions
linux-cp:      found, with linux-nl
routes:        2 ip4, 2 ip6, source cradle
               5 added, 0 deleted, 0 not there, 0 left to VPP, 0 failed
labels:        0, 0 set, 0 deleted, 0 not there, 0 failed
SIDs:          0, 0 set, 0 deleted, 0 not there, 0 failed
nexthops:      2, 0 groups
...
resyncs:       1, 0 routes removed, one is open
```

- **`calls`**: `failed` counts calls the plugin refused. Each one is in
  VPP's log (`show log`) with its status and reason, the same text
  zebra-rs is told.
- **`client`**: the zebra-rs instance currently programming VPP.
- **`linux-cp: found, with linux-nl`**: the plugin needs both.
- **`resyncs … one is open`**: right after zebra-rs starts. See
  [Restarting zebra-rs](#restarting-zebra-rs).

Sub-commands list what the plugin holds:

| Command | Shows |
|---|---|
| `show cradle nexthops` | Nexthops and groups, with their labels, segments, backups and GTP-U tunnels |
| `show cradle sids` | Local SIDs, replication segments and mirror routes |
| `show cradle ports` | Ports and the tables of the VRFs |
| `show cradle l2` | Bridge domains, VTEPs, PEs, SIDs, Ethernet segments, cross-connects |
| `show cradle fdb` | MAC addresses: set by zebra-rs, or learned by VPP |
| `show cradle relays` | The plugin's L2 interfaces for multihoming, E-Tree and SRv6 |
| `show cradle gtp` | GTP-U nexthops and PDRs |
| `show cradle bfd` | BFD sessions with Echo or detection in VPP |

The objects themselves are VPP's, so VPP's own commands show them too. A
route of zebra-rs is under the FIB source `cradle`:

```text
vpp# show ip fib 10.0.2.0/24
10.0.2.0/24 fib:0 index:36 locks:2
  cradle refs:1 src-flags:added,contributing,active,
    path-list:[48] locks:4 flags:shared, uPRF-list:38 len:1 itfs:[1, ]
      path:[72] pl-index:48 ip4 weight=1 pref=0 attached-nexthop:  oper-flags:resolved,
        10.0.12.2 memif1/0
...
```

A route that shows the source `lcp-rt` instead came from linux-nl, which
means `linux-nl { no-route-sync }` is missing. `show lcp` lists the
interface pairs:

```text
vpp# show lcp
...
itf-pair: [0] memif1/0 tap4096 e0 7 type tap
itf-pair: [1] tap1 tap4097 e1 8 type tap
itf-pair: [2] loop0 tap4098 loop0 9 type tap
```

### In zebra-rs: `show ebpf`

`show ebpf` reports the engine zebra-rs is programming, whether that is the
eBPF engine or VPP:

```text
zebra> show ebpf
eBPF data plane
  System ebpf:     disabled
  FIB tee:         enabled (system cradle, external engine)
  Engine:          external (probed for liveness; never spawned), up 23s
  Engine restarts: 0
  Engine kind:     vpp 27.02-rc0~1303-g1e0de72b8, features: resync
  Engine resyncs:  1
  Tee queue:       8 calls, 8 sent in 8 RPCs (0 routes in batches), 0 dropped, 0 failed, 0 pending
  Engine v4 FIB:   mode vpp
  Ports:           0 wanted (0 config, 0 bfd), 0 attached
```

`Engine kind: vpp` confirms that zebra-rs reached the plugin. The table
commands of [the eBPF data plane](ch-16-00-ebpf.md#show-ebpf-table--forwarding-tables)
read the engine through the contract's `Dump` and `GetStats` calls, so
they show what VPP holds:

```text
zebra> show ebpf ipv4
prefix                vrf   nh_id flags      nexthop
192.168.1.2/32          0       1 -          via 10.0.12.2 dev if7
10.0.2.0/24             0       1 -          via 10.0.12.2 dev if7

zebra> show ebpf nexthop
  nh_id gateway                      oif flags           backup labels
      1 10.0.12.2                      7 -                    0
      2 fe80::fe:6aff:fefc:e26c        7 v6                   0
```

`show ebpf stats` lists the plugin's counters (`rpc_calls`, `rpc_failed`,
`routes4`, …) where the eBPF engine has packet counters. Packet counters
are VPP's own: `show interface`, `show errors`, `show runtime`.

## Restarting zebra-rs

VPP keeps forwarding when zebra-rs stops or is killed. A new zebra-rs
takes over without interrupting traffic:

1. On its first call, the new zebra-rs (a new client instance) begins a
   *resync*. Everything in VPP stays and forwards.
2. zebra-rs sends its routes again as its protocols come up. What is sent
   again is kept; what changed is replaced.
3. When zebra-rs sweeps the leftovers of its earlier run from the kernel
   (`--leftover-sweep-time`, 120 s by default), it ends the resync. The
   plugin then removes everything it was not sent again.

In the lab, pings between the hosts at 100 a second over both families
lost nothing while one router's zebra-rs was killed and started again.
The neighbours of the restarted router are a different matter: they
withdraw its routes when their sessions go down, unless graceful restart
keeps them.

## Restarting VPP

A VPP that restarts comes up empty. With `system cradle probe true`,
zebra-rs notices this from the plugin's start time and sends everything
again. But linux-cp makes the taps anew, and zebra-rs does not put the
configured addresses back on them. **Restart zebra-rs together with VPP**:
stop zebra-rs, restart VPP and recreate the taps, then start zebra-rs.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `show ebpf` says the engine is down or not answering | Wrong `grpc-endpoint`; VPP not started; zebra-rs not allowed to connect (the socket's group is `unix { gid … }`) |
| VPP's CLI has no `show cradle` | A VPP without the plugin, or the plugin not enabled: check `plugins { path … }` and `plugin cradle_plugin.so { enable }` |
| VPP does not start, complaining about `no-route-sync` | A stock VPP: build from `zebra-rs/vpp` |
| `show cradle` counts failed calls | `show log` in VPP says why. `FAILED_PRECONDITION` naming an interface: no linux-cp pair for it. `FAILED_PRECONDITION` for a VNI: the vxlan plugin is not loaded |
| IS-IS stays down, OSPF and BGP are up | `lcp osi-proto enable 0x83` missing |
| BGP between loopbacks stays in `Connect` | `arp_announce` not set to 2 in the namespace of the taps |
| A BGP route is in the kernel but not in VPP after a restart of zebra-rs | `--claim-main-bgp` missing |
| `show bfd peers` says `Detection runs in: userspace` with `detect-offload` set | `ZEBRA_CRADLE_BFD_ENDPOINT` not set to the plugin's socket |
| Packets to the router are dropped with `ip4 source lookup miss` | No route to the source in VPP: routes are not reaching VPP (`no-route-sync` without the plugin, or the tee disabled) |

## The BDD features

zebra-rs's BDD suite runs zebra-rs on VPP routers in network namespaces,
one VPP per router, linked by memif. `@vpp` features need a VPP; features
tagged `@vpp_cradle` need one with the cradle plugin. Point the suite at
the build:

```shell
make -C bdd stage
export ZEBRA_VPP_BIN=/path/to/vpp/build-root/build-vpp_debug-native/vpp/bin/vpp
export ZEBRA_VPP_PLUGIN_PATH=/path/to/vpp/build-root/build-vpp_debug-native/vpp/lib/x86_64-linux-gnu/vpp_plugins
make -C bdd vpp_cradle                       # every @vpp_cradle feature
cd bdd && cargo test --test cucumber -- --concurrency=1 --tags "@vpp_gtp"   # one feature
```

`make -C bdd all` includes the `@vpp` features only where it finds a VPP
(`$ZEBRA_VPP_BIN`, else `/usr/bin/vpp`), and the `@vpp_cradle` features
only where that VPP has the plugin. `@vpp_gtp` also needs `pfcp-inject`
on the `PATH`, as the BGP MUP features do.

| Feature | Covers |
|---|---|
| `vpp_baseline` | Stock VPP: linux-nl copies zebra-rs's kernel routes into VPP (no plugin) |
| `vpp_cradle`, `vpp_vrf_cradle` | Routes, and ports in a VRF |
| `vpp_l3vpn_mpls`, `vpp_l3vpn_srv6` | L3VPN over three VPP routers |
| `vpp_tilfa_mpls`, `vpp_tilfa_srv6` | TI-LFA repairs taken by VPP with zebra-rs killed |
| `vpp_srv6_endpoint`, `vpp_srv6_replicate`, `vpp_srv6_mirror` | SRv6 flavors and REPLACE-C-SID, replication segments, egress protection |
| `vpp_evpn_vxlan`, `vpp_evpn_vxlan_irb`, `vpp_evpn_mpls`, `vpp_evpn_srv6` | EVPN, with MAC learning, and symmetric IRB |
| `vpp_vpws_vxlan`, `vpp_vpws_mpls`, `vpp_vpws_srv6` | VPWS, of a port and of one VLAN of it |
| `vpp_evpn_mh_*`, `vpp_evpn_etree_*` | Multihoming and E-Tree over VXLAN, MPLS and SRv6 |
| `vpp_gtp` | A MUP UPF: a UE's GTP-U tunnels from a PFCP session |
| `vpp_bfd` | BFD Echo and detection in VPP, with packet loss caused by a VPP classifier |

The feature files are good starting points for a configuration: each one's
`bdd/tests/configs/<feature>/` directory has the zebra-rs configuration of
every router, and its scenarios show the VPP commands that build the
interfaces.

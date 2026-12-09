# zebra-rs on FD.io VPP: a Rust control plane, VPP's forwarding, and a gRPC plugin between them

*zebra-rs 26.12.2 · VPP 27.02-rc0 with the cradle plugin · December 2026*

> **Note.** Everything below was run in network namespaces, with VPP
> routers linked by memif and tap interfaces. Nothing has been run on
> hardware NICs yet, and little has been measured. Where a number appears,
> it says how it was taken.

[FD.io VPP](https://fd.io/) is a fast, mature software forwarder. It does
not run routing protocols: it needs a control plane next to it.
**zebra-rs** is a routing stack written in Rust: BGP (with L3VPN, EVPN and
MUP), OSPFv2, OSPFv3, IS-IS, BFD, SR-MPLS, SRv6 and policy, in a single
process with a YANG-based configuration.

This post shows how zebra-rs now runs as VPP's control plane. The short
version:

* VPP forwards, and zebra-rs programs it;
* the programming goes over **gRPC**, into a VPP plugin named
  **cradle**, which serves the gRPC API inside the VPP process;
* VPP's own **linux-cp** and **linux-nl** plugins carry the control
  traffic and the interface state between VPP and Linux;
* zebra-rs's protocols run unchanged over Linux taps, and what they learn
  is forwarded by VPP.

### What runs on VPP today

Every row marked *tested* has been run end to end, with VPP forwarding the
traffic, and has an automated BDD test in zebra-rs.

**Routing**

| Protocol or function | IPv4 | IPv6 | On VPP |
|---|---|---|---|
| IS-IS (level 2, point-to-point) | yes | yes | tested: the IGP of every L3VPN, SR and TI-LFA test |
| OSPFv2 | yes | n/a | tested, next to IS-IS, in the basic routing test |
| BGP unicast (iBGP between loopbacks) | yes | not yet tested | IPv4 tested |
| BFD, with Echo and detection offloaded to VPP | yes | not yet tested | IPv4 tested, with IS-IS |
| OSPFv3 | n/a | not yet tested | |
| VRFs (an interface bound to the VRF's table) | yes | yes | tested |

The IPv6 gap is in the test coverage only, not in the design. Each
protocol hands its routes to zebra-rs's RIB, and the RIB sends them to VPP
the same way for both families: IS-IS already puts IPv6 routes into VPP
this way. OSPFv3 and BGP IPv6 unicast have not been run on VPP yet.

**Segment routing**

| Function | On VPP |
|---|---|
| SR-MPLS with IS-IS: node and adjacency labels in VPP's MPLS FIB | tested |
| SRv6 with IS-IS: locators, End, End.X, uN/uA (NEXT-C-SID) | tested |
| TI-LFA fast reroute, over SR-MPLS and over SRv6 | tested |
| SRv6 flavors PSP, USP, USD, and REPLACE-C-SID | tested |
| SRv6 replication segments (End.Replicate, RFC 9524) | tested |
| SRv6 egress protection (End.M, RFC 9563) | tested |

**VPN services (BGP)**

| Service | Over VXLAN | Over SR-MPLS | Over SRv6 |
|---|---|---|---|
| L3VPN, VPNv4 and VPNv6 | | tested (one label per VRF for both families) | tested (End.DT46) |
| EVPN E-LAN, with MAC learning fed back to BGP | tested | tested | tested |
| EVPN symmetric IRB (an L3 VNI) | tested | | |
| EVPN VPWS (E-Line) | tested | tested | tested |
| EVPN multihoming, all-active and single-active | tested | tested | tested |
| EVPN E-Tree | tested | tested | tested |
| BGP MUP with GTP-U | GTP-U to the gNB | | |

OSPF segment routing was not tested with VPP: both SR underlays use
IS-IS.

The post covers:

1. the architecture, and why the API lives inside VPP;
2. what VPP forwards for zebra-rs, and what had to be added to VPP;
3. how to build it, configure it and run a two-router lab;
4. how to check that it works;
5. what happens when zebra-rs restarts;
6. the first numbers, and the limits.

## Architecture

One router is one network namespace that holds a VPP and a zebra-rs:

```mermaid
flowchart TB
  subgraph ns["one router (one network namespace)"]
    zrs["zebra-rs<br/>BGP, OSPF, IS-IS, BFD, RIB"]
    subgraph kernel["Linux kernel"]
      taps["taps: e0, e1, loop0<br/>(made by linux-cp)"]
    end
    subgraph vpp["VPP process"]
      cradle["cradle plugin<br/>gRPC server"]
      lcp["linux-cp + linux-nl"]
      fib["FIB, MPLS, SRv6, L2, VXLAN"]
      ifs["memif1/0, tap1, loop0, NICs"]
    end
  end
  zrs -- "netlink: addresses, kernel routes" --> taps
  zrs -- "protocol packets (BGP, OSPF, IS-IS, BFD)" --> taps
  taps <--> lcp
  lcp -- "links, addresses, neighbours" --> fib
  zrs -- "cradle gRPC (Unix socket):<br/>routes, labels, SIDs, bridges, FDB" --> cradle
  cradle --> fib
  fib --> ifs
```

Three VPP plugins share the work:

* **linux-cp** gives every VPP interface a Linux tap of the same name.
  zebra-rs sees only the taps and runs its protocols over them. Packets
  addressed to the router itself (BGP, OSPF, IS-IS, BFD control) go up
  through the taps. Transit traffic never leaves VPP.
* **linux-nl** watches netlink in the namespace of the taps, and copies
  link state, addresses and neighbours into VPP. A new option,
  `no-route-sync`, tells it to leave routes alone.
* **cradle** receives zebra-rs's routing state: routes, nexthops, labels,
  SRv6 SIDs, bridge domains, Ethernet segments and the rest. It installs
  that state in VPP under a FIB source of its own, named `cradle`.

zebra-rs still installs its routes in the kernel as well, so the router's
own traffic (its BGP sessions, a ping from the shell) is routed by Linux.
That is why `no-route-sync` exists: without it, linux-nl would copy every
kernel route into VPP a second time, under its own FIB source.

### cradle: one contract, two engines

*cradle* is not new to zebra-rs. It is the name of zebra-rs's gRPC
data-plane contract (`cradle.proto`), and of an eBPF/XDP forwarding engine,
cradle-rs, that implements it on Linux. zebra-rs's FIB layer already
"tees" every route it installs in the kernel to a cradle engine, keeps a
mirror of what it sent, and replays the mirror into a fresh engine.

For VPP, the question was where to translate that contract into VPP calls.
Two plans were weighed:

* **Plan A**: zebra-rs calls VPP's binary API directly. That needs a Rust
  client for VPP's binary API first, which does not exist in usable form,
  and a third back end threaded through zebra-rs's FIB layer.
* **Plan B**: VPP serves the contract itself. A VPP plugin embeds a gRPC
  server and turns each call into direct C calls to VPP's FIB, MPLS, SR, L2
  and VXLAN code, the same way linux-nl does.

Plan B won. zebra-rs already calls almost every RPC of the contract, so on
the zebra-rs side nearly nothing had to be written: VPP became a second
engine behind the same client. There is no new daemon to deploy, and no
binary-API marshalling between the translation and the FIB. A feature
added to zebra-rs is written once, and reaches both engines.

### gRPC inside the forwarding process

Putting a gRPC server in VPP's process means care with threads. gRPC
owns its threads; VPP's data structures belong to its main thread. The
plugin keeps them apart:

1. **gRPC threads never call a VPP function.** They copy a request into a
   plain-C record, queue it, and wake the main thread through an
   `eventfd`.
2. **The main thread does all the work**, in a process node that drains
   the queue, calls VPP, and completes each RPC with its status.
3. **The node works in slices.** It suspends after a bounded amount of
   work, so a million-route load does not starve VPP's CLI, API, timers or
   punted control traffic.
4. **Streams go the other way** through the same kind of queue: MAC
   learning (`WatchFdb`), BFD events (`WatchBfd`) and `Dump`.
5. **gRPC threads stay off the cores** VPP pins its own threads to, the
   main core included.
6. **No C++ exception crosses into C.** The C++ side sees gRPC and
   protobuf, never a VPP header; the C side sees VPP, never protobuf.

Route adds and deletes run without stopping the workers, as in linux-nl.
Everything else takes the worker barrier.

## What VPP forwards

Each row has been run end to end with zebra-rs as the control plane, and
each has a BDD feature in zebra-rs's test suite:

| Function | In VPP | BDD feature |
|---|---|---|
| IPv4 and IPv6 routes, ECMP, neighbours | Routes under the FIB source `cradle` | `vpp_cradle` |
| VRFs | An interface bound to the VRF's table | `vpp_vrf_cradle` |
| L3VPN over SR-MPLS, one label per VRF for both families | VPP's MPLS FIB, and a node of the plugin | `vpp_l3vpn_mpls` |
| L3VPN over SRv6, End.DT46 | VPP's SR policies and local SIDs, End.DT46 from the plugin | `vpp_l3vpn_srv6` |
| TI-LFA fast reroute, over SR-MPLS and SRv6 | A backup path VPP switches to by itself when the interface goes down | `vpp_tilfa_mpls`, `vpp_tilfa_srv6` |
| SRv6 flavors (PSP, USP, USD), uN with a VRF, REPLACE-C-SID | A behaviour of the plugin | `vpp_srv6_endpoint` |
| SRv6 replication segments (End.Replicate, RFC 9524) | A behaviour of the plugin | `vpp_srv6_replicate` |
| SRv6 egress protection (End.M, RFC 9563) | A behaviour of the plugin | `vpp_srv6_mirror` |
| EVPN over VXLAN, with MAC learning fed back to BGP | Bridge domains and VXLAN tunnels | `vpp_evpn_vxlan` |
| EVPN symmetric IRB | A VRF routed through an L3 VNI | `vpp_evpn_vxlan_irb` |
| EVPN over MPLS and over SRv6 | Bridge domains and MPLS tunnels; End.DT2U/DT2M from the plugin | `vpp_evpn_mpls`, `vpp_evpn_srv6` |
| EVPN VPWS (E-Line) over VXLAN, MPLS and SRv6 | Cross-connects | `vpp_vpws_vxlan`, `vpp_vpws_mpls`, `vpp_vpws_srv6` |
| EVPN multihoming, all-active and single-active | Split horizon, designated forwarder and aliasing in the plugin | `vpp_evpn_mh_vxlan`, `vpp_evpn_mh_mpls`, `vpp_evpn_mh_srv6` |
| EVPN E-Tree | Leaf isolation in the plugin | `vpp_evpn_etree_vxlan`, `vpp_evpn_etree_mpls`, `vpp_evpn_etree_srv6` |
| GTP-U for BGP MUP | Encap and decap nodes of the plugin | `vpp_gtp` |
| BFD Echo and detection offload | Echo sent and caught, and control packets watched, by the plugin | `vpp_bfd` |

### What stock VPP already had

A good part of the contract maps straight onto VPP:

* IPv4 and IPv6 routing with VRFs, ECMP and weights;
* MPLS swap, PHP, pop-and-lookup and label imposition, with the TTL mode
  set explicitly;
* SRv6 local SIDs (End, End.X, End.T, End.DT4, End.DT6, End.DX2/4/6, uN
  and uA), and encapsulation through SR policies;
* bridge domains, VLAN sub-interfaces, static and learned MACs, and
  routing through a BVI;
* VXLAN tunnels, and L2-only MPLS tunnels for EVPN over MPLS.

### What the plugin adds

Some of the contract needed forwarding code that VPP does not have. It is
all in the cradle plugin:

* **End.DT46**, and one MPLS label for both IPv4 and IPv6 of a VRF, so that
  a VRF is one SID or one label.
* **End.DT2U and End.DT2M**, and a bridgeable SRv6 L2 interface, for EVPN
  over SRv6.
* **EVPN multihoming and E-Tree.** VPP's split horizon is one group id per
  interface, tested for equality: enough to isolate the core, not enough
  for designated-forwarder filtering, local bias and leaf isolation at
  once. The plugin adds an interface that stands in a bridge's flood list
  for another one, so flooded frames can be told from the rest, and an
  output feature for leaf ports. The same interface hashes onto several
  tunnels for aliasing.
* **USP, USD, REPLACE-C-SID, End.M and End.Replicate**, as behaviours
  registered with VPP's SRv6.
* **Fast reroute.** VPP has no primary/backup pair in its FIB. The plugin
  makes an entry for each protected nexthop, with the primary and the
  repair as two paths of different preference. Routes recurse through that
  entry, so VPP switches all of them at once, by itself, when the primary
  interface goes down, independent of the number of prefixes.
* **GTP-U.** VPP's gtpu plugin makes one tunnel interface per peer and
  TEID, and keys decapsulation on the peer's address. The plugin has its
  own encap and decap nodes, keyed as the contract says.
* **BFD offload.** zebra-rs keeps the BFD state machine and offloads only
  Echo and the detection timer. VPP's BFD wants whole sessions, and owns
  UDP 3784/3785 once it has one. The plugin sends Echo packets itself,
  catches those that come back before VPP's lookup, and watches the
  control packets on their way to Linux, without taking them.
* **MAC learning.** VPP's L2 event channel allows one subscriber and
  flushes learned MACs when it subscribes. The plugin reads the L2 FIB
  instead, so any number of watchers get events with the bridge domain in
  each one.

### Where the code lives

The plugin is not part of FD.io VPP today. It lives on the `master` branch
of [github.com/zebra-rs/vpp](https://github.com/zebra-rs/vpp), which is
FD.io VPP master plus:

* `src/plugins/cradle/`: the plugin, its proto, a test client and its
  documentation (`cradle.rst`);
* `linux-nl { no-route-sync }`;
* a few functions of VPP's L2, MPLS, SR and VXLAN code exported for the
  plugin, and some fixes.

It is VPP's first plugin in C++, with grpc++ and protobuf as build
dependencies. Without them, VPP builds as usual and skips the plugin.

## Building

zebra-rs needs nothing extra: the cradle client is part of every build.
VPP is the part you build:

```shell
git clone https://github.com/zebra-rs/vpp.git
cd vpp
make install-dep
sudo apt-get install libgrpc++-dev libprotobuf-dev \
     protobuf-compiler protobuf-compiler-grpc
make build-release
ls build-root/build-vpp-native/vpp/lib/*/vpp_plugins/cradle_plugin.so
```

If grpc++ or protobuf is missing, CMake says so and leaves the plugin
out:

```text
-- grpc++ or protobuf not found - cradle plugin disabled
```

Nothing has to be installed. Point VPP's startup configuration at the
plugin directory of the build tree, and run `vpp` and `vppctl` from
`build-root/build-vpp-native/vpp/bin/`.

## Configuring

### VPP

A minimal `startup.conf`:

```text
unix {
  cli-listen /run/vpp/cli.sock
  gid vpp                          # the group of the cradle socket
}

plugins {
  path /path/to/vpp/build-root/build-vpp-native/vpp/lib/x86_64-linux-gnu/vpp_plugins
  plugin default { disable }
  plugin cradle_plugin.so { enable }
  plugin linux_cp_plugin.so { enable }
  plugin linux_nl_plugin.so { enable }
  plugin ping_plugin.so { enable }
  plugin vxlan_plugin.so { enable }    # EVPN over VXLAN
  plugin ppp_plugin.so { enable }      # IS-IS: osi needs ppp
  plugin osi_plugin.so { enable }      # IS-IS: OSI frames to the taps
  plugin dpdk_plugin.so { enable }     # or memif, tap, af_packet
}

linux-cp { lcp-sync lcp-auto-subint }
linux-nl { no-route-sync }

cradle {
  socket-name /run/vpp/cradle.sock
}

statseg { size 1G }
```

A few lines deserve a word:

* **`linux-nl { no-route-sync }`**: links, addresses and neighbours still
  come from Linux; routes come only from the plugin. Stock VPP does not
  know the option and refuses to start with it.
* **`statseg { size 1G }`**: VPP keeps a counter for every route in its
  statistics segment. The default 32 MB holds fewer than a million routes.
* **`cradle { socket-name … }`**: the gRPC server listens on a Unix socket
  only, mode `0660`, group from `unix { gid … }`. Whoever can connect to
  it can program the data plane.

Then give every VPP interface a tap, named as zebra-rs's configuration
names it:

```text
vpp# lcp create GigabitEthernet0/8/0 host-if e0
vpp# lcp create GigabitEthernet0/9/0 host-if e1
vpp# create loopback interface instance 0
vpp# lcp create loop0 host-if loop0
vpp# lcp osi-proto enable 0x83
```

`lcp osi-proto enable 0x83` hands IS-IS frames to the taps (VPP 26.06 or
later). In the namespace of the taps, also set:

```shell
sysctl -w net.ipv4.conf.all.arp_announce=2 net.ipv4.conf.default.arp_announce=2
```

ARP requests from Linux are answered by the neighbour's VPP, which answers
only senders in the link's subnet. Without `arp_announce` 2, Linux asks
with its loopback address for a BGP session between loopbacks, and gets no
answer.

### zebra-rs

One stanza points zebra-rs at the plugin. Everything else is ordinary
zebra-rs configuration:

```
system {
  cradle {
    enabled true;
    grpc-endpoint unix:/run/vpp/cradle.sock;
    probe true;
  }
}
```

* `enabled true` turns on the tee: every route, label, SID and piece of
  EVPN state zebra-rs installs is sent to VPP too.
* `probe true` has zebra-rs check the plugin every second, and program it
  again from scratch if VPP has restarted.

Start zebra-rs in the namespace of the taps, with `--claim-main-bgp` when
it is the only BGP speaker there (it normally is):

```shell
zebra-rs --claim-main-bgp
```

An interface that VPP must know more about than linux-nl copies, such as
one in a VRF or an EVPN attachment circuit, is marked as a *port*:

```
vrf blue { }
interface e1 {
  vrf blue;
  ebpf {
    enabled true;
  }
  ipv4 {
    address 10.1.1.1/24;
  }
}
```

The leaf is named after the eBPF engine, but it means the same for VPP:
zebra-rs tells the plugin about the port, and the plugin binds the VPP
interface to the VRF's table, or makes it a member of the bridge domain.

BFD offload needs nothing VPP-specific. Configure `echo-mode` and
`detect-offload` as usual, and they run in VPP:

```
router isis {
  interface e0 {
    bfd {
      enabled true;
      echo-mode both;
      detect-offload true;
    }
  }
}
```

## Try it: a two-router lab

`bdd/vpp-lab/` in the zebra-rs tree builds a lab by hand: two routers,
each a network namespace with a VPP and a zebra-rs, joined by memif, and a
host behind each over a tap:

```text
 vl-h1                  vl-r1                              vl-r2                  vl-h2
 eth0 ───── tap ───── e1  [VPP]  e0 ───── memif ───── e0  [VPP]  e1 ───── tap ───── eth0
 10.0.1.2/24      10.0.1.1     10.0.12.1/30      10.0.12.2     10.0.2.1      10.0.2.2/24
                  loop0 192.168.1.1/32                loop0 192.168.1.2/32
```

The routers run IS-IS, OSPFv2, and iBGP between their loopbacks. With
`VPP_CRADLE=1`, each VPP loads the plugin and each zebra-rs is pointed at
it:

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

`setup-topo.sh` is the configuration above, written out.
`bdd/vpp-lab/README.md` explains each line.

## Checking that it works

### In VPP: `show cradle`

The plugin adds `show cradle`, with the server, the calls executed, the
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

Sub-commands list each kind of object: `show cradle nexthops`, `sids`,
`ports`, `l2`, `fdb`, `relays`, `gtp` and `bfd`. A failed call is also in
VPP's log, with the same status and reason that zebra-rs receives.

The objects themselves are VPP's, so VPP's own commands show them too. A
route from zebra-rs is under the FIB source `cradle`:

```text
vpp# show ip fib 10.0.2.0/24
10.0.2.0/24 fib:0 index:36 locks:2
  cradle refs:1 src-flags:added,contributing,active,
    path-list:[48] locks:4 flags:shared, uPRF-list:38 len:1 itfs:[1, ]
      path:[72] pl-index:48 ip4 weight=1 pref=0 attached-nexthop:  oper-flags:resolved,
        10.0.12.2 memif1/0
...
```

If the source reads `lcp-rt` instead, the route came from linux-nl, and
`no-route-sync` is missing.

### In zebra-rs: `show ebpf`

On the zebra-rs side, `show ebpf` reports whichever engine zebra-rs is
programming:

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
commands read back from the engine, so they show what VPP holds:

```text
zebra> show ebpf ipv4
prefix                vrf   nh_id flags      nexthop
192.168.1.2/32          0       1 -          via 10.0.12.2 dev if7
10.0.2.0/24             0       1 -          via 10.0.12.2 dev if7
```

## Restarting zebra-rs without losing traffic

VPP keeps forwarding when zebra-rs stops or is killed. When a new
zebra-rs starts, it takes over what the last one left:

1. On its first call, the new zebra-rs begins a **resync**. Everything in
   VPP stays, and forwards.
2. zebra-rs sends its routes again as its protocols come up. What is sent
   again is kept; what changed is replaced.
3. When zebra-rs sweeps its predecessor's leftovers from the kernel (after
   120 s by default), it ends the resync, and the plugin removes
   everything it was not sent again.

In the lab, pings between the hosts at 100 a second, over IPv4 and IPv6,
lost nothing while one router's zebra-rs was killed and started again. The
neighbours of that router are another matter: they withdraw its routes
when their sessions drop, unless graceful restart keeps them. Running
graceful restart with VPP as the data plane is the next step.

A restart of VPP is different. VPP comes back empty, and linux-cp makes
the taps anew. Today, restart zebra-rs together with VPP.

## First numbers

Few numbers so far, and they are orders of magnitude rather than
benchmarks. They were taken on a release build of VPP, aarch64, 12 cores,
tap interfaces, on a shared host that was never quiet, with the plugin's
test client on the socket:

| | |
|---|---|
| 1M IPv4 routes, in batches of 1,000, into a new VPP | about 1 s |
| the same 1M, replaced in place | 0.7 – 0.8 s |
| a new client taking over 1M routes | 0.4 s |
| memory for 1M routes | 336 MB of heap, 38 MB of statistics |
| an unrelated call during the first load, p99 | 13 – 16 ms |
| ping through VPP during the first load | none of 3,000 lost |

For comparison, cradle-rs's eBPF engine loads 1M routes through the same
batch call in about 2 s.

zebra-rs itself does not batch everything yet. IPv4 adds go in batches;
IPv6 installs and mass withdrawals reach VPP at about 45k routes a second.
Forwarding rates, switchover times and BFD timers below 50 ms have not
been measured.

## Limits

* **The plugin is outside FD.io VPP.** VPP releases do not have it: build
  VPP from the `zebra-rs/vpp` tree.
* **A restart of VPP under a running zebra-rs is not supported.** Restart
  both.
* **A GTP-U PDR address must be an address of a VPP interface.** VPP hands
  up only UDP packets addressed to it.
* **Not implemented:** End.B6.Encaps, and USP/USD on End.X. The plugin
  answers `UNIMPLEMENTED`, and zebra-rs does not send them.
* **Some names are the eBPF engine's**: `show ebpf`, the `ebpf enabled`
  leaf of a port, and `Detection runs in: kernel/XDP` in `show bfd peers`.
  The work is done in VPP.

## What comes next

* **Graceful restart on VPP**, so that a restart of zebra-rs is hitless
  for the neighbours too, not only for VPP.
* **Batches for IPv6 routes and for deletes** in the contract.
* **Blackhole and unreachable routes** through the tee: on VPP a FIB miss
  drops, but a covering route would forward instead.
* **Real NICs.** A DPDK NIC in `startup.conf` is documented but has not
  been run in the labs yet. After that: the forwarding rate with a full
  table, on a quiet host.

## Further reading

* zebra-rs book, chapter "VPP Data Plane":
  `book/src/ch-19-00-vpp.md`, with building
  (`ch-19-01-vpp-building.md`), configuration
  (`ch-19-02-vpp-configuration.md`) and running
  (`ch-19-03-vpp-running.md`).
* The design and its history: `docs/design/vpp-zebra-rs-plan.md`, and
  what is left: `docs/design/vpp-follow-ups.md`.
* The plugin's own documentation: `src/plugins/cradle/cradle.rst` in
  [github.com/zebra-rs/vpp](https://github.com/zebra-rs/vpp).
* The lab: `bdd/vpp-lab/` in zebra-rs.
* The eBPF engine behind the same contract: the book's "eBPF Data Plane"
  chapter, and the post
  [EVPN E-LINE, E-LAN and E-TREE over VXLAN, SR-MPLS and SRv6, on Linux](evpn-e-line-e-lan-e-tree.md).

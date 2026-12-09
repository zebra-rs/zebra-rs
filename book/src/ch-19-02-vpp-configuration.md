# Configuring VPP and zebra-rs

A router has three parts:

1. **VPP**, with the plugins linux-cp, linux-nl and cradle;
2. **interfaces**: the VPP interfaces, each with a linux-cp tap that zebra-rs
   configures by its name;
3. **zebra-rs**, in the network namespace of the taps, with `system cradle`
   pointing at the plugin's socket.

## VPP startup configuration

A minimal `startup.conf`. The comments say which line is needed for what:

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
  plugin dpdk_plugin.so { enable }     # or memif, tap, af_packet: your NICs
}

linux-cp { lcp-sync lcp-auto-subint }
linux-nl { no-route-sync }

cradle {
  socket-name /run/vpp/cradle.sock
}

statseg { size 1G }
```

- **`plugin cradle_plugin.so { enable }`**: VPP does not load the plugin by
  default. Once it is loaded, the gRPC server listens even without a
  `cradle` section.
- **`linux-nl { no-route-sync }`**: linux-nl still copies links, addresses
  and neighbours from Linux, but not routes. zebra-rs installs every route
  both in the kernel and through the plugin. Without this option each route
  would be in VPP's FIB twice, once from each source. Stock VPP does not
  know the option and refuses to start with it.
- **`linux-cp { lcp-sync lcp-auto-subint }`**: changes made in VPP (state,
  addresses, a sub-interface) are made on the tap too.
- **`vxlan_plugin.so`**: the VXLAN tunnels of EVPN are the vxlan plugin's.
  Without it, a call that needs a VXLAN tunnel answers
  `FAILED_PRECONDITION`.
- **`ppp_plugin.so` and `osi_plugin.so`**: needed only for IS-IS. linux-cp
  takes IS-IS frames from the osi plugin, and osi does not load without ppp.
- **`statseg { size 1G }`**: VPP keeps a packet and byte counter for every
  route in its statistics segment, and aborts when the segment is full. The
  default of 32 MB holds fewer than a million routes.
- **VPP's `gtpu` and `bfd` plugins are not used** for GTP-U and BFD. If you
  load them, do not give them tunnels or sessions: they would take UDP
  ports 2152 and 3784, which the cradle plugin needs. The plugin then
  answers `FAILED_PRECONDITION`.

### The `cradle` section

| Option | Default | Meaning |
|---|---|---|
| `socket-name <path>` | `cradle.sock` in VPP's runtime directory (`/run/vpp/cradle.sock`) | The Unix socket the gRPC server listens on. Must be an absolute path. There is no TCP listener. |
| `srv6-bsid-prefix <prefix>` | `fd63:7261:646c:6500::/64` | An IPv6 prefix of /96 or shorter. Each nexthop with SRv6 segments gets an address under it in VPP's default table. Nothing else may be routed there, and no router should be told of it. |
| `l2-mac-age <minutes>` | `5` | How long a bridge domain made by the plugin keeps a learned MAC address that it no longer sees. `0` never ages; at most `255`. |

The socket file has mode `0660` and the group set by `unix { gid ... }`.
Anyone who can connect to it can program the data plane, so zebra-rs must
run as root or in that group. If another server already answers on the
path, the plugin does not start its own server, and logs why.

## Interfaces

zebra-rs never sees a VPP interface, only the linux-cp tap that stands for
it. Every interface zebra-rs is to use needs a tap, named as in zebra-rs's
configuration:

```text
vpp# lcp create GigabitEthernet0/8/0 host-if e0
vpp# lcp create GigabitEthernet0/9/0 host-if e1
vpp# create loopback interface instance 0
vpp# lcp create loop0 host-if loop0
vpp# lcp osi-proto enable 0x83
```

- `lcp osi-proto enable 0x83` hands IS-IS frames to the taps. Without it
  VPP drops them, and no IS-IS hello reaches zebra-rs. It needs VPP 26.06
  or later.
- linux-cp makes the taps in VPP's own network namespace, unless
  `lcp default netns <name>` names another. zebra-rs has to run in the
  namespace where the taps are.
- Bring the taps up in Linux (`ip link set e0 up`). linux-nl brings the
  VPP interface up with them. zebra-rs also brings up the interfaces it
  finds down.
- These commands can go in a file that VPP runs at startup:
  `unix { exec /etc/vpp/lcp.cli }`.

In the namespace of the taps, set:

```shell
sysctl -w net.ipv4.conf.all.arp_announce=2 net.ipv4.conf.default.arp_announce=2
```

An ARP request from Linux leaves through a tap and is answered by the
neighbour's VPP, not by its Linux. VPP answers only a sender whose address
is in the link's subnet. By default Linux asks with the source address of
the packet it wants to send, which for a BGP session between loopbacks is
the loopback, so nothing answers. With `arp_announce` 2 it asks with its
address on the link.

## zebra-rs configuration

`system cradle` points zebra-rs at the plugin. Everything else is ordinary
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

- **`enabled true`** turns on the FIB tee: every route zebra-rs installs
  in the kernel is sent to VPP too, as are its labels, SIDs and EVPN state.
- **`grpc-endpoint`** is `unix:` followed by the path of `socket-name`.
- **`probe true`** has zebra-rs check the plugin every second, and program
  it again from scratch when VPP has restarted (the plugin reports its
  start time). Without it, zebra-rs programs VPP once and assumes it stays
  up.
- **Do not set `system ebpf enabled`.** That starts zebra-rs's own eBPF
  engine (`/usr/bin/cradle`) as a child process. VPP is an external engine,
  which `system cradle enabled` alone describes.

The YANG leaves are those of the [eBPF data plane](ch-16-00-ebpf.md#configuration).

### Ports: interfaces in a VRF, bridged interfaces

An interface zebra-rs sends to the engine as a *port* is marked with
`ebpf enabled`. The leaf is named after the eBPF engine, but it applies to
VPP the same way:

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

Mark the interface as a port when VPP must know something about it that
linux-nl does not copy:

- **An interface in a VRF.** linux-nl does not look at the VRF of a Linux
  interface. For a port, zebra-rs tells the plugin the VRF (`SetPort`). The
  plugin binds the VPP interface to the VRF's table, and moves its
  addresses with it.
- **An attachment circuit of EVPN or VPWS.** The port becomes a member of
  the bridge domain, or one end of the cross-connect. The configuration is
  the same as with the eBPF engine: see
  [EVPN over MPLS](ch-02-40-bgp-evpn-mpls.md),
  [EVPN over SRv6](ch-02-41-bgp-evpn-srv6.md) and
  [EVPN VPWS](ch-02-38-bgp-evpn-vpws.md).

A routed interface in the default table needs no mark.

### Command line

Start zebra-rs with `--claim-main-bgp` when it is the only BGP speaker in
the namespace, which it normally is next to VPP:

```shell
zebra-rs --claim-main-bgp
```

Without the option, a restarted zebra-rs finds the BGP routes of its
earlier run in the kernel and takes them for another daemon's. Such a route
outranks the BGP route learned again a moment later, and is not sent to the
engine. The kernel still forwards, but VPP has no route for the prefix.

### BFD offload

[BFD](ch-10-00-bfd.md) `echo-mode` and `detect-offload` run in VPP. Configure
them as usual, for example on IS-IS:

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

zebra-rs's BFD driver does not read `system cradle grpc-endpoint`. It
dials `$ZEBRA_CRADLE_BFD_ENDPOINT`, and without it the eBPF engine's
socket. Start zebra-rs with the variable set to the plugin's socket:

```shell
ZEBRA_CRADLE_BFD_ENDPOINT=unix:/run/vpp/cradle.sock zebra-rs --claim-main-bgp
```

Without the variable the sessions still come up, but detection stays in
zebra-rs. `show bfd peers` says `Detection runs in: userspace` and
`Echo transmission interval: disabled`. With it, the session shows
`Detection runs in: kernel/XDP`. The label is the eBPF engine's, but the
work is done in VPP. Interfaces need no `ebpf enabled` for BFD.

In VPP, the plugin sends the Echo packets itself and catches those that
come back before VPP's lookup. It watches the control packets on their way
to Linux and does not take them. VPP's own BFD plugin is not used.

### MUP and GTP-U

A BGP VRF with `afi-safi mup dataplane gtp` ([MUP](ch-02-35-bgp-mup.md))
puts a UE's downlink in a GTP-U tunnel to its gNB. Its uplink tunnel, to
this router, is taken out of GTP-U. Both run in VPP. Two things to keep in
mind:

- The address the uplink tunnels are sent to (the router's N3 address) has
  to be an address of a VPP interface. VPP hands UDP only packets that are
  addressed to it.
- `mup-c controller-address` is an IPv6 address. Put it on an interface,
  such as a VPP loopback with its tap.

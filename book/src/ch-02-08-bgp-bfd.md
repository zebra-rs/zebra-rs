# BGP BFD

BGP attaches a [BFD](ch-10-00-bfd.md) session to a neighbour so that a
forwarding-path failure brings the peering down in sub-second time
rather than waiting for the BGP hold timer. When the session drops,
BGP sends the neighbour's FSM a `Stop` (RFC 5882 §5).

See the [BFD overview](ch-10-00-bfd.md) for the session model, the
single- vs multi-hop transport, and the `show bfd` commands. This
section covers only the BGP-side configuration.

For the special case of a directly connected eBGP peer whose
*interface* goes down, no BFD is needed:
[fast external failover](ch-02-37-bgp-fast-external-failover.md)
resets the session on the link event itself, by default. BFD earns its
keep on everything link state cannot see — forwarding failures,
switched paths, multihop and iBGP sessions.

## Enabling BFD on a neighbour

BFD is a flat block under the neighbour. The minimal form is just
`enable`:

```
router bgp {
  neighbor 10.0.0.2 {
    remote-as 65002;
    bfd { enabled true; }
  }
}
```

There is no global top-level `bfd { }` block — the BFD subsystem starts
automatically with `router bgp`. The same `bfd {}` leaves can be set once at the
**instance level** (`router bgp { bfd {} }`) as a default for every neighbour,
overridden per neighbour (see [Instance-level defaults](#instance-level-defaults)).

| Leaf | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | boolean | _(off)_ | Attach (or, on `false` / delete, detach) a BFD session for this neighbour. |
| `multihop` | boolean | *inferred* | Force the hop mode. Unset ⇒ inferred (see below). Per-neighbour only. |
| `minimum-ttl` | 1–254 | 254 | Multi-hop only: lowest accepted received TTL (RFC 5883). Ignored single-hop. Per-neighbour only. |
| `echo-mode` | `transmit` \| `receive` \| `both` | _(off)_ | [Echo function](ch-10-00-bfd.md#echo-function) role — **single-hop only** (see [Echo](#echo)). |
| `echo-transmit-interval` | uint (ms) | `50` | Echo TX rate (`transmit` / `both`). |
| `echo-receive-interval` | uint (ms) | `50` | Advertised Required Min Echo RX (`receive` / `both`). |
| `detect-offload` | boolean | `false` | [Offload expiration detection](ch-10-00-bfd.md#offloading-expiration-detection-detect-offload) to the in-kernel (XDP) watchdog — **single-hop only** (inert on multihop). |

Control-packet intervals use the BFD defaults (300 ms / ×3 ⇒ ~900 ms
detection) and are not currently tunable — see
[Tuning intervals](ch-10-00-bfd.md#tuning-intervals) in the overview.

## Single-hop vs multi-hop — inferred by default

BGP does **not** put a `multihop` keyword on the neighbour by default;
it infers the hop mode from the session, mirroring FRR:

- **iBGP** ⇒ multi-hop (iBGP peers are typically loopback-to-loopback).
- **Directly-connected eBGP** ⇒ single-hop.

This matches FRR's `PEER_IS_MULTIHOP` behaviour. (Cisco IOS-XR instead
keys multi-hop off the `ebgp-multihop` setting; the two agree on the
common directly-connected eBGP and iBGP cases.) On a point-to-point
link the distinction is moot — the session is single-hop either way.

zebra-rs does have an `ebgp-multihop` transport knob (for the BGP TCP
session's TTL), but the BFD hop-mode inference does not read it — so
**eBGP over loopbacks** still needs the BFD hop mode forced explicitly:

```
router bgp {
  neighbor 10.0.0.2 {
    remote-as 65002;
    update-source 10.0.0.1;
    bfd {
      enabled true;
      multihop true;       // eBGP-over-loopback; iBGP would infer this
      minimum-ttl 250;
    }
  }
}
```

The session's local address is taken from the neighbour's
[`update-source`](ch-02-49-bgp-update-source.md) (falling back to an
unspecified address of the right family); there is no separate BFD
source knob. This is the address the BFD control packets are actually
sourced from, and the one `show bfd peers` reports as `Local address`.
Changing `update-source` on a BFD-enabled neighbour rebuilds the session
with the new source. With `update-source <interface>` the address is the
one the interface gives; while it gives none there is no BFD session.

## Echo

`echo-mode` turns on the [BFD Echo function](ch-10-00-bfd.md#echo-function) —
but Echo is **single-hop only** (RFC 5883 multihop has no Echo), so it applies
**only to directly-connected eBGP** (`multihop` inferred or forced `false`). On
an iBGP or multihop-eBGP neighbour the `echo-mode` leaf is accepted but inert.
Within that constraint it works like the OSPF/IS-IS form — `transmit` originates,
`receive` advertises + reflects, `both` does both, via the
[eBPF data plane](ch-16-00-ebpf.md). IPv4 and IPv6 neighbours are covered alike (the Echo
session uses the same addresses as the control session):

```
router bgp {
  neighbor 10.0.0.2 {        // directly-connected eBGP
    remote-as 65002;
    bfd {
      enabled true;
      echo-mode both;
      echo-transmit-interval 50;
      echo-receive-interval 50;
    }
  }
}
```

## Offloading expiration detection

`detect-offload true` moves the RFC 5880 §6.8.4 detection timer into the
kernel via the [eBPF data plane](ch-16-00-ebpf.md) — **single-hop
neighbours only** (the XDP program runs on attached ports; on iBGP / multihop
eBGP the leaf is accepted but inert, like `echo-mode`). See
[the overview](ch-10-00-bfd.md#offloading-expiration-detection-detect-offload)
for the mechanism and guard-rails.

```
router bgp {
  neighbor 10.0.0.2 {        // directly-connected eBGP
    remote-as 65002;
    bfd {
      enabled true;
      detect-offload true;   // expiration detection in kernel/XDP
    }
  }
}
```

To place the helper, a single-hop session is keyed by the **connected
interface** the neighbour lives on (resolved from the interface
addresses the RIB reports). If BFD is enabled before that address is
known, the session starts un-keyed (helper-backed features off) and is
re-keyed automatically the moment the covering address is learned — the
same keying also lets the Echo helper attach for BGP neighbours.

Re-keying to another interface moves the BFD session in place: it keeps
its discriminators, its state and its timers, the next control packet
leaves on the new interface, and the neighbour sees no change. `show
bfd peers` shows the new `Interface` with the same `ID` and an `Uptime`
that goes on. Three cases start a new session in its place, which the
neighbour sees as BFD going down, and which resets a BGP session that is
up:

- the local address or the hop mode changes with it (an `update-source`
  or `bfd multihop` change): that is another session;
- the session runs Echo or `detect-offload`: both live in the eBPF
  program on the session's interface;
- another protocol uses the same BFD session.

Once a BGP session with the neighbour has established, the interface is
the one that session's local address is on, and it stays that one after
the session ends. This is what names the interface of a neighbour whose
own address is on no connected subnet (`disable-connected-check`, or a
neighbour configured by link-local address): its BFD session starts
un-keyed and is re-keyed when its first BGP session establishes. A
connection that does not reach Established never changes the key, so a
dial made from another interface while the link was down leaves the BFD
session on the link. The move at Established is in place, as above:
the BGP session that has just come up is not reset by it.

The local address names the interface when the kernel chose it: a
session this router dialed, with no `update-source`. Such an address is
on the interface the route to the neighbour leaves by. An address an
operator chose is on the interface it was configured on, which need not
be the neighbour's link: the neighbour's `update-source`, or, for a
session the neighbour dialed, the address it was told to dial. For such
a session the neighbour's own address comes first. A neighbour on a
connected subnet is on that link whatever its session is sourced from,
and the session's local address names the interface only of a neighbour
on no connected subnet.

A session sourced from a loopback address is not on the loopback: `lo`,
a dummy interface and a VRF device have no neighbour, and never name
the interface. If the neighbour's own address is on a connected subnet,
that link does. If it is not (eBGP between loopbacks with
`disable-connected-check`), the single-hop BFD session stays un-keyed:
its packets follow the route to the neighbour, and the helper-backed
features are off.

A bridge without a port is such an interface too, for as long as it has
none: it holds a loopback address as a dummy interface does, and nobody
is on it. With its first port it is a link, and names the interface as
any link does; the BFD session of a neighbour that is affected moves at
once, in place.

## Instance-level defaults

A `bfd {}` block directly under `router bgp` supplies defaults for **every**
neighbour; the effective value of each leaf is the per-neighbour setting if
present, else the instance default, else the hard default. `enabled true` at the
instance level **blanket-enables** BFD on all neighbours; a per-neighbour
`bfd { enabled false }` opts one out. (`multihop` / `minimum-ttl` are
per-neighbour only — they are not inherited.)

```
router bgp {
  bfd {
    enabled true;          // BFD on every neighbour…
    echo-mode receive;    // …default Echo role (single-hop neighbours)
  }
  neighbor 10.0.0.2 {
    remote-as 65002;
    bfd { echo-mode both; }   // override; inherits enable
  }
}
```

## A neighbour in a VRF

A neighbour under `router bgp vrf <name>` takes the same `bfd {}` block:

```
router bgp {
  vrf cust-a {
    rd 65000:1;
    neighbor 10.1.0.2 {
      remote-as 65001;
      bfd { enabled true; }
    }
  }
}
```

The session is single-hop, whatever the session type: there is no
`multihop` leaf in a VRF, and no instance-level `bfd {}` default.

It is on the interface the CE is connected on: the one of the VRF's
interfaces whose address is in a network with the CE's. That interface
is what puts the control packets into the VRF. BFD sends from one socket
that belongs to no VRF, and a packet it sends on an interface is routed
by that interface's VRF. It is also what tells two VRFs apart that use
the same subnet: their CEs have one address, and a BFD session each
(`show bfd peers`, abridged):

```
BFD Peers:
    peer 10.1.0.2 (single-hop)
        Interface: ce1
        Status: up
    peer 10.1.0.2 (single-hop)
        Interface: ce2
        Status: up
```

A neighbour configured before its interface has an address has a
session on no interface, which cannot come up; it is moved to the
interface when the address is there.

A CE whose address is in no connected network of the VRF (its loopback,
reached by a static route) has no interface until its BGP session is
up. The interface is then the one that session's local address is on,
as in the default instance, and the BFD session is moved there and
comes up. That needs the local address to be on a link: when the
session is sourced from a loopback of the VRF as well, nothing names
the interface, and the BFD session stays on none and down.

For the other direction zebra-rs sets `net.ipv4.udp_l3mdev_accept` to 1
at startup, next to `net.ipv4.tcp_l3mdev_accept`, which BGP in a VRF
needs for its own connections. Without it the kernel delivers a socket
that is in no VRF nothing that arrives on a VRF's interface, and the
session never leaves `Down`. The sysctl is the host's, for IPv4 and
IPv6: every UDP socket that is not bound to a VRF is delivered what
arrives in one.

## Verifying

```
show bfd peers 10.0.0.2
```

A multi-hop session shows `(multihop)` and its `Minimum TTL`; a
single-hop session shows `(single-hop)`. If the peer stays `Down` with
a remote discriminator of `0x0`, confirm the far end runs BFD toward
this router and that UDP 3784 (single-hop) or 4784 (multi-hop) is open
on the path. See the [overview](ch-10-00-bfd.md#verifying-sessions) for
the full command set.

Both IPv4 and IPv6 neighbours are supported.

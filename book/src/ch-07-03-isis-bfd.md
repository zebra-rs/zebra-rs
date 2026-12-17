# IS-IS BFD

IS-IS attaches a [BFD](ch-10-00-bfd.md) session to each adjacency on an
interface so a forwarding-path failure tears the adjacency down in
sub-second time instead of waiting for the IS-IS hold timer. On a BFD
`Down` event the adjacency is expired through the same path as a
hold-timer timeout (RFC 5882 §5), which re-runs SPF.

See the [BFD overview](ch-10-00-bfd.md) for the session model and the
`show bfd` commands. IS-IS adjacencies live on a shared link, so their
BFD sessions are **always single-hop** (UDP 3784, GTSM TTL = 255) —
there is no multi-hop knob.

## Enabling BFD on an interface

BFD is a flat block under the IS-IS interface:

```
router isis {
  interface eth0 {
    bfd { enabled true; }
  }
}
```

There is no global top-level `bfd { }` block — the BFD subsystem starts
automatically with `router isis`. The same `bfd {}` leaves can be set once at
the **instance level** (`router isis { bfd {} }`) as a default for every
interface, overridden per interface (see
[Instance-level defaults](#instance-level-defaults)).

| Leaf | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | boolean | _(off)_ | Attach (or detach) BFD for adjacencies on this interface. |
| `echo-mode` | `transmit` \| `receive` \| `both` | _(off)_ | Enable the [BFD Echo function](ch-10-00-bfd.md#echo-function) on this interface's single-hop adjacencies (IPv4 or IPv6). |
| `echo-transmit-interval` | uint (ms) | `50` | Rate we originate Echo at (`transmit` / `both`). |
| `echo-receive-interval` | uint (ms) | `50` | Advertised Required Min Echo RX (`receive` / `both`). |
| `detect-offload` | boolean | `false` | [Offload expiration detection](ch-10-00-bfd.md#offloading-expiration-detection-detect-offload) to the in-kernel (XDP) watchdog once the session is Up. |

Control-packet intervals use the BFD defaults (300 ms / ×3 ⇒ ~900 ms
detection) and are not currently tunable — see
[Tuning intervals](ch-10-00-bfd.md#tuning-intervals) in the overview.

A session is subscribed when the adjacency comes **Up** and
unsubscribed when it goes down. Both IPv4 and IPv6 adjacencies are
covered: an IPv6(-only) adjacency runs its session over the two ends'
link-local addresses.

Taking IS-IS off the interface (deleting its last `ipv4`/`ipv6 enabled`)
or making it [passive](ch-07-07-isis-passive.md) ends the adjacency
and releases its session with the change. The neighbour sees its own
session fail and drops the adjacency within the detection time, where
without BFD it would hold it until its hold timer ran out (see
[Interfaces: where IS-IS runs](ch-07-00-isis.md#interfaces-where-is-is-runs)).

A link that goes down, taken down by hand or its carrier lost, ends
its adjacencies at once and releases their sessions with them. When the
link is up again the adjacency forms as on a new link and asks for its
session then.

## Hold-down while BFD is Down

Tearing the adjacency down on a BFD `Down` is only half of RFC 5882;
the other half (§3.2) is **not letting it come straight back up**. IIHs
keep arriving from a neighbour whose forwarding path is broken — without
a gate, the adjacency would re-form on the next Hello, BGP/SPF would
re-converge onto the dead path, BFD would kill it again, and the link
would flap on the Hello period.

zebra-rs therefore pins a neighbour whose BFD session is `Down` at the
**Init** state: the IIH exchange proceeds, but the final transition to
`Up` is held until the BFD session recovers. The pin is set when BFD
reports the session `Down` (alongside the adjacency teardown), and
lifted the moment BFD reports it `Up` again — the next received IIH
then promotes the neighbour normally. It applies to every adjacency
with that neighbour on the interface (see
[A circuit that runs both levels](#a-circuit-that-runs-both-levels)),
and only while `bfd enabled` is in effect for the interface.

> To make this work, the BFD session deliberately stays subscribed
> across the teardown — it keeps probing while the adjacency is down,
> precisely so it can observe the recovery and lift the pin. The
> session is released when the neighbour is gone, the link goes down,
> BFD is unconfigured, or IS-IS leaves the interface (taken off it, or
> the interface made passive).

A neighbour is gone when no Hello has come from it for the hold time it
last advertised: counted from its last Hello if it went on sending them
after the failure, and from the failure if it sent none. Its session is
released then and the pin goes with it. If it comes back later it is a
new neighbour: the adjacency comes up on its Hellos and asks for a
session of its own.

Deleting `bfd enabled` while a neighbour is held down releases its
session with the others on the interface and lifts the pin: BFD no
longer speaks for that path, so the adjacency is the Hellos' alone and
is up again on the next one. Setting `bfd enabled` again asks for a
session for the adjacency as it then is.

Releases up to v26.12.2 released the session only at the hold timer of a
neighbour that was Up. One that failed under BFD and stayed away, which
is the failure BFD is there to notice, kept its session and its pin for
as long as the daemon ran, and so did every neighbour on a link that
went down. A neighbour held down when `bfd enabled` was deleted kept
its session too, for as long as its Hellos came, and the pin with it.

BDD coverage: `isis_bfd_session_release` — a link taken down and put
back; a neighbour stopped under BFD and started again after its hold
time; `bfd enabled` deleted while a neighbour is held down, and set
again; a neighbour whose session fails, whose Hellos go on for longer
than the hold time and then stop.

## A circuit that runs both levels

Two routers that run level 1 and level 2 on one circuit have two
adjacencies there, and one BFD session: a session is between two
addresses on an interface, and both adjacencies have the same two.
`show isis neighbor` lists the neighbour twice and `show bfd peers`
once.

What the session says about the path is true of both adjacencies:

- When it fails, both are taken down and both are held at **Init**
  until it is up again.
- It stays for as long as either adjacency has a use for it. A
  neighbour that leaves one level, by a change of `is-type` or
  `circuit-type`, loses that adjacency (see
  [Levels: which a circuit runs](ch-07-00-isis.md#levels-which-a-circuit-runs));
  the session stays with the other, and is released when that one
  ends too.
- A neighbour held down at both levels and heard from at one only is
  still there: it stays held down at that level, with the session, and
  the pin at the level it is silent at goes after the hold time.

Releases up to v26.12.2 treated the session as the level-1 adjacency's.
A failure took that one down and left the level-2 adjacency up, over a
path BFD had reported gone, until its hold timer ran out; and with the
neighbour's Hellos still arriving, as they do when the IP path alone
has failed, the hold timer did not run out. A neighbour that left one
level took the session with it: the adjacency that stayed was up with
`bfd enabled` and no session, and none was asked for again.

BDD coverage: `isis_bfd_l1l2` — a session failure with the Hellos going
on, and its recovery; a neighbour moved to level 2 only, and back.

## Echo

`echo-mode` turns on the [BFD Echo function](ch-10-00-bfd.md#echo-function) for
this interface's adjacencies — single-hop only. Both IPv4 and IPv6 are
supported: the Echo session is built from the interface's and neighbour's
addresses (an IPv6-only adjacency uses the two ends' link-locals). `transmit`
originates Echo + detects on the return; `receive` advertises + reflects (the
peer detects); `both` does both — backed by the
[eBPF data plane](ch-16-00-ebpf.md), whose XDP reflector handles 0x0800 and
0x86DD frames alike.

```
router isis {
  interface eth0 {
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
kernel via the same [eBPF data plane](ch-16-00-ebpf.md) that backs Echo:
the XDP program re-arms a per-session timer on every arriving control
packet and the expiry fires in softirq, immune to daemon scheduling
latency. The adjacency teardown on expiry — and the
[hold-down](#hold-down-while-bfd-is-down) that follows — work exactly as
with userspace detection. See
[the overview](ch-10-00-bfd.md#offloading-expiration-detection-detect-offload)
for the mechanism and guard-rails.

```
router isis {
  interface eth0 {
    bfd {
      enabled true;
      detect-offload true;   // expiration detection in kernel/XDP
    }
  }
}
```

## Instance-level defaults

A `bfd {}` block directly under `router isis` supplies defaults for **every**
interface; each leaf's effective value is the per-interface setting if present,
else the instance default, else the hard default. `enabled true` at the instance
level **blanket-enables** BFD on all IS-IS interfaces; a per-interface
`bfd { enabled false }` opts one out.

```
router isis {
  bfd {
    enabled true;          // BFD on every interface…
    echo-mode receive;    // …default Echo role
  }
  interface eth0 {
    bfd { echo-mode both; }   // override; inherits enable
  }
}
```

## Verifying

```
show bfd
show bfd peers <neighbor-address>
```

If a session stays `Down` with a remote discriminator of `0x0`, the
local side is transmitting but nothing is coming back — confirm the
neighbour also has `bfd enabled` on its side of the link and that UDP
3784 is not filtered. See the
[overview](ch-10-00-bfd.md#verifying-sessions) for the full command set.

## Tracing BFD events

The IS-IS↔BFD interaction is silent by default. The `bfd` category under
`router isis tracing` turns on its traces at runtime — no rebuild, no
global log-level change:

```
router isis {
  tracing {
    bfd;
  }
}
```

It covers the whole BFD-driven adjacency path:

- the `Subscribe` issued when an adjacency comes **Up** (and the no-op when
  the BFD subsystem isn't wired),
- every session **state change** reported back to IS-IS,
- the RFC 5882 §5 adjacency **teardown** on a `Down` event,
- the **hold-down recovery** when the session returns and the next IIH may
  re-promote the neighbour,
- the **release** of a session: when the last adjacency that used it
  ends, and when a neighbour held down is given up, no Hello having
  come from it for its hold time.

`bfd` is a presence flag — name it to enable, delete it to disable — and
is part of the shared `router isis tracing` block (the same model as
[BGP conditional tracing](ch-02-10-bgp-tracing.md)), so the master `all`
switch enables it alongside every other category. Unlike the per-PDU
`packet` categories there is no `level` refinement: a BFD session is keyed
per interface and neighbour address, not per IS-IS level.

Every traced line is stamped `proto="isis"` and `category="bfd"`, so the
[Protocol-Specific Logging](ch-03-03-protocol-logging.md) recipes apply —
e.g. `jq 'select(.fields.proto=="isis" and .fields.category=="bfd")'`.

> **Note.** This category also gates the adjacency-teardown message (the
> RFC 5882 §5 `warn`). Enable `tracing bfd` when diagnosing why an
> adjacency dropped on a BFD `Down`.

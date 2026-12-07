# IS-IS over GRE Tunnels

IS-IS runs on a GRE tunnel as it does on an Ethernet link, and forms
adjacencies there with other implementations — FRR among them — as well
as with another zebra-rs. Both kinds of Linux tunnel work: `gre` (the
tunnel runs over IPv4) and `ip6gre` (over IPv6).

Two things differ from Ethernet, and zebra-rs takes both from the
device, with nothing to configure:

| | Ethernet link | GRE tunnel |
|---|---|---|
| Circuit type with no `network-type` | `lan` | `p2p` |
| What precedes the PDU in the frame | 802.2 LLC header `FE FE 03` | nothing |
| What the frame says it carries | its length (or EtherType `0x8870` above 1500) | GRE protocol type `0x00FE` (OSI, RFC 1701) |
| Destination | an IS-IS group MAC address | none: the tunnel has one far end |
| Padded Hello PDU | MTU − 3 | MTU |

The one thing that does need configuring is [`lsp-mtu`](#mtu-set-lsp-mtu).

## Configuration

The tunnel is a kernel device, made outside zebra-rs:

```
ip tunnel add gre1 mode gre local 10.0.98.1 remote 10.0.98.2 ttl 64
ip link set gre1 up
```

IS-IS is enabled on it like on any interface:

```yaml
interface:
- if-name: lo
  ipv4:
    address: 10.0.97.1/32
- if-name: gre1
  ipv4:
    address: 10.0.99.1/30
router:
  isis:
    net: 49.0097.0000.0000.0001.00
    hostname: r1
    is-type: level-2-only
    lsp-mtu: 1400
    interface:
    - if-name: lo
      ipv4:
        enabled: true
    - if-name: gre1
      ipv4:
        enabled: true
```

There is no `network-type` line. The kernel flags a tunnel POINTOPOINT,
and a link so flagged is a point-to-point circuit unless
`network-type` says otherwise: it sends and expects point-to-point
Hellos, runs the three-way handshake (RFC 5303), and holds no DIS
election. `network-type point-to-point` may be written all the same, and
means the same.

## MTU: set `lsp-mtu`

A tunnel's MTU is what is left of the underlying link's after the
tunnel's own headers:

| Tunnel | MTU over a 1500-octet link |
|---|---|
| `gre` | 1476 |
| `gre` with a key, or with a checksum | 1472 |
| `gre` with a key and a checksum | 1468 |
| `ip6gre` | 1448 |

The default [`lsp-mtu`](ch-07-05-isis-lsp-mtu.md) is 1497, the largest
PDU a 1500-octet Ethernet carries behind its LLC header. That is more
than any of these, and a router does not flood LSPs out of an interface
whose MTU is below its `lsp-mtu`: the adjacency comes Up and no route is
learned across it. `show isis interface detail` says so:

```
  LSP MTU: 1497 (exceeds interface MTU 1476 - LSPs dropped on send)
```

Set `lsp-mtu` at or below the MTU of the smallest tunnel, on every
router of the level: an LSP is flooded as its originator built it, so
one router's large LSP has to fit every link it crosses. FRR has the
same rule, and enforces it by leaving the circuit down (`Interface MTU
1476 on gre1 is too low to support area lsp mtu 1497!`).

Hellos need no setting. They are [padded](ch-07-10-isis-hello-padding.md)
to the tunnel's MTU, and with no LLC header to leave room for, the
padded Hello PDU is as long as the MTU: 1476 octets on a `gre` tunnel.

## Verifying

```
r1> show isis interface detail
...
Interface: gre1, State: Up, Active, Circuit Id: 0x01
  Type: p2p, Level: L2, SNPA: 00:00:00:00:00:00, MTU: 1476
  LSP MTU: 1400
  Level-2 Information:
    Metric: 10, Active neighbors: 1
    Hello interval: 3, Holddown count: 10, Padding: yes
    CSNP interval: 10, PSNP interval: 2
    LAN priority: 64, DIS status: N/A
    Adjacency: Up 0000.0000.0002.00
```

`Type: p2p` is the circuit type taken from the device. A tunnel has no
Ethernet address, so the SNPA is all zeros, here and in
`show isis neighbor`.

## With FRR

FRR treats a tunnel the same way, so its side needs no more than IS-IS
on the interface and the same `lsp-mtu`:

```
interface gre1
 ip router isis 1
 ipv6 router isis 1
!
router isis 1
 net 49.0097.0000.0000.0002.00
 is-type level-2-only
 lsp-mtu 1400
```

zebra-rs (`r1`) and FRR 10.3 (`frr2`) over a `gre` tunnel:

```
r1> show isis neighbor
System Id           Interface   L  State         Holdtime SNPA
frr2                gre1        2  Up            28       0000.0000.0000

r1> show ip route
...
L2 *> 10.0.97.2/32 [115/20] via 10.0.99.2, gre1, 00:00:44
```

```
frr2# show isis neighbor
Area 1:
 System Id           Interface   L  State         Holdtime SNPA
 r1                  gre1        2  Up            28       2020.2020.2020

frr2# show ip route isis
I>* 10.0.97.1/32 [115/20] via 10.0.99.1, gre1, weight 1, 00:00:24
```

FRR 10.3 does not run IS-IS over an `ip6gre` tunnel: the kernel refuses
its sends there (`IS-IS pfpacket: could not transmit packet on gre1:
Invalid argument` in its log), so it hears zebra-rs and is not heard.
zebra-rs does run over one, to another zebra-rs.

## Upgrading

Releases up to v26.12.2 did not run IS-IS over a tunnel as described
here:

- with no `network-type` on the tunnel no adjacency formed at all;
- with `network-type point-to-point` two zebra-rs routers did form one,
  using Ethernet's framing inside the tunnel, which no other
  implementation reads;
- over `ip6gre` nothing was sent.

A router on such a release does not read what a later one sends on a
tunnel, so an adjacency over GRE between the two stays down until both
are upgraded. Links other than tunnels are not affected.

## BDD coverage

- `isis_gre_tunnel` — three routers over a `gre` and an `ip6gre` tunnel
  with no `network-type`; a script reads the frames by FRR's rule
  (protocol type `0x00FE`, the PDU first, a Hello as long as the MTU).
- `isis_gre_bare_pdu` — what a router that runs IS-IS over GRE sends is
  read, and a frame too short to be a PDU is refused without harm.

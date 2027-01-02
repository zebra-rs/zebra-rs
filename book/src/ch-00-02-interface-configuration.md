# Interface Configuration

Interface attributes that are independent of any routing protocol live
under the top-level `interface` list, keyed by the kernel interface
name:

```
interface enp0s6 {
  mtu 1400;
  ipv4 {
    address 10.0.0.1/24;
  }
}
```

| YANG leaf | Type | Notes |
|---|---|---|
| `/interface/<name>/if-name` | `string` | List key — the kernel interface name. |
| `/interface/<name>/mtu` | `uint32` (68..65535) | Maximum transmission unit in bytes. See below. |
| `/interface/<name>/vrf` | leafref `/vrf/name` | Enslave the interface to a VRF master device. |
| `/interface/<name>/bridge` | leafref `/bridge/name` | Enslave the interface to a bridge master device. See below. |
| `/interface/<name>/ipv4/address` | list keyed by `inet:ipv4-prefix`, or `dhcp` | IPv4 address(es) with prefix length — one per command, repeatable. See [Multiple IPv4 Addresses](ch-00-09-multi-address.md). `dhcp` leases one instead, and excludes static addresses on the interface: see [DHCP Client](ch-00-10-dhcp-client.md). |
| `/interface/<name>/ipv4/dhcp-options/…` | container | Options of the DHCP client `address dhcp` starts: the identity it presents, the distance of its routes, `no-default-route`, `no-name-server`. See [DHCP Client](ch-00-10-dhcp-client.md#options). |
| `/interface/<name>/ipv6/address` | list keyed by `inet:ipv6-prefix`, or `autoconf`, or `dhcpv6` | IPv6 address(es) with prefix length — one per command, repeatable. `autoconf` takes the default route, on-link prefixes and SLAAC addresses from Router Advertisements; `dhcpv6` leases an address from a DHCPv6 server. Both may stand beside configured addresses and beside each other: see [DHCP Client](ch-00-10-dhcp-client.md#ipv6-router-advertisements-and-slaac). |
| `/interface/<name>/ipv6/ra-options/…` | container | Options for what Router Advertisements give the interface: the distance of the routes, `no-default-route`, `no-name-server`. See [DHCP Client](ch-00-10-dhcp-client.md#ipv6-router-advertisements-and-slaac). |
| `/interface/<name>/ipv6/dhcpv6-options/…` | container | Options of the DHCPv6 client, and `pd <id>` to have a prefix delegated and number other interfaces from it. See [DHCP Client](ch-00-10-dhcp-client.md#ipv6-dhcpv6). |
| `/interface/<name>/ipv6/router-advertisements/send-advertisements` | `boolean` | Send Router Advertisements on the interface, naming its prefixes for the hosts on it. See [Router Advertisements](#router-advertisements). |

The list entry itself is not a separate "create interface" operation —
it just attaches configuration to a kernel device that already exists
(or appears later). zebra-rs does not create physical or virtual links
from this block; devices it does own come from their dedicated top-level
lists ([`bridge`](ch-00-04-bridge-configuration.md),
[`vxlan`](ch-00-03-vxlan-configuration.md),
[`vlan`](ch-00-08-vlan-configuration.md), `vrf`).

## Interfaces are brought up

zebra-rs brings up every interface the kernel announces down: those
that are there when it starts, and each one that appears later. An
interface the kernel refuses to bring up is left as it is, and the
kernel's answer decides what is logged.

A refusal that says something about the interface is a warning that
names it:

```
WARN zebra-rs/src/rib/route.rs: rib: failed to bring gm up: Cannot assign requested address (os error 99)
```

`gm` here is a GRE tunnel to a multicast group. The kernel does not open
one while there is no route to the group.

Two refusals are expected, and are debug lines:

- **The interface has no hardware address.** `gretap0` and `erspan0` are
  the usual ones. The `ip_gre` kernel module creates them in every
  network namespace once it is loaded, with an address of all zeros, and
  the kernel opens no Ethernet device without a valid address.
- **The interface is gone**: deleted, or moved to another network
  namespace, right after the kernel announced it.

```
DEBUG zebra-rs/src/rib/route.rs: rib: gretap0 has no hardware address, not brought up
```

Releases up to v26.12.2 logged every refusal as one line at info,
without the name of the interface:
`link_set_up error: Cannot assign requested address (os error 99)`. On a
host with the `ip_gre` module loaded that line was written twice at every
start.

## Addresses from DHCP and Router Advertisements

An interface can take its addresses from the network instead of from
the configuration. zebra-rs has its own DHCPv4 client, DHCPv6 client
and Router Advertisement host for that. They are part of every
zebra-rs: no `--feature` flag turns them on, and no other DHCP client
(dhclient, dhcpcd, systemd-networkd, NetworkManager) should manage the
same interface.

```
interface wan0 {
  ipv4 {
    address dhcp;
  }
  ipv6 {
    address autoconf;
    address dhcpv6;
  }
}
```

| Configuration | What the interface gets |
|---|---|
| `ipv4 address dhcp` | A leased IPv4 address, a default route, and the classless routes the lease names. It is the interface's only IPv4 address entry: a commit with a static address beside it is refused. |
| `ipv6 address autoconf` | A default route and on-link prefixes from Router Advertisements, and a SLAAC address in each /64 advertised for it. |
| `ipv6 address dhcpv6` | A leased IPv6 address, as a /128. The default route and the on-link prefixes come from Router Advertisements, as with `autoconf`, without a SLAAC address. |
| `ipv6 dhcpv6-options pd <id>` | A delegated prefix, to number the interfaces behind the router from. |

- **Name servers come with the address.** The name servers and search
  domains a lease or a Router Advertisement names become the router's
  own, with nothing more configured: zebra-rs hands them to
  systemd-resolved. `no-name-server` under `dhcp-options`,
  `dhcpv6-options` or `ra-options` keeps them back. See
  [Name servers](ch-00-10-dhcp-client.md#name-servers).
- **The routes are ordinary routes**, at administrative distance 210 by
  default, so a default route from a routing protocol or a static one
  wins over a leased one.
- **`show interface` says where an address is from**: `dhcp`, `slaac`,
  `dhcpv6`, or `dhcpv6-pd` for one from a delegated prefix, with the
  lifetimes it has left.

The [DHCP Client](ch-00-10-dhcp-client.md) chapter has the options, the
show commands and what each client does.

## Bridge and VRF enslavement

The `bridge` and `vrf` leaves enslave the interface to a master device —
the equivalent of `ip link set <name> master <master>`:

```
interface enp0s6 {
  bridge br0;     # make enp0s6 a port of the Linux bridge br0
}
interface enp0s7 {
  vrf CUST-A;     # move enp0s7 into the VRF CUST-A
}
```

Both write the kernel `IFLA_MASTER`, so they are mutually exclusive — an
interface has exactly one master. `bridge` is a leafref to
`/bridge/name` and `vrf` a leafref to `/vrf/name`; the referenced device
is the one zebra-rs creates from its own
[`bridge`](ch-00-04-bridge-configuration.md) / `vrf` block.

The bind is **staged**, the same way the configured MTU is: it is held
as durable desired-state and applied once *both* the interface and the
master device exist in the kernel, so the order of configuration and
device creation is irrelevant. If the bridge is configured after the
interface, the enslavement fires when the bridge appears; if the bridge
is later deleted, the kernel releases the port and zebra-rs re-applies
the bind automatically when the bridge is re-created.

A `vrf` binding takes effect when its commit ends, after the VRFs that
commit creates and deletes. A VRF deleted together with its interfaces'
bindings is therefore still whole when its deletion begins: zebra-rs
first closes what it holds open in the VRF (the sessions of the VRF's
[BGP instance](ch-02-36-bgp-l3vpn-pe-ce.md#when-the-vrf-is-deleted), the
session to an [RPKI cache](ch-02-51-bgp-rpki.md#a-cache-in-a-vrf)
there), so that the other end sees it closed, then deletes the VRF, and
the kernel releases its interfaces.

Remove the binding with the master name as the argument:

```
no interface enp0s6 bridge br0
```

### What a VRF's table ends in

A VRF is its own routing table, and zebra-rs closes it at the bottom:
the IPv4 and the IPv6 table of every VRF end in

```
unreachable default metric 4278198272
```

(`ip route show vrf CUST-A`, `ip -6 route show vrf CUST-A`). Without it
the kernel, which finds a VRF's table by a routing rule, goes on to the
next rule when the table has no route for a destination, and that is the
main table: a packet of the VRF would be forwarded by the global table,
and a BGP or RTR session bound to the VRF would be attempted through it.
With it the sender is told the destination is unreachable. The metric is
the highest a route is given, so every route of the VRF is taken first,
a default route of its own included. The route is the kernel's only:
`show ip route vrf` does not list it. zebra-rs removes it when it
deletes the VRF.

A destination of the global table that hosts of a VRF are to reach needs
a route in the VRF.

#### The SIDs a VRF sends to

A packet that an SRv6 route of the VRF encapsulates is looked up again
by its outer destination, the first SID, and that lookup starts in the
VRF's IPv6 table too. The way to the SID is in the global table. For
each SID the routes of the VRF send to, zebra-rs therefore adds

```
throw fcbb:bbbb:2:40:: proto zebra metric 1
```

which tells the kernel to go on to the global table for that one
address. The route is added before the first route that needs it and
removed after the last. It is the kernel's only as well.

The way to a SID can lead to another SID, and the lookup by that one
starts in the VRF's table again. A VRF with SRv6 routes therefore has a
throw route as well for

- each SID the SRv6 routes of the global table send to, such as a TI-LFA
  repair or a Mirror SID;
- each segment behind a Binding SID of this router;
- every segment of a list, not only the first: a SID of this router in
  the list goes on to the next segment.

A SID that is reached through the VRF itself, such as one of a customer's
router, has no throw route. If an imported route needs one for the same
SID, the SID is reached through the global table.

Two kinds of segment list do not forward the packets of a VRF: one that
goes through an End.X SID of this router, or that packs a uSID of this
router together with others. Leave this router's own SIDs out of these
lists.

Metric 1 in a VRF's IPv6 table is kept for these routes, and the metric
of the unreachable default, 4278198272, for that route. A route of the
VRF with such a metric, for example one a customer announces with that
MED, would replace them. It is installed in the kernel at 2, or just
below 4278198272. So is one with a higher metric than that, which would
otherwise never be used.

> **A host of the VRF can send to these SIDs itself**, since the throw
> route does not tell its packets from the encapsulated ones. RFC 8754
> (section 5.1) asks that a packet from outside the SR domain to a SID is
> dropped where it enters. zebra-rs does not do that: filter the
> locators' prefixes at the VRF's interfaces, for example
>
> ```
> nft add table inet edge
> nft 'add chain inet edge in { type filter hook prerouting priority -300; }'
> nft 'add rule inet edge in iifname "enp0s7" ip6 daddr fcbb:bbbb::/32 drop'
> ```
>
> The encapsulated packets do not pass this hook again and are not
> affected.

## MTU

The `mtu` leaf sets the interface MTU on the kernel. zebra-rs issues a
netlink `RTM_NEWLINK` (`IFLA_MTU`) — the equivalent of
`ip link set <name> mtu <n>`.

```
interface enp0s6 {
  mtu 1400;
}
```

### Default and range

When `mtu` is unset, the interface keeps whatever MTU the kernel
assigned it — typically **65536** for loopback devices and **1500**
for everything else.

The YANG schema constrains the configurable value to **68..65535**,
which is the IPv4 lower bound (RFC 791) up to the 16-bit ceiling.
The IPv6 minimum link MTU is **1280** (RFC 8200 §5): zebra-rs does not
reject sub-1280 values up front, because whether they are legal depends
on the interface's runtime state. Instead, the kernel is the authority
— see *Apply failures* below.

### Deleting the configuration

Deleting the leaf restores the MTU the interface had **before** it was
first configured (the value zebra-rs observed when it first learned the
interface), not a hard-coded default:

```
no interface enp0s6 mtu
```

If, for example, the kernel reported 1500 when the daemon started and
the operator configured 9000, then `no interface enp0s6 mtu` returns
the interface to 1500.

### Apply failures

A value the kernel refuses — most commonly an MTU below the IPv6
minimum of 1280 on an interface that has IPv6 enabled — is reported by
`show interface`. The live MTU line continues to show the value the
kernel actually has; a second line records the rejected attempt:

```
Interface: enp0s6
  Hardware is Ethernet 52:54:00:11:22:33
  index 2 metric 1 mtu 1500
  MTU set to 1000 is failed due to Invalid argument (os error 22)
  Link is Up
  ...
```

The failure note clears automatically the next time a set on that
interface succeeds.

### Configuring before the interface exists

The configured MTU is durable desired-state: it is kept even if the
named interface is absent, and re-applied automatically when a matching
interface appears (or re-appears after being removed and recreated).
This makes the order of `interface` configuration and device creation
irrelevant.

## Protocol synchronisation

Several protocols use the interface MTU when building packets, so a
change must reach them rather than being a kernel-only setting:

- **OSPF** stamps the Database Description packet's `Interface MTU`
  field with it (RFC 2328 §10.6); a mismatch with a neighbour stalls
  the adjacency in `ExStart` unless `mtu-ignore` is set.
- **IS-IS** pads Hello PDUs up to the MTU (RFC 1195 §8) and sizes LSP
  fragmentation against it.

When the MTU of a known interface changes — whether through this
configuration or an external `ip link set` — the RIB fans the new value
out to every protocol that has the interface. They update their cached
value in place, leaving adjacencies and state machines untouched, so
the change is non-disruptive. Each protocol's interface view reflects
the same value:

```
# show interface          → live kernel MTU
# show ospf interface  → "ifindex 2, MTU 1400 bytes, BW 0 Mbit ..."
# show isis interface detail → "Type: ..., SNPA: ..., MTU: 1400"
```

If these ever disagree it indicates the notification path was missed —
they are sourced from one RIB-driven update, not independent reads.

## Router Advertisements

`ipv6 router-advertisements send-advertisements true` makes the
interface an advertising one (RFC 4861): zebra-rs sends Router
Advertisements on it, every 200 to 600 seconds and in answer to a
Router Solicitation, with a router lifetime of 1800 seconds. Hosts on
the link take the router for their default.

```
interface lan0 {
  ipv6 {
    address 2001:db8:aa::1/64;
    router-advertisements {
      send-advertisements true;
    }
  }
}
```

The advertisements name the interface's prefixes, so that the hosts
form their own addresses (SLAAC): the /64 of each global address of the
interface. Nothing more is configured for it.

- **Which prefixes.** An address the configuration gives the interface,
  and one it has from a delegated prefix
  ([DHCP Client](ch-00-10-dhcp-client.md#numbering-the-interfaces-behind-the-router)).
  Only a /64 is named, since that is what a host forms an address from.
  An interface with link-local addresses alone, as BGP unnumbered uses
  it, names none.
- **Lifetimes.** The prefix of a configured address is advertised as
  valid for 30 days and preferred for 7. The prefix of an address that
  has lifetimes, a delegated one's, is advertised with what is left of
  them, so that no host keeps it longer than the router does.
- **Changes are told at once.** A prefix that comes or goes is
  advertised within half a second and twice more in the next half
  minute; a lease that is renewed, once.
- **A prefix that goes is taken out of use.** When its address is
  deleted, or the delegated prefix is replaced or given back, the
  prefix is advertised with both lifetimes 0 (RFC 9096). A host that
  hears it starts no new connection from its address in the prefix,
  no longer takes the prefix for on-link, and keeps the address for
  two hours at most. The prefix is named that way until the longest
  valid lifetime it was advertised with is over, so that a host that
  was away hears it too.

`show ipv6 nd interface` lists the prefixes with the lifetimes they
have at the moment ([below](#show-ipv6-nd-interface-ifname)).

## Show commands

### `show interface [brief | <name>]`

`show interface` lists every interface in detail, `show interface <name>`
one. Each block holds:

- **`Hardware is`:** the link type, and an Ethernet interface's MAC
  address.
- **`index`, `metric` and `mtu`**, and the MTU apply error, if the last
  configured MTU failed (see [Apply failures](#apply-failures)).
- **`VLAN id <id> parent <name> (index <n>)`** for an 802.1Q
  sub-interface, whether created from the
  [`vlan`](ch-00-08-vlan-configuration.md) list or found in the kernel.
- **`Link is Up` or `Down`**, then the kernel's interface flags.
- **`VRF Binding`:** `vrf <name>`, or `Not bound`.
- **`Label switching`:** whether zebra-rs turned MPLS input on for the
  interface (`net.mpls.conf.<name>.input`). It stays `disabled` when the
  kernel has no MPLS support.
- **The addresses:** `inet` and `inet6`, each with `secondary`, a
  non-global scope, abnormal address state and finite lifetimes when
  they apply (see
  [Multiple IPv4 Addresses and the Secondary Flag](ch-00-09-multi-address.md)).
  An address that is leased or learned names where it is from:
  `dhcp`, `slaac`, `dhcpv6` or `dhcpv6-pd` (see
  [DHCP Client](ch-00-10-dhcp-client.md)).
- **The kernel's counters** for the interface.

```
r1> show interface r1-r2
Interface: r1-r2
  Hardware is Ethernet c2:19:e4:c5:6c:97
  index 2 metric 1 mtu 1500
  Link is Up
  Up | Broadcast | Running | Multicast | LowerUp
  VRF Binding: Not bound
  Label switching is enabled
  inet 192.168.12.1/24
  inet6 fe80::c019:e4ff:fec5:6c97/64 scope link
  inet6 2001:db8:12::1/64
    input packets 174, bytes 21040, dropped 0, multicast packets 0
    input errors 0, frame 0, fifo 0, compressed 0
    output packets 188, bytes 22428, dropped 0
    output errors 0, carrier 0, fifo 0, compressed 0
    collisions 0

r1> show interface r1-r2.100
Interface: r1-r2.100
  Hardware is Ethernet c2:19:e4:c5:6c:97
  index 8 metric 1 mtu 1500
  VLAN id 100 parent r1-r2 (index 2)
  Link is Up
  Up | Broadcast | Running | Multicast | LowerUp
  VRF Binding: Not bound
  Label switching is enabled
  inet 10.100.0.1/24
  inet6 fe80::c019:e4ff:fec5:6c97/64 scope link
    input packets 0, bytes 0, dropped 0, multicast packets 0
...
```

`show interface brief` gives one line per interface, with its status,
VRF and addresses:

```
r1> show interface brief
Interface        Status VRF            Addresses
---------        ------ ---            ---------
lo               Up     default        127.0.0.1/8
                                       10.0.0.1/32
                                       ::1/128
                                       2001:db8::1/128
r1-r2            Up     default        192.168.12.1/24
                                       fe80::c019:e4ff:fec5:6c97/64
                                       2001:db8:12::1/64
r1-r3            Up     default        192.168.13.1/24
                                       fe80::849b:87ff:fe25:d05e/64
                                       2001:db8:13::1/64
r1-v             Up     blue           192.168.120.1/24
                                       fe80::2021:ffff:fe1f:e931/64
d1               Up     default        172.16.1.1/24
                                       fe80::c8ff:4fff:fe07:2956/64
                                       2001:db8:f1::1/64
sr0              Up     default        fe80::d4fa:15ff:fe79:3fb3/64
blue             Up     default
r1-r2.100        Up     default        10.100.0.1/24
                                       fe80::c019:e4ff:fec5:6c97/64
```

JSON: a list of interface objects. The brief view carries `interface`,
`status`, `vrf` and `addresses`. The detailed view carries `interface`,
`hardware`, `index`, `metric`, `mtu`, `link_status`, `flags`,
`vrf_binding`, `label_switching`, `inet_addresses` and
`inet6_addresses`, each address with `address`, `scope` and (IPv4 only)
`secondary`. Optional fields appear only when they apply: `mac_address`,
`mtu_error`, an address's `flags`, `dynamic` (where a leased or learned
address is from), `valid_lft` and `preferred_lft`, and
a VLAN sub-interface's `vlan_id`, `parent` (the parent's name) and
`parent_index`. The counters are in the text view only.

### `show vrf`

Every VRF, with its kernel table ID, its Router ID (see
[Router ID Selection](ch-00-01-router-id.md#per-vrf-router-id)) and its
member interfaces:

```
r1> show vrf
 Name                      Table-ID  Router-ID        Members
 ----------------------  ----------  ---------------  --------------------------------
 blue                             1  192.168.120.1    r1-v
```

JSON: `{ "vrfs": [ { "name", "table_id", "router_id", "members" } ] }`,
where `router_id` is `null` for a VRF with no Router ID yet.

### `show ipv6 nd`

What the IPv6 Neighbor Discovery task sees on each interface, one line
per interface: whether it sends Router Advertisements, how many
neighbors it has heard from, and the ND packets received and sent:

```
r1> show ipv6 nd
Interface            RA   Neighbors   RX-total TX-total  Ifindex
r1-r2                on           1          7        3        2
r1-r3                off          1          3        0        3
```

JSON: a list of `{ name, ifindex, ra_enabled, neighbor_count, rx_total,
tx_total }`.

### `show ipv6 nd interface [<ifname>]`

One block per interface, or for `<ifname>` only:

- **The Router Advertisement scheduler**, when the interface sends RAs:
  the interval range, router lifetime, hop limit and M/O flags, the
  initial RAs still to send, when the next unsolicited one goes out,
  whether a solicited reply is pending, and when the last multicast RA
  went. Then the prefixes the advertisements name
  ([Router Advertisements](#router-advertisements)), each with the
  lifetimes it has now; one that went reads `(withdrawn, named for
  another …)`. Instead of a countdown, the next unsolicited RA reads
  `suspended (link down)` while the link is down, and `held (…)` while
  the interface has no link-local an RA can be sent from:
  `held (link-local not ready)` for the second or two DAD takes after
  `ip link set … up`, `held (no link-local)` when it has none at all,
  and `held (link-local failed DAD)` when another node on the link
  uses its address. The last does not clear by itself: change the
  address, and the daemon logs a warning when it happens. The initial
  RAs restart once a link-local is usable, and go out from the lowest
  usable one. A send that fails anyway is retried after half a second,
  doubling to 16 s while it keeps failing.
- **The daemon's counters**: Router and Neighbor Solicitations and
  Advertisements it received and RAs it sent, and the packets it dropped
  (hop limit not 255, malformed, or from a new source once the
  neighbor table is full).
- **The kernel's ICMPv6 counters** for the same four message types.
- **Each neighbor heard from**: how many of each message it sent, when
  it was first and last heard, and what its last RA carried.

```
r1> show ipv6 nd interface r1-r2
Interface r1-r2 (ifindex 2)
  Router advertisement: enabled
    interval 200-600s, lifetime 1800s, hop-limit 64, managed=0 other=0
    initial advertisements remaining 0, next unsolicited in 4m53s
    solicited reply pending: no, last multicast 1m52s ago
    Prefixes (2):
      2001:db8:12::/64 valid 720h, preferred 168h
      2001:db8:100:1::/64 valid 1h58m8s, preferred 58m8s
  Counters (daemon-observed)        Sent  Received
    Router solicitations               -         0
    Router advertisements              3         3
    Neighbor solicitations             -         2
    Neighbor advertisements            -         2
    dropped: hop-limit 0, malformed 0, untracked sources 0
  Counters (kernel)                 Sent  Received
    Router solicitations               0         0
    Router advertisements              3         3
    Neighbor solicitations             4         2
    Neighbor advertisements            2         2
  Neighbors (1):
    fe80::e0c6:66ff:fe83:4ae8 RA 3  RS 0  NS 2  NA 2   first 2m30s ago, last 1m52s ago
      last RA: lifetime 1800s hop-limit 64 M=0 O=0
```

JSON: a list of `{ name, ifindex, ra_enabled, ra_scheduler, counters,
kernel_counters, neighbors }`. `ra_scheduler` holds the scheduler
fields above (`min_interval_secs`, `max_interval_secs`,
`router_lifetime`, `cur_hop_limit`, `managed`, `other`,
`initial_remaining`, `suspended`, `waiting_for_link_local`,
`link_local_hold` (`missing`, `not_ready` or `dad_failed` while held,
otherwise `null`), `next_unsolicited_in_secs` (`null` while suspended
or held),
`solicited_pending`, `last_multicast_secs_ago`, and `prefixes`, a list
of `prefix`, `valid_secs`, `preferred_secs`, `withdrawn` and, on a
withdrawn one, `withdrawn_for_secs`); each neighbor has
`address`, `first_seen_secs`, `last_seen_secs`, its `rx_*` counts and
its `last_ra_*` values.

## Cross-reference — FRR / iproute2

| zebra-rs | FRR `interface` / iproute2 |
|---|---|
| `interface <n> mtu <v>` | `mtu <v>` (interface) / `ip link set <n> mtu <v>` |
| `no interface <n> mtu` | restore original — no direct FRR equivalent (FRR leaves the last value) |
| `interface <n> ipv4 address <p>` | `ip address <p>` (interface) |
| `interface <n> ipv4 address dhcp` | no FRR equivalent: an external client (dhclient, dhcpcd, systemd-networkd) |
| `interface <n> ipv6 address autoconf` | no FRR equivalent: the kernel's own (`accept_ra`, `autoconf` sysctls) |
| `interface <n> vrf <name>` | `ip link set <n> master <name>` (VRF master) |
| `interface <n> bridge <name>` | `ip link set <n> master <name>` (bridge master) |

Note the delete semantics differ: zebra-rs restores the
originally-observed MTU, whereas iproute2/FRR simply leave whatever was
last set in place.

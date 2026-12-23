# Route Redistribution

`redistribute <source>` originates routes BGP did not learn itself, per
address family. The routes come from the RIB of the default instance;
[a VRF has its own `redistribute`](ch-02-36-bgp-l3vpn-pe-ce.md).

```text
router bgp {
  afi-safi ipv4 {
    redistribute {
      connected { policy SELF-ONLY; }
      kernel    { policy KERNEL-OUT; metric 0; }
      dhcp      { policy DHCP-OUT; }
    }
  }
}
```

| Source | Routes | Code in `show ip route` |
|---|---|---|
| `connected` | the prefixes of the interfaces | `C` |
| `static` | `router static` | `S` |
| `kernel` | what other programs put in the main table | `K` |
| `dhcp` | what a DHCP lease gave | `D` |
| `isis` | IS-IS routes, optionally by `level` | `L1`, `L2` |
| `ospf` | OSPF routes, optionally by `match type` | `O`, `IA`, `E1`, ... |

The families are `ipv4`, `ipv6`, `label-v4` and `label-v6`. Only a route
the RIB has **selected** is originated, and it is withdrawn when it is no
longer selected. Loopback and link-local prefixes are never redistributed.

Every source takes the same two options:

- **`metric <n>`** is the MED of the routes. Without it, the MED is the
  route's metric in the RIB.
- **`policy <name>`** runs each route through a
  [policy](ch-05-00-policy.md) before it is originated. A route it denies is
  not originated; a route it permits takes the policy's `set` clauses. The
  policy sees the MED `metric` gave and may change it. A name that no policy
  has denies every route.

A change of the policy, its binding or the metric takes effect at once.

## Kernel routes

`redistribute kernel` announces routes added while the router runs by
something that is not a routing protocol: `ip route add`, a container
network plugin, keepalived. The route goes out when it appears in the main
table and is withdrawn when it is deleted.

A route with a device and no gateway, such as a container network's `ip
route add 10.244.0.12 dev lxc0`, is one of them. `redistribute connected`
takes only the subnets of the router's own interfaces.

A route goes with its interface. When the interface is set down or deleted,
or loses its last IPv4 address, Linux drops the routes through it, and they
are withdrawn. They are announced again once the program that added them adds
them again. When only the carrier is gone Linux keeps the routes, and they
stay announced. A multipath route stays while one of its interfaces is up,
but goes when any of them is deleted.

A route through a next-hop object (`ip route add ... nhid`) goes with the
object: when it is deleted, or its interface is set down or loses its
carrier. One through a group of them goes with the last member.

Some routes in the kernel are not kernel routes in this sense:

- **zebra-rs's own routes.** It recognizes them, also those it left behind
  when it restarted.
- **`proto bgp` routes**, whoever installed them. They are another BGP
  daemon's, or were left by an earlier run. Announced from here they would
  look like this router's own prefixes, and stay announced after their real
  origin has withdrawn them. They are still in the RIB, shown as `K`, and
  resolve next hops.
- **DHCP routes** (`proto dhcp`), shown as `D`. They have
  [a source of their own](#dhcp-routes). FRR counts them as kernel routes.
- **`proto kernel` routes**, which the kernel adds with an interface's
  address. They are the connected routes, shown as `C`.

A default route is announced like any other. This policy keeps it in, and
lets out the prefixes of one pool:

```yaml
prefix-set:
- name: POD-POOL
  prefixes:
  - prefix: 10.244.0.0/16
    le: 32
policy:
- name: KERNEL-OUT
  entry:
  - number: 10
    action: permit
    match:
      prefix-set: POD-POOL
router:
  bgp:
    afi-safi:
    - name: ipv4
      redistribute:
        kernel:
          policy: KERNEL-OUT
```

A route no entry matches is denied.

## DHCP routes

`redistribute dhcp` announces the routes a DHCP lease gave: those of
[zebra-rs's own client](ch-00-10-dhcp-client.md), and those another
program's client, such as systemd-networkd, installed. They are

- the default route,
- the classless static routes of a DHCPv4 lease (option 121),
- a delegated IPv6 prefix. It is announced whole, once, however many LANs
  are numbered from it.

They are withdrawn when the lease ends. The interface's own prefix is not
one of them; that is `connected`.

A leased default route is announced too, if it is the selected one. To
announce a delegated prefix and keep the default in:

```yaml
prefix-set:
- name: DEFAULTS
  prefixes:
  - prefix: ::/0
    le: 0
policy:
- name: DHCP-OUT
  entry:
  - number: 10
    action: deny
    match:
      prefix-set: DEFAULTS
  - number: 20
    action: permit
router:
  bgp:
    afi-safi:
    - name: ipv6
      redistribute:
        dhcp:
          policy: DHCP-OUT
```

`le: 0` matters. Without it the entry matches every longer prefix as well,
which for `::/0` is every route.

The metric of a DHCP route depends on who installed it: 0 for zebra-rs's
client, the kernel's for another (often 100 or 1024). Set `metric` for a
MED that does not depend on that.

A VRF has the source too, without `policy`: a default route leased in the
VRF goes to every PE that imports the VRF's route target.

To see what is announced:

```text
show ip route          the source: K or D, selected (>)
show bgp               the originated route
```

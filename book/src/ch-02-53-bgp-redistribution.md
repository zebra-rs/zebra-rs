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
    }
  }
}
```

| Source | Routes | Code in `show ip route` |
|---|---|---|
| `connected` | the prefixes of the interfaces | `C` |
| `static` | `router static` | `S` |
| `kernel` | what other programs put in the main table | `K` |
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

Some routes in the kernel are not kernel routes in this sense:

- **zebra-rs's own routes.** It recognizes them, also those it left behind
  when it restarted.
- **`proto bgp` routes**, whoever installed them. They are another BGP
  daemon's, or were left by an earlier run. Announced from here they would
  look like this router's own prefixes, and stay announced after their real
  origin has withdrawn them. They are still in the RIB, shown as `K`, and
  resolve next hops.
- **DHCP routes** (`proto dhcp`), shown as `D`. FRR counts them as kernel
  routes; zebra-rs does not.
- **IPv4 routes with a device and no gateway**, such as `ip route add
  10.244.0.12 dev lxc0`. They are shown as `C`, and `redistribute connected`
  announces them. An IPv6 route of that form is a kernel route.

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

To see what is announced:

```text
show ip route          the source: K, selected (>)
show bgp               the originated route
```

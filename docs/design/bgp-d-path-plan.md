# D-PATH: loop prevention between EVPN and IPVPN domains (RFC 10039)

Status: implemented, in the three steps of section 7. It follows the gateway
PE of discussion #2976 (`gateway-pe`), which prevented loops with a Site of
Origin and policies before.

## 1. What it is for

Two gateways, GW1 and GW2, join the same fabric and the same core. GW1 takes
a fabric route to the core, GW2 gets it from there and could send it back
into the fabric as a route of its own.

The gateways mark what they send with a Site of Origin now, and refuse what
has it. That works, with two limits:

- It is policy, written by hand per fabric. A mistake is a loop.
- The refused route is not in the VRF. In the example of the manual that is
  the export only, but a deployment that refuses on import (open-dci does)
  has no path through the other gateway when its own fabric link fails.

D-PATH is a path attribute that lists the domains a route has crossed. A
gateway recognises its own domain in it, keeps the route as a backup, and
does not re-export it. The shortest list wins in best path, so a direct route
is preferred to one that went around.

## 2. What the RFC asks

| Section | Rule |
|---|---|
| 4 | Type 36, optional transitive. Segments of `<count, count x 7 octets>`; a domain is `<4-octet global : 2-octet local : 1-octet SAFI type>` |
| 4 | Off by default, enabled by configuration |
| 4.1, 8.2 | On re-export, prepend the domain the route was **received from**, with its SAFI (70 or 128); open a new segment at 255 domains |
| 4.3 | A local route may carry `<local domain : 0>`; recommended |
| 4.4, 8.1 | A route with a DOMAIN-ID of this VRF is looped: not re-exported to any domain, installed only if it is the best path. The SAFI type does not matter |
| 4.7 | Malformed: treat-as-withdraw. A second instance: discard it. On any AFI/SAFI other than 128 and EVPN: treat-as-withdraw |
| 4 | MUST NOT be sent with other than IPVPN and EVPN routes |
| 6.1 | In an IP-VRF, right after LOCAL_PREF: the shortest D-PATH wins, none counts as 0. Not for routes that are not imported into a VRF |

## 3. Where zebra-rs stood

- Type 36 was not known. It was kept as an unknown optional transitive
  attribute and passed on.
- For a router that only relays VPN and EVPN routes that was right.
- For a PE it was not. The attribute stayed on the route in the VRF, so an
  IPv4 CE was sent it, and a receiver that follows RFC 10039 treats that
  UPDATE as a withdrawal. PR 1 fixes this and needs no configuration.
- A gateway re-exported it without its own domain, until PR 3.
- FRR 10.4.1 has no trace of D-PATH in its `bgpd`. It can relay the attribute
  but not act on it. There is no other implementation to test with here: the
  wire format is tested against the RFC's own examples.

## 4. Configuration

```
set router bgp vrf red gateway-pe true
set router bgp vrf red domain-id evpn 6500:1
set router bgp vrf red domain-id vpn 6500:2
set router bgp vrf red domain-id local 6500:100
```

- `evpn` and `vpn` name the two domains of the VRF. **Both together turn
  D-PATH on**; there is no other switch. One alone, or two that are equal, is
  logged as a warning and D-PATH stays off. It stays off without
  `gateway-pe` too.
- All gateways of a domain use the same value for it.
- `local` is optional: the VRF's own routes are then sent with
  `<local:0>`. Gateways that announce the same routes of their own, such as
  the aggregate of a pair, share it.
- `<global>:<local>`, 0-4294967295 and 0-65535. No dotted form at first.
- A change reaches the routes held, as a change of a policy does. It does not
  start the VRF again and resets no session.

It is per VRF because the RFC's loop check is (section 4.5 allows both). A
default for the instance can be added later without a change to this.

## 5. Behaviour

**Export.** A route the VRF re-exports gets the domain it came from prepended,
before the export policy runs. The other attributes stay as they are now.

**Loop.** A path is looped if its D-PATH has any of the VRF's `evpn`, `vpn`
or `local` values. It is imported as usual. If it is the best path, the VRF
installs it and exports its own best path for the prefix instead, or
withdraws: what an ordinary VRF does with an imported route today.

**Best path.** A new step in the VRF tables, between LOCAL_PREF and "locally
originated": fewer domains win. It applies on every PE, configured or not,
and changes nothing for routes without D-PATH. A CE's route has none and
counts as 0, so that the order stays the same whichever paths are compared
first. Multipath needs the same length too. The global VPN and EVPN tables do
not have the step.

**Sending.** Only to VPNv4, VPNv6 and EVPN neighbors. Removed for a CE.

**Show.** `D-PATH: 6500:2:IPVPN 6500:1:EVPN` in the detail of a path and in
the JSON (`d_path`), `looped` on a path of the VRF, and `D-PATH length` as the reason a
path was selected.

## 6. Decisions

Confirmed 2026-12-31.

1. **Both DOMAIN-IDs turn it on**, without a separate `enabled`.
2. **Per VRF first**, no default for the instance.
3. **A CE's route counts as length 0** in the new step. The RFC does not say
   how to compare it with an imported route. It means that an imported route
   with D-PATH loses to a CE's route whatever the AS_PATH lengths, at equal
   LOCAL_PREF.
4. **`local` is part of the loop check**, as the RFC's "any local DOMAIN-ID"
   reads. A gateway then does not re-export the partner's copy of a route
   both originate.

## 7. Steps

One PR each.

1. **The attribute.** Codec, error handling, relay, removal for a CE, show.
   Adds `rfc/bgp/rfc10039.txt`.
2. **Best path.** The step, multipath, the reason.
3. **The gateway.** `domain-id`, prepend, loop check, `looped`, manual.
   BDD: two gateways between one fabric and one core, without any Site of
   Origin. No route goes back; a gateway that loses the fabric reaches it
   through the other; a third domain gets a list of two.

## 8. Using it with the lab of #2976

A pair must run D-PATH on both gateways. While one of them is FRR, or has it
not configured, the Site of Origin policies stay: they do not conflict.
Turning it on is therefore: configure it on every gateway, check `looped` in
`show bgp vrf`, then remove the policies.

## 9. Left out

- `inter-as-hybrid` together with D-PATH: the VRF then has two VPN domains
  and one `vpn` value. Such a VRF re-exports as it does now.
- More than two domains per VRF, aggregation (section 5.3), route leaking
  between VRFs (section 4.6), and matching D-PATH in a policy.
- BMP: the Loc-RIB of a VRF is reported with the D-PATH the routes have
  there, as IPv4 and IPv6 unicast routes.
- EVPN before VPN when all else ties (section 6.1, rule 4). It holds for two
  imports with one route distinguisher. With two, the one whose route
  distinguisher the VRF saw first wins.
- The MAC/IP before IP Prefix rule (section 6.1, rule 3). To be looked at
  separately.

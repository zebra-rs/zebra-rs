# BGP Session Authentication

BGP sessions ride directly on TCP, so authenticating a session means
authenticating each TCP segment. Two mechanisms are in widespread
operational use: **TCP MD5 Signature** (RFC 2385) and **TCP
Authentication Option / TCP-AO** (RFC 5925, RFC 5926). zebra-rs
supports both on Linux.

## RFC 2385 — TCP MD5 Signature Option

A TCP option (kind 19, length 18) carries a 16-byte MD5 digest
computed over the TCP pseudo-header, the TCP header (with checksum
and digest-option zeroed), the segment data, and a shared secret.

- One key per peer.
- No in-band key rotation — changing the key requires tearing the
  session down.
- Obsoleted as "historic" by RFC 5925, but still the most widely
  deployed BGP authentication mechanism in practice.

The kernel verifies the digest during the three-way handshake. A
mismatched password causes the SYN to be **silently dropped** by the
receiver — the receive side logs nothing at the BGP layer, and the
connect side eventually reports a TCP timeout. This is the canonical
"BGP stays in Active/Idle with no reason given" symptom of an
asymmetric password configuration.

## RFC 5925 / RFC 5926 — TCP Authentication Option (TCP-AO)

Replacement for MD5. Uses TCP option kind 29 carrying a KeyID,
RNextKeyID, and a truncated MAC (96 bits by default).

- **Master Key Tuples (MKTs)** bind a SendID, RecvID, traffic keys,
  and a MAC algorithm to a connection. Multiple MKTs per connection
  enable seamless in-band key rollover via the RNextKeyID field.
- RFC 5926 mandates **HMAC-SHA-1-96** and **AES-128-CMAC-96**.
- Traffic keys are derived via a KDF from the master key and
  connection identifiers (the ISN pair), so MACs are not vulnerable
  to the same replay and cross-connection attacks as MD5.

## Option coverage — including or excluding TCP options in the MAC

TCP-AO offers a per-key flag controlling whether TCP options other
than TCP-AO itself are covered by the MAC computation. The pseudo-
header, fixed TCP header (with checksum zeroed), and segment data
are always covered.

| Mode | Other TCP options in MAC | Header range covered |
|------|--------------------------|----------------------|
| **Include** (default) | Included | Full TCP header — MSS, timestamps, SACK, WScale, etc. |
| **Exclude** | Excluded (zeroed in MAC input) | Fixed 20-byte TCP header only |

### Why exclude exists — middleboxes

Some middleboxes rewrite TCP options in flight: NAT, MSS clamping
(common at PPPoE / IPsec edges), option-stripping firewalls,
timestamp rewriters. With the MAC covering those options, any
in-flight modification breaks the MAC and kills the session.
Excluding options lets the session survive, at the cost of MAC
coverage over the option fields. The fixed header and payload remain
covered, so replay protection and spoofing resistance are preserved.

RFC 5925 §5.1 warns that excluding options weakens the
authentication binding and should only be used when operationally
necessary.

### Polarity — name inversion across vendors

Different layers use opposite polarities for the same flag:

| Layer | Setting | True / enabled means |
|-------|---------|----------------------|
| Linux kernel | `TCP_AO_KEYF_EXCLUDE_OPT` | exclude options |
| Cisco CLI | `include-tcp-options disable` | exclude options |
| Cisco CLI | `include-tcp-options enable` | include options (default) |
| zebra-rs | `include-tcp-options: true` | include options (default) |

zebra-rs follows the Cisco convention: a positive `include-tcp-options`
leaf, default `true`. Both endpoints of a session must agree per MKT;
a mismatch produces silent segment drops.

### Operational guidance

- **Default (include)** for iBGP and direct-link eBGP — highest
  security.
- **Exclude** for eBGP across middleboxes that touch TCP options,
  only when include-mode fails to establish and exclude-mode works.

## Kernel availability

| Mechanism | Linux kernel | Notes |
|-----------|--------------|-------|
| TCP MD5 (`TCP_MD5SIG`, `TCP_MD5SIG_EXT`) | Available for many years; stable | Maximum key length 80 bytes (`TCP_MD5SIG_MAXKEYLEN`) |
| TCP-AO (`TCP_AO_ADD_KEY`, `TCP_AO_DEL_KEY`, …) | **Linux 6.7+** | Absence is detected at runtime; configuring AO on an older kernel logs a configuration error |
| macOS / BSD / Windows | Not supported | Configuring MD5 or AO logs a warning and leaves the socket un-authenticated; zebra-rs is Linux-primary |

## Configuration

### TCP MD5

One shared password per peer, applied to both the active connect
socket and the listener.

```yaml
router:
  bgp:
    global:
      as: 65001
      router-id: 192.168.0.1
    neighbor:
    - remote-address: 192.168.0.2
      remote-as: 65002
      enabled: true
      afi-safi:
      - name: ipv4
        enabled: true
      tcp-md5:
        encoding: clear
        password: "shared-md5-secret"
```

`encoding` is `clear` (cleartext) or `encrypted` (zebra-rs
obfuscated form). Maximum password length is 80 bytes, matching the
kernel's `TCP_MD5SIG_MAXKEYLEN`.

Like the other per-neighbor transport knobs, `password` can also be set
on a [neighbor-group](ch-02-26-bgp-neighbor-group.md) and inherited by
every member; a statement on the neighbor itself wins. A group password
re-keys each member's listener entry; sessions already established keep
their key until they reconnect.

### TCP-AO

A key chain (RFC 8177) carries one or more keys; the BGP neighbor
references the chain by name and decides whether TCP options are
covered.

```yaml
key-chains:
  key-chain:
  - name: BGP-AO
    key:
    - key-id: 100
      crypto-algorithm: hmac-sha-1
      send-id: 100
      recv-id: 100
      key-string:
        keystring: "shared-ao-secret"

router:
  bgp:
    global:
      as: 65001
      router-id: 192.168.0.1
    neighbor:
    - remote-address: 192.168.0.2
      remote-as: 65002
      enabled: true
      afi-safi:
      - name: ipv4
        enabled: true
      tcp-ao:
        key-chain: BGP-AO
        include-tcp-options: true
```

The key chain reuses RFC 8177 (`ietf-key-chain`), augmented with
per-key `send-id` / `recv-id` (RFC 5925 SendID / RecvID, uint8).
Keys may alternatively be specified in hex via a `hexadecimal-string`
leaf instead of `keystring`.

**A neighbor with `tcp-ao` has no session without a key.** While its key
chain does not exist, or has no key that TCP-AO can use (one with an
algorithm, a key string, a `send-id` and a `recv-id`), the neighbor is not
dialed and a connection it opens is closed; it comes up as soon as there
is a key. The same goes for the neighbors of a
[listen range](ch-02-01-dynamic-neighbors.md) whose group has
`tcp-ao`. `show bgp neighbor` names the key by its two IDs, or says that
there is none:

```
  TCP-AO: key-chain BGP-AO, send-id 100, recv-id 100
```

```
  TCP-AO: key-chain BGP-AO (no usable key; neighbor has no session)
```

A connection is taken under the neighbor's own key only, also when its
address is in a listen range that has another one. The kernel holds the
key of a range for the range without the addresses of the neighbors that
have `tcp-ao`, and without the narrower ranges that have it. The two keys
can have the same IDs.

That takes one kernel key for each bit between the length of the range and
that of an address: 8 for one neighbor in an IPv4 `/24`, 64 for one in an
IPv6 `/64`. Neighbors with addresses side by side share most of them. The
kernel limits the memory for the keys of a socket (`net.core.optmem_max`;
128 KB, the default of Linux 6.8 and later, is some 600 keys). When there
is no room for a key, the log has `TCP-AO setsockopt on listener failed`,
and no connection from those addresses is taken.

#### Key rollover

The keys of the chain can have a
[lifetime](ch-08-16-ospf-authentication.md#key-lifetimes). A session uses
one key: of those in their lifetime the one with the lowest key ID. When
that changes, by a lifetime or by a commit, an established session goes
over to the other key without a reset (RFC 5925 RNextKeyID). Each end asks
for its new key in what it sends, and the other one signs with it from
then on, if it has it. The two ends need not change at the same time:
until both have, the session goes on under the old key.

```
  TCP-AO: key-chain BGP-AO, send-id 102, recv-id 102
  TCP-AO key change: still under send-id 101, recv-id 101 until the neighbor changes
```

To change a key by hand, add the new one with a higher key ID on both
routers, then delete the old one on each.

- **Give the new key a `send-id` and a `recv-id` of its own.** A connection
  cannot have two keys with the same one. With the IDs of the old key, as
  when only the key string is changed, the session is reset and comes back
  under the new key.
- **The old key is not kept for good.** While the key chain accepts it, a
  session may stay under it. When its lifetime has ended or it is deleted,
  the neighbor has three minutes more to change. Then the session is reset,
  and comes back when the neighbor has the new key.
- **A new connection is under the key in use, and no other.** A session
  that goes down for another reason in the middle of a change comes back
  when both ends use the same key.
- A session that is not established yet is made again under the new key,
  and so is one whose `tcp-ao` names another key chain.

Releases up to v26.12.5 reset the session at each change of key.

## Troubleshooting

A mismatched MD5 password matches RFC 2385 behavior: the kernel
silently drops the offending peer's SYN. The receive side logs
nothing at the BGP layer; the connect side eventually reports a TCP
timeout. If a session refuses to come up and both ends look configured
correctly, double-check the password, then trace the kernel calls:

```
sudo strace -e trace=setsockopt -f -p $(pgrep zebra-rs)
```

You should see `setsockopt(..., IPPROTO_TCP, TCP_MD5SIG, ...)`
calls on both the listening fd and the active connect socket as
the configuration is applied. If only one side shows the call, the
key was not installed where the failing peer's SYN is being checked.

For TCP-AO on a kernel older than 6.7, the configuration is rejected
at commit time with a clear error message rather than silently
producing an authentication failure at runtime.

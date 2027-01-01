# Authentication

OSPFv2 packet authentication is configured per interface, under the
area/interface entry. All three RFC 2328 Appendix D authentication
types are supported, plus the HMAC-SHA cryptographic authentication
of RFC 5709 and RFC 8177 key-chains:

- **Null** (AuType 0, RFC 2328 §D.2) — the default when no
  `authentication` leaf is configured.
- **Simple password** (AuType 1, RFC 2328 §D.3) — an 8-octet
  cleartext password carried in every packet header.
- **Cryptographic** (AuType 2, RFC 2328 §D.4 / RFC 5709) — a keyed
  digest appended after the packet. `authentication
  message-digest` selects this mode for both legacy keyed-MD5 and
  HMAC-SHA keys; the algorithm is a property of each key, not of
  the mode.

| YANG leaf (`/router/ospf/area/<id>/interface/<n>/…`) | Type | Notes |
|---|---|---|
| `authentication` | `null` \| `simple` \| `message-digest` | AuType selector; absent = null |
| `authentication-key` | string, 1..8 chars | Simple-password secret. Longer keys are rejected at commit, not truncated. |
| `message-digest-key/<key-id>/md5` | key-id 1..255, secret 1..16 chars | Keyed-MD5 (`MD5(packet ‖ key)`, RFC 2328 §D.4.3) |
| `crypto-key/<key-id>/hmac-sha-1` … `hmac-sha-512` | key-id 1..255 | HMAC-SHA per RFC 5709 §3.3 (`HMAC(key, packet)`); secret capped at the digest length (20/32/48/64) |
| `key-chain` | string | Name of a global `/key-chains/key-chain` entry (RFC 8177) |

## Simple password

Both ends must carry the same password:

```
router ospf {
  area 0 {
    interface enp0s6 {
      enabled true;
      authentication simple;
      authentication-key MYPASS;
    }
  }
}
```

## Keyed-MD5

```
router ospf {
  area 0 {
    interface enp0s6 {
      enabled true;
      authentication message-digest;
      message-digest-key 1 {
        md5 SECRET;
      }
    }
  }
}
```

## HMAC-SHA (RFC 5709)

Same mode, stronger algorithm — pick the algorithm by leaf name
inside a `crypto-key` entry:

```
router ospf {
  area 0 {
    interface enp0s6 {
      enabled true;
      authentication message-digest;
      crypto-key 1 {
        hmac-sha-256 SECRET;
      }
    }
  }
}
```

`message-digest-key` and `crypto-key` entries merge into a single
per-interface keyring keyed by key-id — reusing the same key-id in
both lists is a configuration error.

## Key rollover and multiple keys

Several keys may coexist on one interface. The **send** side always
uses the lowest configured key-id; the **receive** side accepts any
packet whose key-id is known, regardless of which key we currently
send with.
Rolling a key over is therefore hitless: add the new key on all
routers first (it is accepted immediately), then remove the old one
(sending switches to the survivor).

To keep the keys in one place for every protocol, reference an RFC 8177
key-chain instead of inline keys:

```
key-chains {
  key-chain OSPF-KC {
    key 1 {
      crypto-algorithm hmac-sha-256;
      key-string {
        keystring SECRET;
      }
    }
  }
}
router ospf {
  area 0 {
    interface enp0s6 {
      enabled true;
      authentication message-digest;
      key-chain OSPF-KC;
    }
  }
}
```

When `key-chain` is set (with `authentication message-digest`), the
chain supersedes any per-interface `message-digest-key` /
`crypto-key` entries: sending uses the key with the lowest key-id, and
receiving takes the key with the sender's key-id.
Key chains are shared infrastructure — the same `/key-chains` tree
also serves IS-IS, BGP TCP-AO and RPKI TCP-AO.

## Key lifetimes

A key of a key chain can have a lifetime, and is used in it only. With
two keys whose lifetimes follow one another, all routers change from the
first to the second at the same time and with nobody there:

```
key-chains {
  key-chain OSPF-KC {
    key 1 {
      crypto-algorithm hmac-sha-256;
      key-string {
        keystring JANUARY;
      }
      lifetime {
        send-accept-lifetime {
          start-date-time 2027-01-01T00:00:00Z;
          end-date-time 2027-02-01T00:10:00Z;
        }
      }
    }
    key 2 {
      crypto-algorithm hmac-sha-256;
      key-string {
        keystring FEBRUARY;
      }
      lifetime {
        send-accept-lifetime {
          start-date-time 2027-02-01T00:00:00Z;
        }
      }
    }
  }
}
```

| Leaf | Meaning |
|---|---|
| `start-date-time` | When the key begins to be used: an RFC 3339 date and time, with `Z` or an offset from UTC such as `+09:00`. |
| `end-date-time` | When it ceases to be used. After the start. |
| `duration` | In place of `end-date-time`: how many seconds it is used for, from its start. |

A key with a start and no end is used from then on, and a key with no
`lifetime` at all times. An end or a duration without a start is refused
at commit.

- **Let the lifetimes overlap**, by more than the clocks of the routers
  differ, and keep the clocks in step with NTP. While they overlap every
  key in its lifetime is accepted, and the one with the lowest key-id is
  sent with. In the example that is key 1 until ten past midnight, when
  all routers have been accepting key 2 for ten minutes.
- **The last key does not run out.** When no key is in its lifetime, the
  one that ended last is still used, as RFC 5709 §3.2 asks for: neither
  does the network go without authentication, nor does it go down. The
  log has a warning, and `show key-chains` says `expired, used for want
  of another`. This is so until the lifetime is extended, the key is
  deleted, or another one is in its lifetime.
- **A key that has not begun is never used early.** Until the first key
  of a chain begins there is none: no adjacency and no BGP or RPKI
  session comes up under that chain.

The lifetime is the same for sending and accepting
(`send-accept-lifetime`). The `independent-send-accept-lifetime` of RFC
8177 is not supported. `show key-chains` has the lifetime and the state of
each key ([Policy Show Commands](ch-05-05-policy-show.md)).

OSPF and IS-IS change keys without losing an adjacency, and BGP and RPKI
under TCP-AO [without a reset of the
session](ch-02-02-tcp-authentication.md#key-rollover) when the two keys
have different IDs.

Releases up to v26.12.4 do not have `lifetime`, and v26.12.5 resets BGP and
RPKI sessions when the key changes.

## Wire format and verification behavior

- The OSPF packet checksum follows RFC 2328 Appendix D exactly:
  for Null and Simple authentication it is computed over the packet
  *excluding* the 64-bit authentication field, and for
  cryptographic authentication (AuType 2) it is **not computed at
  all** — the field stays zero and the digest trailer carries the
  integrity check (§D.4.3). Ingress likewise skips checksum
  validation on AuType-2 packets, so FRR's checksum-zero
  cryptographic packets interoperate in both directions.
- Cryptographic packets carry a per-link 32-bit sequence number;
  a received sequence lower than the neighbor's last-seen value is
  dropped as a replay (equal is accepted, matching FRR, so
  retransmitted packets survive; RFC 2328 §D.5 / RFC 7474).
- Digests are compared in constant time.
- Authentication failures (type mismatch, unknown key-id, bad
  digest, expired chain key) drop the packet **silently** — the
  adjacency simply never forms or times out. The drops are visible
  only at `debug` log level (`OSPFv2 auth drop …`); there is no
  drop counter in `show` output yet, so a dead adjacency after an
  auth change is the main symptom to check for.
- In `message-digest` mode with no usable key (empty keyring,
  missing or fully expired chain), zebra-rs deliberately sends a
  zero-length trailer with key-id 0 so the peer visibly rejects
  the packet rather than silently authenticating with an empty
  key.

## OSPFv3 — Authentication Trailer (RFC 7166)

OSPFv3 has no authentication field of its own in the packet header;
zebra-rs implements the RFC 7166 Authentication Trailer, configured
natively on the `router ospfv3` interface tree (`authentication
message-digest` plus `crypto-key` / `key-chain` — HMAC-SHA only, per
the RFC). See
[the OSPFv3 chapter's Authentication page](ch-15-08-ospfv3-authentication.md).

All four OSPFv2 modes — simple password, keyed-MD5, HMAC-SHA-256,
and key-chain — are BDD-validated end to end
(`ospfv2_auth.feature`), including the negative case: mismatched
secrets never create a neighbor.

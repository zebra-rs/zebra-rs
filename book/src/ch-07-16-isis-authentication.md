# Authentication

IS-IS signs its PDUs with a key and refuses those of a neighbour that
does not have it. There are three places to put a key, one for each group
of PDUs:

| Setting | Where | Authenticates |
|---|---|---|
| `hello-authentication` | an interface | the Hellos of the interface |
| `area-password` | the instance | Level-1 LSPs, CSNPs and PSNPs |
| `domain-password` | the instance | Level-2 LSPs, CSNPs and PSNPs |

They are independent. Hellos decide whether an adjacency comes up; the
other two decide whether the LSPs of the level are taken. Every router of
the area, or of the Level-2 domain, needs the key of `area-password` or
`domain-password`.

## The key

Each of the three takes the same settings:

| Setting | Default | Meaning |
|---|---|---|
| `password` | none | The key itself |
| `key-chain` | none | The name of a key-chain to take the key from |
| `auth-type` | `text` | How `password` is used: `text`, `md5` (RFC 5304), `hmac-sha-1`, `hmac-sha-256`, `hmac-sha-384` or `hmac-sha-512` (RFC 5310) |
| `key-id` | 1 | The Key ID sent with `password` by the `hmac-sha` types. Both ends need the same |
| `send-only` | false | Sign what is sent, and accept everything received |

With `text` the password is readable in every PDU.

A key of a key-chain has its own algorithm and Key ID, so `auth-type` and
`key-id` are not used with one. When both `password` and `key-chain` are
set, `password` is used.

```yaml
key-chains:
  key-chain:
  - name: ISIS-HELLO
    key:
    - key-id: 1
      crypto-algorithm: hmac-sha-256
      key-string:
        keystring: "hello-secret"
router:
  isis:
    net: 49.0001.0000.0000.0001.00
    domain-password:
      password: "lsp-secret"
      auth-type: hmac-sha-256
    interface:
    - if-name: eth0
      ipv4:
        enabled: true
      hello-authentication:
        key-chain: ISIS-HELLO
```

The keys of a key-chain can have a
[lifetime](ch-08-16-ospf-authentication.md#key-lifetimes). When another
key takes over, this router's LSPs are sent again under it.

A change of the key-chain is used without a restart. A name no key-chain
has is not an error: the PDUs go out without authentication, and those
that arrive are refused.

`send-only` is for turning authentication on in a running network: set it
with the key on every router first, and take it off when all have the key.

## Per-VRF instances

The instance of a VRF has keys of its own, set the same way under
`router isis vrf <name>`. It does not take those of the default instance.
The key-chains are the ones under `key-chains`, for every instance:

```yaml
router:
  isis:
    vrf:
    - name: vrf-a
      net: 49.0001.0000.0000.0011.00
      domain-password:
        key-chain: ISIS-LSP
      interface:
      - if-name: eth1
        ipv4:
          enabled: true
        hello-authentication:
          key-chain: ISIS-HELLO
```

Releases up to v26.12.4 do not have these settings in a VRF.

## Verification

`show isis interface detail` has a block for an interface whose
`hello-authentication` has an inline `password`. The counters are of the
PDUs signed, accepted, refused for a wrong key or type, and refused for
having no authentication:

```text
  Hello Authentication:
    Mode: hmac-sha-256, Key ID: 42, Send-only: false
    Counters: tx-signed 17, rx-good 16, rx-bad 1, rx-no-auth 0
```

`show isis summary` has a line for `area-password` and for
`domain-password` when it has an inline `password`. Neither shows a
key-chain: there, `show isis neighbor` tells whether the adjacency is up,
and each PDU refused is a line with `[AuthDrop]` in the log.

For the instance of a VRF the commands are `show isis vrf <name> summary`
and `show isis vrf <name> neighbor`. There is no `detail` form.

# Conditional Tracing

IS-IS shares the conditional-tracing model of BGP and OSPF: a typed
config block of per-category switches that turn detailed `info`-level
traces on at runtime, with no rebuild and no global log-level change.
Each toggle is a *presence* flag — name it in the config to enable,
delete it to disable — and the gated log sites consult the live config
on every PDU, transition and event. Absence means the category is
silent.

The block attaches at the `router isis` instance and applies to every
interface and neighbor:

```
router isis {
  tracing {
    packet {
      hello { direction receive; }   # received IIHs only
      lsp { level level-2; }         # Level-2 LSPs only
    }
    fsm { nfsm; }                    # adjacency state machine
    lsp-originate;                   # self-LSP (re)origination
  }
}
```

| Category | Toggles |
|---|---|
| `all` | master switch — traces every category below |
| `packet` | `hello`, `lsp`, `csnp`, `psnp`, `all` |
| `fsm` | `nfsm` (adjacency state machine) |
| `lsp-originate` | self-LSP origination |
| `lsp-purge` | LSP purge events |
| `lsdb` | link-state database install / flooding decisions |
| `bfd` | IS-IS↔BFD interaction (RFC 5882) — session state changes, subscribe, adjacency teardown, hold-down recovery |

## The `level` filter

The IS-IS-specific addition over the OSPF/BGP model is a functional
**level** refinement: every `packet` type and the `lsp-originate` /
`lsp-purge` / `lsdb` event toggles accept an optional
`level level-1` or `level level-2`. Omit it to trace both levels —
there is no explicit `both` value; absence means both.

```
router isis {
  tracing {
    lsdb { level level-1; }          # L1 database activity only
  }
}
```

## Packet tracing

Each PDU type (`hello` — the IIHs, `lsp`, `csnp`, `psnp`) is a presence
container; naming it enables tracing for that type in both directions
and levels. Two optional children narrow it: `direction`
(`send` / `receive`; omit for both) and the `level` filter above.
`all` covers every PDU type at once. Unlike OSPF and BGP, the IS-IS
packet toggles have no `detail` refinement — each trace is a one-line
summary of the PDU.

## Notes

- `fsm nfsm` traces the neighbor (adjacency) state machine. There is
  no `ifsm` toggle — the interface FSM has no trace sites yet.
- `bfd` is a bare presence flag with no `level` refinement: a BFD
  session is keyed per interface and neighbor address, not per IS-IS
  level.
- **Warnings stay on.** Tracing categories gate diagnostic detail
  only; operator-facing warnings and errors are always emitted
  (tagged `proto="isis"`) regardless of the tracing config.

## A PDU that is not sent

IS-IS hands each PDU to the kernel as one frame. When the kernel refuses
the frame the PDU is lost, and a warning says so whatever the tracing
configuration:

```
WARN zebra-rs/src/isis/network.rs: isis: failed to send a PDU proto="isis" interface=i1 pdu=L2 LSP bytes=79 error=No buffer space available (os error 105) suppressed=0
```

| Field | Meaning |
|---|---|
| `interface` | The interface the PDU was to leave on. |
| `pdu` | The type of the PDU. |
| `bytes` | The length of the frame handed to the kernel: the PDU, and the three bytes of the LLC header in front of it on an Ethernet-like link (a GRE tunnel has none). This is the length the interface's MTU limits. |
| `error` | The kernel's error. |
| `suppressed` | The failed sends on this interface that were not logged since its last line. |

An interface logs at most one such line in ten seconds. A failure that
persists, the Hello of every second for one, is a line every ten seconds
with the count of what it held back.

What the errors say:

- `Message too long`: the frame is longer than the interface's MTU.
- `No buffer space available`: the interface's queue dropped the frame.
  A queueing discipline that polices does that, and so does a veth
  device whose peer does not take the frame, because the peer is down or
  its MTU is smaller.

Two refusals are not warnings, because the state of the interface is no
news: the interface is down, and the interface is gone. IS-IS hears of
either a moment after the kernel has it so, and what it sends in between
is a debug line:

```
DEBUG zebra-rs/src/isis/network.rs: isis: a PDU was not sent, the interface is down proto="isis" interface=i1 pdu=P2P LAN Hello error=Network is down (os error 100) suppressed=0
```

Releases up to v26.12.2 dropped the result of the send. A link no PDU
left on looked like one whose neighbour did not answer.

## Structured fields

Every gated line is stamped `proto="isis"` plus a `category` and the
per-category fields, so the filtering recipes in
[Protocol-Specific Logging](ch-03-03-protocol-logging.md) apply
directly:

- `packet` lines carry `category="packet"`, `packet_type`, `packet`
  (the type in lower case, `hello`, `lsp`, `csnp` or `psnp`, as BGP and
  OSPF name theirs), `direction`, and `level`.
- `lsp-originate` / `lsp-purge` lines carry `category="event"`,
  `event_type`, and `level`.
- `lsdb` lines carry `category="database"`, `db_type`, and `level`.
- `fsm nfsm` lines carry `category="fsm"`.
- `bfd` lines carry `category="bfd"`; some name the neighbor's
  address in `peer`. They are `info` lines, except the adjacency
  torn down on a BFD session going down, a `warn`.

Releases up to v26.12.3 wrote the `fsm nfsm` and `bfd` lines with no
`proto` or `category`, and three `bfd` lines (no BFD configured, a
session down where BFD is not enabled or for an unknown neighbor) at
`debug`, where the default log level does not show them.

`monitor isis …` makes these lines for as long as it runs, for the
session that runs it and not for the log: see
[Watching Events Live](ch-03-07-monitor.md#tracing-is-is).

## Interaction with `RUST_LOG`

Tracing categories are a *content* filter — they decide which sites
emit — and the lines they emit are at `info` level. They are
independent of the
[`RUST_LOG`](ch-03-03-protocol-logging.md#protocol-specific-debug-levels)
*level* filter: a category produces nothing unless the IS-IS module's
level admits `info` (the default does). Use tracing categories to pick
*what* to see at runtime; use `RUST_LOG` only when you need a coarser
module-level sweep.

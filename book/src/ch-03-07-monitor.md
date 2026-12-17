# Watching Events Live: `monitor`

`vtyctl monitor` prints the daemon's log events as they happen, filtered,
until it is interrupted. It needs no access to the log file or the
journal, and what it shows does not depend on `RUST_LOG`: a daemon
that logs only warnings still shows a monitor its `info` events.

```bash
vtyctl monitor                                   # every event, info and above
vtyctl monitor --proto bgp --category fsm        # BGP session state
vtyctl monitor --peer 10.0.0.5                   # one BGP neighbor
vtyctl monitor --severity warn                   # warnings and errors only
vtyctl monitor -m "hold timer"                   # a word in the message or a field
vtyctl monitor --json --proto bgp | jq .fields   # one JSON object per line
```

```
2026-12-16T16:44:02.319Z  INFO bgp fsm 10.99.0.2: FSM transition from=Idle to=Active
```

A line leads with the event's `proto`, `category` and `peer` when it
has them; the other fields follow the message. With `--json` a line has
the layout of `--log-format json` — the message and every field under
`fields` — so the same `jq` filter reads both:

```json
{"timestamp":"2026-12-16T16:44:02.320228Z","level":"INFO","target":"zebra_rs::bgp::inst","fields":{"message":"FSM transition","proto":"bgp","category":"fsm","peer":"10.99.0.2","from":"Idle","to":"Active"}}
```

## In the vty

The same, from the vty, until Ctrl-C:

```
router# monitor log
router# monitor log proto bgp
router# monitor log proto bgp category fsm
router# monitor log peer 10.0.0.5
router# monitor log severity warn
router# monitor log match hold
```

```
router# monitor bgp fsm
router# monitor bgp neighbor 10.0.0.5
router# monitor bgp neighbor 10.0.0.5 packet update
router# monitor ospf fsm
router# monitor ospfv3 packet hello
router# monitor isis fsm
router# monitor isis packet lsp
router# monitor fib route
```

`monitor bgp …`, `monitor ospf …`, `monitor ospfv3 …`, `monitor isis
…`, `monitor rib …` and `monitor fib …` trace what they name for as
long as they run — see
[Tracing a neighbor for as long as you watch](#tracing-a-neighbor-for-as-long-as-you-watch),
[Tracing OSPF](#tracing-ospf), [Tracing IS-IS](#tracing-is-is) and
[Tracing the RIB and the FIB](#tracing-the-rib-and-the-fib).

A line takes one option, except `category` after `proto` and a
neighbor before its trace; `vtyctl monitor` combines any. The events are printed as they come, not paged.
After `cli format json` each is a JSON object. In configure mode,
`run monitor log …`.

## Options

| Option | Matches |
|---|---|
| `--proto P` | the event's `proto` field: `bgp`, `isis`, `ospf`, … |
| `--category C` | the event's `category` field: `fsm`, `packet`, `adj-in`, … |
| `--peer A` | the event's `peer` field, a BGP neighbor address (`2001:db8::1` matches `2001:DB8:0::1`) |
| `--severity S` | `error`, `warn` or `info` (the default): that and more severe |
| `-m`, `--match W` | `W` anywhere in the message or in a field value |
| `--packet T` | the event's `packet` field: `open`, `update`, `keepalive`, `notification`, `route-refresh` (BGP); `hello`, `dd`, `ls-req`, `ls-update`, `ls-ack` (OSPF); `hello`, `lsp`, `csnp`, `psnp` (IS-IS) |
| `--direction D` | the event's `direction` field: `send` or `receive` |
| `--trace` | trace what the other options name, for as long as the monitor runs (below) |
| `--json` | output one JSON object per line |

Options combine: an event is shown when it matches every one given.

## What it shows

The events the daemon logs today, at `info` and above: warnings and
errors, and the traces the configuration turns on — see
[BGP Conditional Tracing](ch-02-10-bgp-tracing.md),
[IS-IS Tracing](ch-07-09-isis-tracing.md),
[OSPF Tracing](ch-08-10-ospf-tracing.md) and
[RIB/FIB Tracing](ch-03-06-rib-fib-tracing.md). A trace the
configuration does not turn on is not made, unless a monitor traces it
(below).

`debug` and `trace` events are never shown; `--severity debug` is
refused. They go to the log only, with `RUST_LOG`.

## Tracing a neighbor for as long as you watch

`monitor bgp …` (`vtyctl monitor --trace`) turns a BGP neighbor trace on
for as long as the monitor runs, with no change to the configuration:

```
router# monitor bgp neighbor 10.0.0.5 fsm
2026-12-16T17:16:19.398Z  INFO bgp fsm 10.0.0.5: FSM transition from=Idle to=Connect
2026-12-16T17:16:19.399Z  INFO bgp fsm 10.0.0.5: FSM transition from=OpenConfirm to=Established
^C
router#
```

| vty | `vtyctl monitor --trace --proto bgp …` | Traces |
|---|---|---|
| `monitor bgp fsm` | `--category fsm` | session state changes |
| `monitor bgp adj-in` | `--category adj-in` | routes received, and what became of them |
| `monitor bgp adj-out` | `--category adj-out` | routes advertised |
| `monitor bgp packet T` | `--category packet --packet T` | messages of type `T` (`all`: every type); `--direction` narrows to `send` or `receive` |
| `monitor bgp neighbor A …` | `--peer A` | the same, for one neighbor |
| `monitor bgp neighbor A` | `--peer A` (no category) | all four, for one neighbor |

Without a neighbor it is every neighbor, in every VRF. The categories
are those of [BGP Conditional Tracing](ch-02-10-bgp-tracing.md); the
lines are the same, without the `detail` of `packet … detail`.

What a monitor traces goes to the monitors only, never to the log:
the log has what the configuration traces, as before. Every monitor
running sees it, not only the one that asked — a plain `vtyctl monitor
--proto bgp` next to it shows the same lines. When the monitor ends —
Ctrl-C, the client killed, the SSH session lost — the trace stops. Two
monitors on the same trace keep it on until both have ended.

A trace the configuration turns on is logged as before, and shown to the
monitors as before.

Turning a trace on takes the admin role, as it does in the
configuration: in the vty, `monitor bgp …` asks for `enable` first, as
`configure` does; `vtyctl monitor --trace` is refused without it
(`% admin role required; run 'enable' first`), and over TCP. Root has
it. Watching takes no role. The log records each trace a monitor turns
on, and whose:

```
INFO monitor opened a trace uid=1000 proto="bgp" category="fsm" peer="10.0.0.5"
```

## Tracing OSPF

`monitor ospf …` (`vtyctl monitor --trace --proto ospf`) does the same
for OSPFv2, `monitor ospfv3 …` (`--proto ospfv3`) for OSPFv3: one
version's trace, in every instance and VRF of it.

```
router# monitor ospf fsm
2026-12-16T21:03:44.120Z  INFO ospf fsm: [NFSM:State] 2.2.2.2: Loading -> Full fsm=nfsm detail=false
^C
router#
```

| vty | `vtyctl monitor --trace --proto ospf …` | Traces |
|---|---|---|
| `monitor ospf fsm` | `--category fsm` | interface and neighbor state changes |
| `monitor ospf event` | `--category event` | SPF runs, LSDB changes and BFD |
| `monitor ospf packet T` | `--category packet --packet T` | packets of type `T` (`all`: every type); `--direction` narrows to `send` or `receive` |
| — | (no category) | all three |

The categories are those of [OSPF Tracing](ch-08-10-ospf-tracing.md),
summary lines only: what `detail` adds there, a monitor does not show.
An OSPF event names no neighbor address, so `--peer` is refused with
`--proto ospf` and `ospfv3`; `-m` with the neighbor's router ID finds
its lines. The role, the log and the end of a trace are as for BGP
above.

## Tracing IS-IS

`monitor isis …` (`vtyctl monitor --trace --proto isis`) does the same
for IS-IS, in every instance, at both levels.

```
router# monitor isis fsm
2026-12-17T03:10:02.511Z  INFO isis fsm: [NBR] Adjacency set 0000.0000.0002
^C
router#
```

| vty | `vtyctl monitor --trace --proto isis …` | Traces | Configuration |
|---|---|---|---|
| `monitor isis fsm` | `--category fsm` | adjacency state changes and DIS election | `fsm nfsm` |
| `monitor isis event` | `--category event` | LSP origination and purges | `lsp-originate`, `lsp-purge` |
| `monitor isis database` | `--category database` | what the LSDB installs | `lsdb` |
| `monitor isis bfd` | `--category bfd` | BFD sessions of adjacencies (RFC 5882) | `bfd` |
| `monitor isis packet T` | `--category packet --packet T` | PDUs of type `T` (`all`: every type); `--direction` narrows to `send` or `receive` | `packet T` |
| — | (no category) | all five | |

The categories are named as the events name them in their `category`
field, so `monitor log proto isis category database` shows the same
lines; the last column is the toggle of
[IS-IS Tracing](ch-07-09-isis-tracing.md) that makes them for the log.
A monitor has no `level`: it traces both. An IS-IS trace names no
neighbor address, so `--peer` is refused with `--proto isis`; `-m` with
the neighbor's system ID finds its lines. The role, the log and the end
of a trace are as for BGP above.

## Tracing the RIB and the FIB

`monitor rib …` (`vtyctl monitor --trace --proto rib`) and `monitor fib
…` (`--proto fib`) do the same for the categories of
[RIB/FIB Tracing](ch-03-06-rib-fib-tracing.md) that have trace sites.

```
router# monitor rib interface
2026-12-17T04:12:40.806Z  INFO rib interface: link_add: ifindex 7 name d0 vni None master None
^C
router#
```

| vty | `vtyctl monitor --trace …` | Configuration |
|---|---|---|
| `monitor rib route` | `--proto rib --category route` | `rib route` |
| `monitor rib nexthop` | `--proto rib --category nexthop` | `rib nexthop` |
| `monitor rib interface` | `--proto rib --category interface` | `rib interface` |
| `monitor rib srv6` | `--proto rib --category srv6` | `rib srv6` |
| `monitor fib route` | `--proto fib --category route` | `fib route` |
| `monitor fib nexthop` | `--proto fib --category nexthop` | `fib nexthop` |
| `monitor fib srv6` | `--proto fib --category srv6` | `fib srv6` |
| `monitor fib link` | `--proto fib --category link` | `fib link` |
| `monitor fib vrf` | `--proto fib --category vrf` | `fib vrf` |
| `monitor fib vxlan` | `--proto fib --category vxlan` | `fib l2 vxlan` |
| `monitor fib fdb` | `--proto fib --category fdb` | `fib l2 fdb` |
| `monitor fib mdb` | `--proto fib --category mdb` | `fib l2 mdb` |
| — | `--proto rib` or `fib`, no category | every one of the plane |

Summary lines only: what `detail` adds there, a monitor does not show.
The categories with no trace site yet (`rib redistribute`, `fib kernel`,
…) are not offered, and neither is `task`. A RIB or FIB line names no
neighbor, so `--peer` is refused with `--proto rib` and `fib`. The
role, the log and the end of a trace are as for BGP above.

`--trace` with any other protocol is refused.

## When the client reads too slowly

The daemon never waits for a monitor. A client that falls behind — a
burst of `packet update detail` traces onto a slow terminal — loses
events, and is told how many:

```
% 37 events dropped
```

With `--json` the note is a line of its own, `{"dropped":37}`.

## Limits

A user runs at most 4 monitors at once, and all users but root at most
16 together; another is refused until one ends. Root's are not counted
in the 16.

In the text form, control characters that a terminal would act on —
escape sequences a BGP peer could put in a hostname or a shutdown
message — are written out as `\u{1b}`, and the lines after a line feed
in an event are indented, so they cannot pass for events of their own.

## Exit status

`vtyctl monitor` runs until it is interrupted. It ends with 2 when an
option is refused, 3 when the daemon cannot be reached, and 1 when the
daemon ends the stream (it stopped). A daemon started with
`TOKIO_CONSOLE` has no monitor.

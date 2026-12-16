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

A line takes one option, except `category` after `proto`; `vtyctl
monitor` combines any. The events are printed as they come, not paged.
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
| `--json` | output one JSON object per line |

Options combine: an event is shown when it matches every one given.

## What it shows

The events the daemon logs today, at `info` and above: warnings and
errors, and the traces the configuration turns on — see
[BGP Conditional Tracing](ch-02-10-bgp-tracing.md),
[IS-IS Tracing](ch-07-09-isis-tracing.md),
[OSPF Tracing](ch-08-10-ospf-tracing.md) and
[RIB/FIB Tracing](ch-03-06-rib-fib-tracing.md). To watch a BGP
neighbor's session, turn its trace on, then monitor it:

```
set router bgp neighbor 10.0.0.5 tracing fsm
commit
```

```bash
vtyctl monitor --peer 10.0.0.5 --category fsm
```

`debug` and `trace` events are never shown; `--severity debug` is
refused. They go to the log only, with `RUST_LOG`.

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

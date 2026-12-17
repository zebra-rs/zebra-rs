# `monitor`: stream log events to the session that asks — design & plan

`gobgp monitor` prints events to the terminal that asked for them until
Ctrl-C, without a config change and without the log. zebra-rs has the
events — every trace macro emits a structured `tracing` event tagged
`proto`, `category` and, per peer, `peer` — but they reach only the log,
and only when a commit turns the category on. This plan adds a `monitor`
command that streams those events to the asking session, and lets a
session open a trace gate for as long as it watches.

Status: **done.** Plan written 2026-12-16; every PR merged the same day:
PR 1 (#2873), PR 2 (#2874), PR 3 (#2875), PR 4a (#2879, OSPF), PR 4b
(#2881, IS-IS), PR 4c (#2882, RIB / FIB). What it left open is in §7.

## 0. What was in the tree before PR 1

| Piece | State |
|---|---|
| Events | `bgp_fsm_trace!`, `bgp_packet_trace!`, `bgp_adj_in_trace!`, … (`bgp/tracing.rs`), the IS-IS / OSPF / RIB / FIB equivalents: `info!` events with `proto` and `category` fields; BGP's per-peer ones add `peer` |
| Gates | config only. `Peer::trace_fsm()` = instance config ∪ neighbor config; `propagate_instance_tracing` copies the instance config onto every peer and every per-VRF task |
| Subscriber | `rib/logging.rs` `setup_tracing_with_format`: one `tracing_subscriber::fmt()…with_env_filter(filter)…init()` per output × format (9) plus two fallbacks in `tracing_set`. The `EnvFilter` is **global**: with `RUST_LOG=warn`, an `info` event is disabled before any other consumer could see it |
| Streaming RPC precedent | `zebra.config.v1` `Subscribe` (`vtyctl watch`): server stream, runs until the client goes |
| Show path | `Show` streams, but `forward_show_stream` expects the answer to end; the vty shell captures the helper's whole output (`input=$(…)` in `_cli_exec`, `vty/additions/vty.sh`) and pages it after — an endless stream would never print |
| Authorization | the vty interceptor (`VtyPeerInterceptor`): `ZEBRA_VTY_ALLOW_UIDS` allow-list and a session; `Show` needs no role |

## 1. User-facing shape

```
monitor log [proto P [category C] | peer A | severity error|warn|info | match WORD]
monitor bgp [neighbor A] fsm | adj-in | adj-out | packet <type>   (PR 3, as built)
monitor ospf | ospfv3  fsm | event | packet <type>                (PR 4a, as built)
monitor isis  fsm | event | database | bfd | packet <type>         (PR 4b, as built)
monitor rib   route | nexthop | interface | srv6                   (PR 4c, as built)
monitor fib   route | nexthop | srv6 | link | vrf | vxlan | fdb | mdb   (PR 4c, as built)
```

and the same from `vtyctl monitor …` (`--json` for one JSON object per
line). Output runs until Ctrl-C (vty) or a signal (vtyctl).

Text line:

```
2026-12-16T10:02:11.402Z  INFO bgp fsm 10.0.0.5: OpenConfirm -> Established packet=update
% 37 events dropped
```

JSON line — the layout of `--log-format json`, so the same `jq` filters
work on both:

```json
{"timestamp":"…","level":"INFO","target":"…","fields":{"message":"…","proto":"bgp","category":"fsm","peer":"10.0.0.5"}}
```

`severity`, not `level`: IS-IS events carry a `level` field of their own
(L1 / L2).

## 2. Design

### 2.1 A monitor layer next to the log layer

The subscriber becomes `registry().with(log_layer.with_filter(env_filter)).with(monitor_layer)`:
the `EnvFilter` filters the log layer only, so `RUST_LOG` keeps deciding
the log and no longer decides the monitor.

`MonitorLayer` (`rib/monitor.rs`) holds a process-global table of
subscriptions — id, filter, a bounded `mpsc::Sender`, a dropped counter.

* **Filter of the layer itself:** `info` and above (`callsite_enabled`
  says never below `info`; `max_level_hint` is `INFO`). The default log
  is `info`, so the set of live call sites does not grow; a `debug!` /
  `trace!` call site stays disabled even while a monitor runs. Per event,
  `enabled` reads one atomic: no subscriber, no work.
* **Per event, with subscribers:** the fields are visited once, each
  subscription's filter is tested, a matching one gets the line
  formatted (text or JSON, as it asked) and **`try_send`**. `on_event`
  runs inside the protocol task: a slow terminal must never block BGP.
  A full channel counts a drop; the next line that gets through carries
  the count, and the client prints `% N events dropped`.
* At most `MONITOR_PER_UID` (4) subscriptions of one uid (by the Unix
  socket's peer credentials; the TCP clients share one allowance), and
  `MONITOR_MAX` (16) of every uid but root together — root's are not
  counted there, so no user locks it out. A refused client gets
  `ResourceExhausted`. Each subscription is matched against every event
  in the task that logged it.
* The text form writes out the control characters a terminal would act
  on (`\u{1b}`): an event can carry what a peer sent. A line feed is
  followed by an indent, so that no text can start a line that reads as
  an event of its own; tab stays. JSON is escaped by its encoder.
* No logging while the table's write lock is held (`on_event` would take
  the read lock on the same thread).

### 2.2 The RPC

`proto/vty.proto`:

```proto
message MonitorRequest {
  string proto = 1;     // empty: any
  string category = 2;  // empty: any
  string peer = 3;      // empty: any — matches the `peer` field
  string severity = 4;  // "error" | "warn" | "info"; empty: info
  string match = 5;     // empty: any — substring of the message or a field value
  bool json = 6;
}
message MonitorEvent { string line = 1; uint64 dropped = 2; }
service Monitor { rpc Monitor(MonitorRequest) returns (stream MonitorEvent) {} }
```

Typed, not a command line: a program can call it without the CLI
grammar, and the vty (PR 2) turns its parsed paths into the same
request. Behind the vty interceptor, as `Show` is; no role needed.

The server registers the subscription and spawns a forwarder that owns
its handle. The forwarder selects on the next line and on the reply
stream closing (`tx.closed()`): a client that goes — Ctrl-C, `kill -9`,
a lost SSH session — ends the forwarder even when no event comes, and
dropping the handle unregisters the subscription. In PR 3 that is what
closes a gate the session opened.

### 2.3 Gates a session opens (PR 3)

Each gate gains a second source: config **or** an active monitor.

*(as built)* Not the overlay first planned — a reference-counted
`monitor` copy in `BgpTracing`, pushed to peers and VRF tasks by
`propagate_instance_tracing`. A gate asks the subscription table itself
(`rib::monitor::traced(&Gate { proto, category, peer, packet,
direction })`): one atomic load while no subscription traces, a read
lock and a walk of at most 16 + root's subscriptions while one does.
The table is process-global, so the VRF runtimes, egress tasks and shard
workers see it with nothing pushed to them, and two sessions on `fsm`
keep it open until both go because each is its own entry. The BGP task
is not told of a subscribe at all.

A subscription traces when the request says `trace`; the RPC takes it
for `proto bgp` with a per-neighbor category (`fsm`, `packet`, `adj-in`,
`adj-out`) or none (all four); `peer`, `packet` and `direction` narrow
it. The instance categories (`update-group`, `sharding`, `vpn`, …) are
not offered.

A trace on only for a monitor stays out of the log. The macros take one
of two branches, each with its own call site:

```rust
if $peer.trace_fsm()          { tracing::info!(proto = "bgp", category = "fsm", …) }
else if $peer.monitor_fsm()  { tracing::info!(target: "zebra_monitor", proto = "bgp", category = "fsm", …) }
```

The log layer's filter drops target `zebra_monitor` (a `zebra_monitor=off`
directive added to every log filter, `RUST_LOG`'s too); the monitor layer
takes both. `target` is fixed per call site, so a metadata-only filter
tells them apart.

*(as built)* The monitor branch leaves out the `detail` field of
`packet … detail`: it changes nothing in the line, and a monitor has no
way to ask for it.

*(PR 4a, as built)* OSPF: the four `ospf_*_trace!` macros (every OSPF
trace site) get the same second branch; the gate is
`OspfTracing::monitor_packet` / `monitor_fsm` / `monitor_event`, with
the instance's `proto` (`ospf` or `ospfv3`) in the `Gate`, so a monitor
opens one version. The categories are `fsm`, `packet` and `event`;
`packet` and `direction` narrow `packet`. Summary lines only: an FSM
line the configuration shows under `detail` is not made for a monitor,
and the packet branch says `detail = false`. An OSPF event has no
`peer` field, so `peer` with an OSPF trace is refused (the gate could
never open). The RPC's checks became a table, `TRACED` in
`config/monitor.rs`: per protocol its categories, its message types,
and whether its events name a neighbor.

*(PR 4b, as built)* IS-IS: the hand-gated sites became two macros,
`isis_fsm_trace!` (the adjacency and DIS lines of `fsm nfsm`) and
`isis_bfd_trace!` (the lines of `bfd`), which add `proto = "isis"` and
`category = "fsm"` / `"bfd"`, the fields every other IS-IS trace line
had. They take a `Trace` (`Off`, `Log`, `Monitor`) that
`IsisTracing::fsm_trace()` / `bfd_trace()` work out, because the BFD
sites ask once and log while the instance is borrowed. The three
`bfd` lines that were `debug` are `info`, as every trace line is:
`debug` never reaches a monitor (§2.1). The packet, event and database
macros get the second branch, as OSPF's; the gate is
`IsisTracing::monitor_packet` / `monitor_event` / `monitor_database`.
The categories are those the events name in `category` — `fsm`,
`packet`, `event`, `database`, `bfd` — not the configuration's
(`lsp-originate`, `lsdb`, …), so that `monitor log proto isis category
C` shows what `monitor isis C` makes. A packet line gains a `packet`
field (`hello`, `lsp`, `csnp`, `psnp`), which the monitor filters on;
`packet_type` stays, for what reads the log. A monitor opens both
levels; `peer` is refused, as for OSPF (only some `bfd` lines name
one).

*(PR 4c, as built)* RIB / FIB: every site that read one of the twelve
category readers of `rib/tracing.rs` (`rib_route()`, `fib_l2_fdb()`, …)
and logged by hand is a `rib_trace!(Category, …)`. `Category` names
the twelve categories with a trace site, its `proto` (`rib` or `fib`)
and its `category` (the configuration's leaf; `fib l2 fdb` is `fdb`);
`Category::trace()` is the configured toggle, else the gate. The
readers are gone, but `task()`: per-VRF task spawn / despawn, which is
neither plane, and whose lines one protocol writes with a `proto` of
its own. The lines gain `proto` and `category`; the ones that went to
standard output with `println!` (16) go to the log. `Trace` moved to
`rib::monitor`, shared with IS-IS. No packets, no neighbor.

### 2.4 The vty (PR 2)

*(as built)* The CLI parser takes no sibling after a leaf, so a vty
line has one option, except `category` after `proto` (`proto` is a
keyed list with `category` in it). `vtyctl monitor` combines any. The
helper maps the paths to a `MonitorRequest` (`monitor_request`); the
path shape is pinned by `config/monitor_tests.rs`. The helper catches
SIGINT and exits 0: a child killed by SIGINT would make the interactive
shell abandon the rest of `_cli_exec`.

`monitor …` parses through `exec.yang` like any exec command (errors and
completion for free). The reply is a new `ExecCode::MONITOR`;
`vtyhelper` prints `Monitor`, and a new branch of `_cli_exec` runs
`vtyhelper --monitor …` again **uncaptured and unpaged**, in the
foreground. Ctrl-C ends the helper, the stream closes, the prompt
returns.

## 3. PRs, smallest first

| PR | What | Gate change |
|---|---|---|
| 1 (#2873) | Subscriber as registry + per-layer filters; `MonitorLayer`; the `Monitor` RPC; `vtyctl monitor`. Shows what is logged today — warnings, errors, configured traces — filtered, live, without the journal or root | no |
| 2 (#2874) | vty: `monitor log …` in `exec.yang`, `ExecCode::MONITOR`, the uncaptured `Monitor` branch of `vty.sh` | no |
| 3 (#2875) | BGP gates a session opens (`monitor bgp …`), target `zebra_monitor`, the overlay | yes |
| 4a (#2879) | OSPF v2 and v3 (one generic path): `monitor ospf …`, `monitor ospfv3 …` | yes |
| 4b (#2881) | IS-IS. About 25 sites gate by hand (`should_trace_fsm()`, `should_trace_bfd()`) and log with no `proto` or `category`, some at `debug`: they become macros first *(as built: 12 FSM sites, 8 BFD sites, §2.3)* | yes |
| 4c (#2882) | RIB / FIB: about 90 sites read the global toggles by hand, with no `proto` or `category` field *(as built: 68 sites, §2.3)* | yes |

Left out: typed best-path events (`gobgp monitor global rib`). They are
not trace lines today and need new emit points in the Loc-RIB; a program
that wants them has BMP's `loc-rib` (`bgp-bmp-plan.md`).

## 4. Tests

* Unit (PR 1): filter matching; text and JSON rendering; `try_send`
  drops and the count on the next line; unregister on handle drop; an
  event below `info` never reaches the layer. Driven through a local
  subscriber (`tracing::subscriber::with_default`).
* Live (PR 1): a daemon on its own vty socket, `vtyctl monitor` in the
  background, a config change that logs; the line arrives; the
  subscription is gone after the client is killed.
* BDD (PR 3): monitor a neighbor's `fsm`, flap it: the transition is in
  the monitor output and **not** in the daemon log (mutation-check that
  negative first); after the client is killed a second flap traces
  nothing; `show running-config` unchanged.

*(as built)*

| PR | Tests |
|---|---|
| 1 | `rib/monitor.rs` unit tests; the subscriber stack under one capture subscriber (`test_log.rs`) |
| 2 | `config/monitor_tests.rs` (the parsed paths), `vtyhelper` `monitor_request` tests, `vty/tests/monitor/run.py` (CI job `vty exit hook`: Ctrl-C leaves the shell at its prompt) |
| 3 | BDD `bgp_monitor_trace`, with `tests/scripts/monitor_to_file.sh` (removing its file stops the client) |
| 4a | BDD `ospf_monitor_trace` |
| 4b | BDD `isis_monitor_trace` |
| 4c | BDD `rib_monitor_trace` |

Each BDD feature follows the shape of PR 3's: a monitor that traces, a
plain one that opens nothing, the log negative, the gate closing when
the client goes, and a new monitor opening it again (which proves the
plain one still runs). Every log negative and every closed-gate
negative was checked on a mutant that breaks it.

## 5. Risks

* Adj-RIB-Out under peer sharding and the shard workers read tracing
  from process globals, not the per-peer copy (`set_trace_sharding`): the
  overlay must reach them (PR 3). *(as built: no overlay; the table is
  process-global, see §2.3.)*
* `packet update detail` on many peers outruns any terminal: the drop
  count is the design, not a fallback.
* `TOKIO_CONSOLE=1` installs `console_subscriber` instead of the whole
  stack: no monitor in that mode.

## 6. Decisions

Proposed in the design sketch (2026-12-16), go-ahead given for PR 1 on
the same day; not individually confirmed:

1. Monitor-opened traces stay out of the daemon log (§2.3).
2. `monitor` needs the role `show` needs: none. Raised by the automated
   security review of PR 1: a view-role session sees the log. Kept: the
   view role already reads every configured value through `show
   running-config` (no redaction), and the `ZEBRA_VTY_ALLOW_UIDS`
   allow-list applies; the user's call.
3. Typed RIB events left out; BMP covers programs.
4. *(PR 1)* The layer sees `info` and above only — never `debug` /
   `trace` — so a monitor cannot make every call site in the daemon
   live.
5. *(PR 3)* Gates ask the process-global subscription table, not a
   per-peer overlay (§2.3): nothing to push, nothing to keep in step.
6. *(PR 3)* Opening a gate takes the admin role (`enforce_admin`, as
   `Apply` and `Clear`), as turning the trace on in the configuration
   does; watching takes none (2). Without it a view-role session could
   trace `packet update` on every neighbor, which costs the daemon the
   formatting of each event while it runs. Raised by the automated
   security review of PR 3. No session (TCP): refused. The vty's
   `monitor bgp …` gets the helper's role refusal (exit 4) and asks for
   `enable` and runs again, as `configure` does. Each opened gate is
   logged with the uid.
7. *(PR 3)* A monitor-opened event reaches every monitor whose filter
   matches it, not only the one that opened the gate: a line is made
   once, at the call site, for every subscriber.
8. *(PR 4)* PR 4 is three PRs, smallest first: OSPF (every site already
   goes through a macro), then IS-IS, then RIB / FIB (§3).
9. *(PR 4a)* An OSPF monitor opens a category of one version — `fsm`,
   `event`, `packet` with a type and a direction — not the finer
   `fsm ifsm|nfsm` or `spf` / `lsdb` / `bfd` of the configuration: the
   request has no field for them, and the volume is small. Summary
   lines only, as BGP (no `detail`). No neighbor: the events have no
   `peer` field.
10. *(PR 4b)* An IS-IS monitor's categories are the events' `category`
    values (`fsm`, `packet`, `event`, `database`, `bfd`), not the
    configuration's toggles; no `level`: both levels. The `fsm nfsm`
    and `bfd` lines gain `proto` and `category`, and the three `debug`
    `bfd` lines become `info`: with `tracing bfd` configured they are
    now in the log at the default level. IS-IS packet lines gain a
    `packet` field beside `packet_type`.
11. *(PR 4c)* The RIB / FIB monitor categories are the twelve with a
    trace site, named as the configuration names them, the `fib l2`
    ones alone (`vxlan`, `fdb`, `mdb`). `task` is left out. The
    `println!` trace lines go to the log.

## 7. Left open

**Decisions to confirm.** Everything in §6 but 2, which the maintainer
kept, is the implementer's choice and has not been confirmed.

**Not offered by `monitor … --trace`:**

- BGP's instance categories (`update-group`, `sharding`, `vpn`,
  `label`, `srv6`, `vrf`, `bfd`, `bmp`): only those traced per neighbor
  (§2.3).
- The finer OSPF toggles (`fsm ifsm|nfsm`, `spf`, `lsdb`, `bfd`) and the
  IS-IS `level`: a monitor opens the whole category, at both levels
  (decisions 9, 10).
- `detail`, in every protocol: summary lines only.
- The `system tracing` categories with no trace site (`rib
  redistribute`, `rib label`, `rib static`, `rib vrf`, `fib kernel`,
  `fib label`, `fib neighbor`, `fib interface`, `fib l2 bridge`) and
  `task` (decision 11).
- Typed best-path events (§3): BMP's `loc-rib` covers programs.
- `TOKIO_CONSOLE=1` runs no monitor (§5).

**Found, not fixed:**

- The book's `jq` recipes read `.proto` and `.message` at the top level
  (`ch-02-10-bgp-tracing.md` line 17, `ch-03-03-protocol-logging.md`
  "Using jq", `ch-03-05-logging-troubleshooting.md`), but
  `--log-format json` puts them under `.fields`: as written they match
  nothing.
- `ch-03-06-rib-fib-tracing.md`: the FIB table has no `link` row, and
  the "Instrumented vs reserved" note leaves `fib link` and `fib vrf`
  out of the instrumented list, though both have trace sites (and a
  monitor, PR 4c).

**Owed at the next release cut:** CHANGELOG lines for PR 1 to 4c, and
upgrade notes for what changed in the log:

- IS-IS (PR 4b): the `fsm nfsm` and `bfd` lines carry `proto` and
  `category`; three `bfd` lines are `info`, not `debug`, so with
  `tracing bfd` they are in the log at the default level; packet lines
  carry a `packet` field.
- RIB / FIB (PR 4c): every trace line carries `proto` (`rib` / `fib`)
  and `category`; the `println!` trace lines are in the log, no longer
  on standard output.
- Every log filter, `RUST_LOG`'s too, gets `zebra_monitor=off` (PR 3).

# BGP Monitoring Protocol (BMP) sender — design & phasing plan

Plan for a BMP sender in zebra-rs BGP: the router opens a TCP session to a
monitoring station (collector) and streams its BGP state to it, read-only —
session events, the per-peer Adj-RIB-In before and after inbound policy, the
Loc-RIB, and later the Adj-RIB-Out. The collector never peers with the router
and cannot change it. References consulted: RFC 7854 (BMP), RFC 8671
(Adj-RIB-Out), RFC 9069 (Loc-RIB), RFC 9736 (Peer Up TLV namespace), and FRR's
`bmp targets` configuration model.

Status: **design agreed (2026-12-06). Phase 1 — the codec,
`crates/bmp-packet` — phase 2 — the sender skeleton: targets, the
session to the station, Peer Up and Peer Down — phase 3 — the Loc-RIB
(RFC 9069) of IPv4 and IPv6 unicast — phase 4 — the Adj-RIBs-In of
IPv4 and IPv6 unicast, before and after inbound policy (4a), and what
was received of IPv4 at shards > 1 (4b) — phase 5a — Statistics
Reports — phase 5b-1 — the sessions of a VRF's neighbors — phase
5b-2 — their Adj-RIBs-In, and Statistics Reports about them — phase
5b-3 — the Loc-RIB of a VRF — phase 5c-1 — labeled unicast in every
view — phase 5c-2 — VPN-IPv4 and VPN-IPv6 in every view — and phase
5c-3 — EVPN in every view — and phase 5c-4 — MUP (5c-4a), Flow
Specification and BGP Link-State (5c-4b) in every view — are in the
tree. Phase 6 is not started. SR Policy and route target membership
are left out of BMP (§3.7).** The
four decisions in §8 are locked. What a phase settled that this plan had
left open is marked *(as built)*.

## 0. What is already in the tree

Verified against `main` at `aa4ff91b` (v26.12.2); the RPKI row at `c5d13fb7`.

| Piece | State |
|---|---|
| BMP code | when the plan was written: none. Now `crates/bmp-packet` (phase 1) and `zebra-rs/src/bgp/bmp/` with `zebra-bgp-bmp.yang` (phases 2 and 3) |
| Pre-policy Adj-RIB-In | **kept for every peer, always.** The receive path stores the pre-policy row unconditionally (`shard/dispatch.rs` `handle_update_v4`, and the v6 / LU siblings; `peer.adj_in` for the main-owned families). `soft-reconfiguration inbound` only chooses replay over Route Refresh (`peer.rs` `soft_reconfig_in`). Pre-policy monitoring therefore costs no extra memory |
| Post-policy Adj-RIB-In | the peer's **candidate rows in the Loc-RIB** (`LocalRibTable.0`, interned post-policy attribute, keyed by `ident` + `remote_id`). A denied route has an Adj-RIB-In row and no candidate |
| Loc-RIB | `LocalRibTable.1` (selected). Sharded families (v4/v6 unicast, labeled-unicast, VPNv4/6) live in `BgpShard`; EVPN, MUP, flowspec, BGP-LS and SR-Policy are main-owned in `LocalRib` |
| Best-path deltas | `ShardOut::BestPathV4/V6 { ident, selected, replaced, added, .. }` reach the main task at every shard count: inline at N=1 (`route_ipv4_update`), over `shard_results_rx` at N>1. `added` is the accepted post-policy row |
| Shards > 1 | only plain IPv4 unicast is pool-dispatched. The pool owns its Adj-RIB-In and the authoritative Loc-RIB; main keeps a read replica of candidates and selection (`mirror_v4_delta`). Adj-RIB-In reads must gather from the pool (`ShardMsg::DumpAdjInV4`) |
| Adj-RIB-Out | **three owners**, by egress model: `peer.adj_out` on main (default update-group flush), the per-peer egress task (`peer-task`), or the per-update-group egress task |
| Session up / down | one place: the state-transition block of `peer::fsm` (`peer.rs`), which runs `route_sync` / `route_clean` and records `peer.instant` and `last_reset` (`PeerDownReason`) |
| OPEN PDUs | **neither is kept.** `build_open_packet` (`peer.rs`) returns our OPEN as bytes, which go straight to the writer; the received `OpenPacket` is consumed by `fsm_bgp_open`. Only `cap_send` / `cap_recv` survive |
| Session endpoints | `peer.param.local_addr` / `remote_addr` (`SocketAddr`) |
| Route receive time | not recorded on `BgpRib` |
| Chunked, backpressured dump | precedent: `Ipv4SyncCursor` + `Bgp::drive_sync_v4` (`inst.rs`) parks the session-up dump while `peer.egress_depth` is over the high-water mark and re-polls through `sync_tick_tx` |
| Spawned side task | precedent: `mup-c` — a YANG augment under `router bgp`, callbacks that stage config and set a dirty flag, `Bgp::apply_mup_c_commit_diff` spawning and tearing down at commit, events back as `Message::MupC` |
| Per-VRF BGP | one `BgpVrf` task per `router bgp vrf X`, with its own peers, its own shard and `rd: Option<RouteDistinguisher>` |
| RPKI / RTR | the RTR codec `crates/rtr-packet` and `bgp-rpki-plan.md` only; no validation in the daemon yet. BMP does not depend on it. Both plans stand on the same fact — the Adj-RIB-In is always stored — and the validation state that plan puts on the row is what a path-status encoding (§9) would later report |
| YANG prefix `zbmp` | **taken** by `zebra-bgp-multipath.yang` |
| SONiC | `sonic-zebra-rs-plan.md` lists "BMP client" (`bgpd.main.conf.j2`, `docker-sonic-bmp`) as open (optional), phase 8 |

## 1. Why

A collector fed by BMP (OpenBMP, goBMP, pmacct, Rotonda, Risotto, …) gives an
operator what the CLI cannot give at scale:

* **Policy debugging** — what a peer sent (pre-policy), what survived import
  policy (post-policy), what was selected (Loc-RIB), side by side, without
  logging in to each router.
* **Route history** — the collector keeps every change, so "what was the path
  for this prefix at 03:10" has an answer.
* **Hijack / leak detection, flow correlation, alerting** — downstream
  consumers of the same feed.

For zebra-rs the feature is mostly plumbing: the three views a collector wants
first are already stored (§0). The work is a codec, a sender task, and taps
that do not slow the BGP main loop.

## 2. RFC surface (normative summary)

### 2.1 Messages

Common header: version (1 byte, **3**), message length (4), message type (1).

| Type | Message | Per-peer header | Plan |
|---|---|---|---|
| 0 | Route Monitoring | yes | phases 3–6 |
| 1 | Statistics Report | yes | phase 5a |
| 2 | Peer Down Notification | yes | phase 2 |
| 3 | Peer Up Notification | yes | phase 2 |
| 4 | Initiation | no | phase 2 |
| 5 | Termination | no | phase 2 |
| 6 | Route Mirroring | yes | deferred (§9) |

* **Initiation** carries Information TLVs: 0 string, 1 sysDescr, 2 sysName.
  It MUST be the first message of a session.
* **Termination** carries TLVs: 0 string, 1 reason (2 bytes: 0
  administratively closed, 1 unspecified, 2 out of resources, 3 redundant
  connection, 4 permanently administratively closed).
* **Peer Up**: local address (16), local port (2), remote port (2), the full
  sent OPEN, the full received OPEN, then Information TLVs. RFC 9736 gives
  Peer Up its own TLV registry; the codepoints are unchanged, so a codec that
  keeps Peer Up TLV types separate from Initiation ones complies.
* **Peer Down**: reason 1 (local close, NOTIFICATION follows), 2 (local close,
  2-byte FSM event code follows), 3 (remote close, NOTIFICATION follows), 4
  (remote close, no NOTIFICATION), 5 (peer no longer monitored), 6 (local
  close, TLVs follow — RFC 9069, the Loc-RIB instance).
* **Statistics Report**: stat count (4), then `type (2) | length (2) | value`
  each. Types 0–13 from RFC 7854, 14–17 (Adj-RIB-Out) from RFC 8671. Every
  type is optional; a sender reports the ones it has.

### 2.2 Per-peer header (42 bytes)

Peer type (1), peer flags (1), peer distinguisher (8), peer address (16, IPv4
in the low 4 bytes), peer AS (4), peer BGP ID (4), timestamp seconds (4) and
microseconds (4).

| Peer type | Meaning |
|---|---|
| 0 | Global Instance Peer |
| 1 | RD Instance Peer — distinguisher is the instance's RD |
| 2 | Local Instance Peer — distinguisher is a locally unique value |
| 3 | Loc-RIB Instance Peer (RFC 9069) |

| Flag | Bit | Meaning |
|---|---|---|
| V | 0x80 | peer address is IPv6 |
| L | 0x40 | post-policy (0 = pre-policy) |
| A | 0x20 | UPDATE uses the legacy 2-byte AS_PATH format |
| O | 0x10 | Adj-RIB-Out (RFC 8671; 0 = Adj-RIB-In) |
| F | 0x80 | **peer type 3 only**: the Loc-RIB is filtered |

The timestamp is the time the routes were received; 0 means unavailable.

### 2.3 Session lifecycle (RFC 7854 §3.2, §3.3, §5)

1. One side opens TCP; which side is configuration. Retries MUST back off —
   the RFC suggests 30 s initial, 720 s maximum.
2. The router sends **Initiation**, then **Peer Up** for every monitored peer
   that is Established, then the content of the monitored RIBs as Route
   Monitoring messages, then an **End-of-RIB** per peer (the RFC 4724 marker
   in the BMP encapsulation). No ordering is required inside a dump.
3. After that, incremental changes. A withdraw is sent once per view the
   route was announced in.
4. The station sends nothing. The router may discard anything it receives.

Two rules shape the design:

* Route Monitoring messages **are not copies of received PDUs** (§5): the
  router generates them, and the PDU may differ from the one received.
* **State compression is allowed** (§5): if a prefix changes again before the
  first change is sent, sending only the final state is correct.

### 2.4 Loc-RIB (RFC 9069)

* Peer type 3; peer address zero-filled; peer AS = the router's AS; peer BGP
  ID = the instance's router-id; distinguisher zero for the global instance,
  the RD for a VRF (*as built*, phase 5b-3: the distinguisher of the VRF's
  neighbors, which is the kernel table for a VRF without an RD, §3.9).
* The Loc-RIB is announced by an emulated peer: a **Peer Up** with local
  address and both ports zero, a **fabricated OPEN** (4-octet AS capability
  and the multiprotocol capabilities of the families monitored; ADD-PATH only
  if several paths per prefix are sent) repeated as the received OPEN, and the
  **VRF/Table Name TLV** (type 3) — `global` for the default instance.
* Route Monitoring MUST use 4-byte AS encoding.
* Locally sourced routes MUST be conveyed with this peer type.
* **Peer Down** uses reason 6 with the same Table Name TLV.
* A change to filtering or table name bounces the emulated peer (Peer Down,
  Peer Up).

### 2.5 Adj-RIB-Out (RFC 8671)

O flag set. Post-policy (L=1) MUST be what is actually transmitted to the
peer. Pre-policy (L=0) is the set of routes eligible for that peer before
export policy; attributes that only exist at transmission (next hop) may be
zero. Adds stat types 14–17 and the Admin Label TLV (Peer Up type 4).

Read again for phase 6 (RFC 8671 is not in `rfc/bgp/`; neither are RFC
7854 and RFC 9069): Peer Up, Peer Down and Statistics Reports keep the O
flag clear (§6.2, §6.3) — one Peer Up announces a neighbor for its
Adj-RIB-In and its Adj-RIB-Out alike; the timestamp of a route is when it
was advertised, or zero (§4); a change of what is monitored MUST bounce
the BMP session (§7.2), which the sender does already. The RFC says
nothing of an End-of-RIB or of an initial dump for an Adj-RIB-Out.

## 3. Architecture

```
  BGP main task ──┐
  (global)        │  BmpEvent (Arc'd rows, not bytes)
                  ├──▶ per-session bounded queue ──▶ target task ──TCP──▶ collector
  BgpVrf tasks ───┘     try_send, never awaited       encode + write
        ▲                                                │
        └──── depth gauge / session up / session down ───┘
```

### 3.1 Module layout

* **`crates/bmp-packet`** — the codec, following the one-crate-per-protocol
  convention (`bgp-packet`, `bfd-packet`, …). Emit **and** parse: the parse
  side serves the unit tests (round-trip) and the BDD collector. The embedded
  OPEN / UPDATE / NOTIFICATION PDUs are **opaque, self-delimiting byte
  strings** to it (`BgpPdu`, validated on construction: marker and length), so
  the crate does not depend on `bgp-packet` — decoding an UPDATE needs the
  capabilities from the Peer Up OPENs, which is the reader's job. The parser
  is fed bytes we produced ourselves, but it is still written to the
  `isis-packet` standard: every length checked, no panics on short input.
  Three choices worth knowing when using it:
  * the V flag is never stored — the address of a `PerPeerHeader` says its
    family, `emit` writes the bit from it — so flags and address cannot
    disagree;
  * unknown message types (Route Mirroring included), TLVs, statistics, peer
    types and Peer Down reasons decode as `Unknown` with their bytes kept,
    so a reader steps over them;
  * a stream reader calls `BmpMessage::frame_len` to learn how many octets to
    wait for, then `BmpMessage::parse`.
* **`zebra-rs/src/bgp/bmp/`** — the sender:
  * `mod.rs` — `Bmp`, the BGP task's side: the staged and the running
    targets, and the Peer Up of every Established session.
  * `config.rs` — staged target configuration and the commit diff.
  * `event.rs` — `BmpEvent`, `BmpNotice`, and the building of a Peer Up and
    a Peer Down from a `Peer`.
  * `open_log.rs` — the OPENs of a peer's connections (§3.2.1).
  * `target.rs` — the per-target task: connect, backoff, encode, write;
    and `TargetHandle`, the BGP task's end of it, which holds the feed of
    the session that is up.
  * `loc_rib.rs` — the Loc-RIB's emulated peer (its OPEN, Peer Up, Peer
    Down) and the initial-dump cursor driven by the owning BGP task
    (*as built*; the plan called it `dump.rs`).
  * `adj_rib_in.rs` — the Adj-RIBs-In (phase 4): the log of what
    changed in the tables of what was received (`ReceivedLog`), and the
    work list of a session's initial dump (`AdjInDump`).
  * `update.rs` — the UPDATE of a Route Monitoring message, from a row
    (§3.7).
  * `tables.rs` — where the routes of each family are kept (phase 5c-1):
    a family is a table of IPv4 or of IPv6 prefixes (`ByAfi`), and what
    reads one is written once for both kinds (`TableKey`). Since phase
    5c-2 a family is one table or one per route distinguisher
    (`TableSet`), a route is named by both (`RouteKey`), and the shard
    notes which of the per-distinguisher tables changed (`VpnWatch`).
    Since phase 5c-3 what names a route is a trait (`RouteName`), and
    where a dump stands is a prefix key or an EVPN one (`Position`).
  * `evpn.rs` — EVPN (phase 5c-3, §3.7): the key of a route
    (`EvpnKey`), its NLRI from a row and for a withdrawal, the journal
    the Loc-RIB's EVPN tables keep (`EvpnJournal`), and the walk of the
    tables the dump is handed.
  * `held.rs` — what the families the BGP task holds itself have in
    common (phase 5c-4a): a key under a distinguisher (`RdKey`), the
    journal such tables keep (`Journal`), the tables a dump is handed
    (`Held`) and the walk of them (`walk`). EVPN and MUP are written
    over it.
  * `mup.rs` — MUP (phase 5c-4a, §3.7): the key of a route (`MupKey`),
    the family a route is of, its NLRI from a row and for a withdrawal,
    the two journals the Loc-RIB's MUP tables keep (`MupJournal`), and
    the walk of one family through the tables the two share.
  * `flowspec.rs` — Flow Specification (phase 5c-4b, §3.7): the family
    of a table, a flow specification as it is reported (`named`), the
    two journals (`FlowspecJournal`), and the Loc-RIB read as one route
    per flow specification (`selected`, `selected_after`,
    `selected_count`).
  * `link_state.rs` — BGP Link-State (phase 5c-4b, §3.7): the NLRI of
    an object, which is its key. The rest is `held.rs`.
  * `stats.rs` — the Statistics Reports (phase 5a, §3.10): what a report
    says of a neighbor and of the Loc-RIB, and the gather of a round from
    the shard workers (`StatsGather`).
  * `show.rs` — `show bgp bmp`.
  * *As built* in phase 5b-1 a `Bmp` is also what the task of a VRF holds
    (`BgpVrf::bmp`): the same type, made with `Bmp::of_a_vrf`, whose
    handles follow the default instance's targets (§3.9). Since phase
    5b-2 it runs the same upkeep, dump and Statistics Reports over the
    VRF's own tables.
* **`zebra-rs/yang/zebra-bgp-bmp.yang`** — the config augment (§4). The
  per-VRF opt-in is in `zebra-bgp-vrf.yang`, with everything else of a
  VRF.

### 3.2 Events and the tap

The BGP tasks hand the target tasks **structured events**, not encoded bytes:

```rust
pub enum BmpEvent {
    PeerUp(Box<BmpPeerUp>),     // header fields, endpoints, both OPENs
    PeerDown { peer: BmpPeerId, reason: BmpDownReason },
    Route {                      // attr None = withdraw
        peer: BmpPeerId, epoch: u32, view: BmpView,
        nlri: BmpNlri, attr: Option<Arc<BgpAttr>>, time: Option<SystemTime>,
    },
    EndOfRib { peer: BmpPeerId, epoch: u32, view: BmpView, afi_safi: AfiSafi },
    Stats { peer: BmpPeerId, stats: Vec<BmpStat> },
}
```

(A sketch. *As built*, the two session events carry the codec's own
messages, shared between the targets by reference:
`PeerUp(Arc<BmpPeerUp>)` — the `bmp_packet::PeerUp` with the peer's
`BmpPeerId` (`Neighbor(ident)` or `LocRib`) and its epoch — and
`PeerDown { id, down: Arc<bmp_packet::PeerDown> }`. A Peer Down is made
from the Peer Up it ends, so the two always name the same peer. The route
events are `Route(BmpRoute { peer, epoch, prefix, attr, nexthop6, time })`
and `EndOfRib { peer, epoch, family }`: no `view` yet, because the peer
says it — a Loc-RIB is a peer of its own; phase 4 adds the view for the
two Adj-RIB-Ins of one neighbor. `nexthop6` is the IPv6 next hop of an
IPv4 route learned with one (RFC 8950), which the row keeps beside its
attributes.)

* A route event is an NLRI and an `Arc<BgpAttr>` the RIB already holds, so a
  tap is a pointer clone. **Encoding happens in the target task**, off the BGP
  main loop.
* The tap is state on `Bgp` / `BgpVrf` (`Bgp::bmp`, *as built*). With no
  target configured it is one `is_active()` branch per site.
* Each target has a view/family filter; the tap checks it before building an
  event, so an unmonitored view costs nothing.
* **The BGP task never awaits a collector.** Sends are `try_send` on a bounded
  queue; what happens when it is full is §3.5.

#### 3.2.1 Peer Up and Peer Down *(as built, phase 2)*

* **One tap.** Every state change goes through `peer::fsm()`, whose one
  production caller (`Bgp::process_msg`) already keeps the state before the
  step. `Bgp::bmp_session_transition` runs after it: into Established is a
  Peer Up, out of it a Peer Down. `BgpTop` is not touched. A neighbor
  deleted while Established never takes that step — its `Peer` is dropped —
  so `remove_peer_full` and the interface-neighbor teardown call
  `Bgp::bmp_peer_removed`.
* **The OPENs.** The FSM kept neither: it built ours and handed it to the
  writer, and took the neighbor's apart. `Peer::open_log` (`OpenLog`) now
  keeps both, **by `ConnId`**, for the primary connection and the one
  parked for RFC 4271 §6.8, and forgets a connection once it owns no slot.
  Ours is recorded where it is built (`peer_send_open`,
  `start_collision_conn`). The neighbor's octets come from the reader in
  `Event::BGPOpenRaw`, sent just before `Event::BGPOpen`, so they are on
  record before the FSM can make the session Established on that OPEN. The
  Peer Up asks for the pair of `primary_conn_id`, which is the connection
  the session runs on however §6.8 was resolved. The log is kept whether or
  not a target is configured, because one can be configured later.
* **The NOTIFICATIONs.** `peer_send_notification` records what it sent in
  `Peer::notification_sent`; entering Established clears it, so at the end
  of a session it is the one that ended it. A received one is written out
  again from the parsed packet (it keeps code, subcode and data, so nothing
  is lost) before the FSM consumes the event.
* **The reason** (RFC 7854 §4.9), in this order: a NOTIFICATION we sent →
  1; `NotificationReceived` → 3; `ConnectionFailed` → 4; otherwise 2 with
  the FSM event — 10 for a hold timer that expired without a NOTIFICATION
  on record, 2 (ManualStop) for `clear`, shutdown, a configuration change,
  BFD or the interface going down and a deleted neighbor, 0 when nothing
  fits.
* **Not a BMP matter, but BMP shows it:** zebra-rs ends a session it
  clears or shuts down with `Event::Stop`, which sends **no NOTIFICATION**
  (no Cease / Administrative Reset or Shutdown, RFC 4486). Those sessions
  are therefore reason 2, and a zebra-rs neighbor that clears is reason 4.
  Sending the Cease would make them 1 and 3.
* A session whose OPENs are not on record is not reported up, and a session
  never reported up is never reported down.

### 3.3 Target task

One task per configured target:

1. **Connect**, bound to `source-address` when set. On failure, exponential
   backoff from `min-retry` to `max-retry` (defaults 30 s and 720 s).
2. Send **Initiation** (sysName = the configured hostname, sysDescr = the
   zebra-rs version string).
3. Tell the owning BGP tasks the target is up. They answer with Peer Up for
   every Established monitored peer (and the Loc-RIB emulated peer) and arm a
   dump cursor (§3.4).
4. Drain the queue: encode each event into BMP messages and write.
5. On a write error, EOF, or overrun (§3.5): close, tell the BGP tasks the
   target is down (they drop its cursors), back off, reconnect. A new session
   starts from a full dump — BMP has no resume.
6. On a configuration change that restarts the session: **Termination** with
   reason 0 (administratively closed). On delete of the target: reason 4
   (permanently administratively closed).

The read half is polled only to detect EOF; anything the station sends is
discarded.

*As built* (phase 2):

* **The queue belongs to a session, not to a target.** The task makes one
  when a session opens and hands its sender to BGP in the "up" notice
  (`BmpNotice::Up`); BGP drops it when the session ends. An event can
  therefore never be queued for one session and sent on the next.
* Targets and sessions are numbered from one process-wide counter, and a
  notice names both. One from a task that has since been replaced under
  the same name, or about a session BGP already gave up, is ignored.
* The Initiation is sent again on a session that is up when the host name
  changes (RFC 7854 §4.3).
* A connection attempt gives up after 30 s. TCP keepalive (60 s idle, 10 s
  interval) notices a station that vanished while there is nothing to send.
* The last write of a session — what was encoded, then the Termination —
  may take 2 s. On delete the task is detached to do it.
* An overrun closes with Termination reason 2 (out of resources).
* A change of `min-retry` / `max-retry` does not touch the session.

### 3.4 Initial table dump

The RIB is owned by the BGP tasks, so they walk it; the target task cannot.

* Each owning task keeps a **dump cursor** per target: a work list of
  `(peer, view, family)` tables and a position in the current one.
* A tick walks one chunk (default 1000 rows), emits `Route` events, and
  re-arms itself. At the end of each table it emits `EndOfRib`.
* **Pacing**: the target task publishes its queue depth in a gauge. A tick
  that finds the gauge over the high-water mark parks the cursor and re-polls
  after a short delay — exactly the `drive_sync_v4` / `peer.egress_depth`
  scheme the session-up dump already uses. The dump can therefore never
  overflow the queue by itself.
* **Live changes are not held back during the dump.** Dump rows and live
  events share one FIFO in the order the owning task saw the state, so the
  collector converges: a prefix behind the cursor is current, one ahead of it
  may be reported twice (the second report is the same state or newer), and a
  live withdraw for a prefix the cursor never reaches is a withdraw of
  something the collector does not hold, which it ignores.
* No snapshot of the table is taken, so a dump holds no memory beyond the
  cursor position. (Whether the position is a resume key or a key snapshot as
  in `Ipv4SyncCursor` depends on what `prefix_trie::PrefixMap` makes cheap —
  decided in the Loc-RIB PR.)
* At shards > 1 the pre-policy IPv4-unicast table is in the pool: its dump is
  a chunked gather modeled on `ShardMsg::DumpAdjInV4`. The post-policy and
  Loc-RIB dumps read main's replica.

*As built* (phase 3, the Loc-RIB):

* **The position is a resume key**: the last prefix sent
  (`DumpCursor`), and the next chunk is
  `PrefixMap::iter_from(&last, false)` — prefix-trie's cursor
  pagination, which goes on correctly when that prefix has since been
  removed. No key snapshot, so a dump of a full table holds one prefix.
* **No separate gauge.** The queue is a `tokio::mpsc` channel, whose
  sender knows its depth (`max_capacity() - capacity()`). The dump takes
  what is free below **half** of the queue, at most 1000 rows a tick; a
  tick that finds none parks, and the next look is 20 ms later. The other
  half is for the changes, which are not paced.
* The tick is a channel of its own on `Bmp` (`tick_rx`, one more arm of
  the BGP task's `select!`), one chain of wake-ups for all the dumps
  that run.
* The cursor lives with the session's feed in `TargetHandle`, so it is
  gone with the session, and a new session starts a new one.
* The End-of-RIB of a family is queued with the chunk that ends its
  table, also when that takes the queue one over half.

*As built* (phase 4a, the Adj-RIBs-In):

* **The work list is made when the session opens** (`AdjInDump`): the
  neighbors the session was sent a Peer Up for, each with its epoch and
  the families its session carries. It is walked in two parts. First
  what was received: one table per neighbor and family
  (`ShardAdjIn`), each closed by its End-of-RIB. Then what policy left:
  **one walk of the candidate table per family**, whatever the number
  of neighbors — a row is sent if its neighbor is on the list — and at
  its end one End-of-RIB per neighbor. A table per neighbor would walk
  the candidates once for each.
* The End-of-RIBs of that second part are as many as there are
  neighbors, so they are not put on top of a chunk that is full: when
  the routes left no room they get a tick of their own.
* **A neighbor on the list that went down, or came up again, is
  skipped** (the epoch says which session the list meant): its Peer
  Down took its tables, and its next session is told live.
* **A neighbor that comes up after the session opened is not dumped**
  and gets no End-of-RIB: its Adj-RIB-In is empty at its Peer Up and
  every route it sends is a change. RFC 7854 says nothing of an
  End-of-RIB there; forwarding the neighbor's own would be the way, if a
  station turns out to want one.
* The Adj-RIBs-In go first, then the Loc-RIB: one cursor at a time per
  session, sharing the half of the queue the dump may take.

*As built* (phase 4b, what was received of IPv4 at shards > 1):

* A neighbor's IPv4 Adj-RIB-In is then in parts, one a worker. **The
  dump asks the workers one after the other**, each for a chunk — the
  prefixes after a position, as many as the queue has room for
  (`ShardMsg::BmpAdjInV4`) — and waits for the answer instead of a
  tick. The position is a prefix *in that worker's part*; the next
  worker starts from its first; the End-of-RIB follows the last
  worker's last chunk. So the table is not sent in prefix order, which
  nothing asks for.
* **The answer comes among the worker's results**
  (`ShardOut::BmpAdjInV4`), not on a channel of its own as
  `DumpAdjInV4` answers `show`. A chunk and a change of the same prefix
  then reach the BGP task in the order the worker had them, and that
  is the whole of the ordering argument: a change the worker noted
  before the chunk arrives before it, one after it arrives after.
* An answer is taken only if the dump still waits for it (the target,
  its session, the neighbor whose table it is at, the worker it asked).
  If the neighbor is no longer the one the session was told of, the
  walk of its table stops there, as it does at N=1.
* `Adj-RIB-In: initial dump running|complete, N routes` in
  `show bgp bmp` counts both parts.

### 3.5 Backpressure

Three layers, weakest first:

1. **The dump is paced** by the depth gauge (§3.4).
2. **Live events** go through `try_send` on a bounded queue. Entries are
   pointer-sized, so the default bound can be generous (order of 10^5).
3. **Overrun → resync.** When `try_send` reports full, the tap marks the
   target overrun and stops feeding it. The target task closes the session and
   reconnects after backoff with a fresh dump. One stuck collector can never
   grow memory without bound or slow the BGP loop — the rule
   `bgp-egress-journal.md` §5 sets for a lagging egress consumer.

A reconnect costs a full dump, so a collector that keeps overrunning must not
be able to drive a dump loop: a session that ended in overrun, or lived less
than a minute, does not reset the backoff to `min-retry`.

State compression (a coalescing queue keyed by `(peer, view, prefix)`) would
make layer 3 rarer; it is deferred until a real collector shows the need (§9).

*As built* in phase 5a a round of Statistics Reports is outside all three
layers: it is a sample, not a change, so it is **skipped, never queued
late and never an overrun** (§3.10).

*As built* in phase 5b-2 layer 1 is shared: every instance that feeds a
session has a dump of its own, and **the dumps together stay within
half of the queue** (`DumpClaim`, §3.9).

### 3.6 Ordering and stale events

* All taps for an instance run on that instance's task, into one FIFO per
  target. Peer Up therefore precedes the peer's routes and Peer Down follows
  them without any extra mechanism.
* After Peer Down a collector discards the peer's routes, so **no withdraws
  are sent for a session that ended**; `route_clean` does not tap.
* At shards > 1 a pool result for a session that has since ended can reach
  main after its Peer Down. Every route event carries the peer's **session
  epoch** (bumped at each entry to Established); the target task drops an
  event whose epoch is not the one of the last Peer Up it sent for that peer.
* VRF peers and global peers come from different tasks, but they are disjoint
  `(peer type, distinguisher)` namespaces, so their relative order is free.

*As built* (phase 3): the epoch is one counter on `Bmp`, stepped for
every Peer Up made — a neighbor's, and the Loc-RIB's each time it is
announced on a session. The target task keeps, per session, the peers it
has sent a Peer Up for and not a Peer Down, each with its epoch and
per-peer header; a route or an End-of-RIB whose peer is not there, or is
there under another epoch, is dropped, and the others take their header
from that entry. Nothing in phase 3 can produce a stale route — the
Loc-RIB's events all come from one task in order — so the drop is tested
by feeding one; phase 4's pool results are what it is for.

*As built* (phase 4a): **`route_clean` holds both taps of the
Adj-RIBs-In suspended** (`BgpShard::bmp_adj_in_pause`) while it sweeps a
session that ended — the sweep takes each route out through the same
table calls a withdrawal does. At shards > 1 the workers sweep and
answer later, after the pause: the mirror notes those paths, and
`Bmp::adj_rib_in_upkeep` drops them because the neighbor is no longer
one a Peer Up is out for. The epoch at the target task is the second
line behind that. What is left: a neighbor whose next session is
Established before the workers have answered for the last one — the
station is then sent withdrawals of routes that session never
announced. It ignores them; closing that would take the session epoch
through the pool.

*As built* (phase 4b): **the epoch does go through the pool, for what
was received.** The workers are told the epoch of each Peer Up
(`ShardMsg::BmpPeer`, broadcast at the FSM step, before anything the
session sends is dispatched) and forget it at `PeerDown`. A change a
worker notes carries the epoch it holds for the neighbor; one of a
neighbor it holds none for is not handed over; and
`Bmp::adj_rib_in_upkeep` drops one whose epoch is not that of the Peer
Up that is out. So nothing a worker says of a session that is over is
reported under the next. What is left as it was: the *post-policy*
withdrawals above, which come from the mirror and carry no epoch.

### 3.7 UPDATE synthesis

Route Monitoring carries UPDATEs **generated from RIB rows**, for the dump and
for live changes alike — one encoder, one code path (§8, decision 3).

* Built with the existing `bgp-packet` emitters (`UpdatePacket` and its
  `pop_*` methods), which already cover every family.
* **Always 4-octet AS**, A flag 0, no AS4_PATH / AS4_AGGREGATOR
  (RFC 7854 §4.2 allows reformatting regardless of the session).
* **ADD-PATH**: an Adj-RIB-In UPDATE carries path identifiers exactly when the
  session negotiated ADD-PATH receive for the family, so a collector that
  decodes with the capabilities from the Peer Up OPENs reads it correctly.
  The Loc-RIB reports the best path only at first, so its fabricated OPEN has
  no ADD-PATH capability.
* Each PDU stays within 4096 bytes whatever the session negotiated.
* The target task may pack consecutive NLRI that share an attribute pointer
  into one UPDATE — the dump produces long runs of them. An optimization, not
  required for correctness.
* **Timestamp**: wall-clock time at the tap for live events; 0 (unavailable)
  for dump rows, because `BgpRib` records no receive time.

*As built* (phase 3, `update.rs`): one prefix per UPDATE, **no packing
yet** — the dump of a full table is a million small messages, and packing
is the optimization named above. An IPv4 route goes in the NLRI field
with NEXT_HOP (`0.0.0.0` for a route originated here); one learned with
an IPv6 next hop (RFC 8950) goes in MP_REACH_NLRI with that next hop, and
the Loc-RIB's fabricated OPEN carries the Extended Next Hop capability
whenever IPv4 is monitored so that a station can read it. An IPv6 route
goes in MP_REACH_NLRI (`::` when originated here). The End-of-RIB is the
empty UPDATE for IPv4 and the empty MP_UNREACH_NLRI for IPv6
(RFC 4724 §2).

*As built* (phase 4a): a neighbor's routes go under **the per-peer
header of its Peer Up** — both RIBs, the L flag set on what policy left
— and the same encoder. The path identifier is written **exactly when
the session negotiated ADD-PATH receive for the family, a zero
included** (`PeerFamilies::path_id`): the station decodes by the two
OPENs of the Peer Up, and would misread either the presence or the
absence of four octets. The families a session carries, and which of
them have path identifiers, are recorded with the Peer Up
(`PeerFamilies`), not read from the peer when a route is sent — the
peer may have re-negotiated by then.

*As built* (phase 5c-1): **a route says its family** (`BmpRoute::family`)
— until then it was read off the prefix, which a labeled route shares
with a unicast one — and a labeled one carries its label. Labeled
unicast is sent as RFC 8277 has it: MP_REACH_NLRI of SAFI 4 for both
address families, the label in front of the prefix, the next hop in the
attribute and no NEXT_HOP beside it (RFC 4760 §3). An IPv4 labeled route
has a 4-octet next hop, or 16 octets when it was learned with an IPv6
one (RFC 8950; the Loc-RIB's OPEN has the Extended Next Hop capability
for each IPv4 family monitored); an IPv6 one has 16 octets, an IPv4
next hop written IPv4-mapped (RFC 4798). A withdrawal is MP_UNREACH_NLRI
with the label field `0x800000` (RFC 8277 §2.4), the End-of-RIB the
empty MP_UNREACH_NLRI of the family. Three decisions:

* **The Loc-RIB reports the label the path was learned with**
  (`BgpRib::label`), implicit null for a route originated here — the
  label of the forwarding entry — and not the label the router binds
  when it passes the route on (`local_label`): that one is what a
  neighbor is sent, and belongs to the Adj-RIB-Out (phase 6).
* **A label that changes is a change.** The journal of selected paths
  compared attributes, next hop and origin; it compares the label too
  (`same_selected`), and the log of what was received notes a route that
  comes again with another label.
* **A VRF has no labeled family** (`BmpInstance::holds`): its Loc-RIB is
  announced with the unicast families of the target alone, and not at
  all when there is none.

The taps are the same two as for unicast (§3.8): the tables' journals,
which `v4lu` and `v6lu` have like every `LocalRibTable`, and the log of
what was received, written where the labeled Adj-RIBs-In are
(`adj_in_add_v4lu` and its three siblings). Labeled routes are handled
by the main task at every shard count, so nothing is gathered from the
workers.

*As built* (phase 5c-2): **a route is a prefix under a route
distinguisher** (`RouteKey { rd, prefix }`, `rd` being `None` outside
the VPN families): `BmpRoute`, the log of what was received and the
position of every dump name a route that way. VPN is sent as RFC 4364
§4.3.4 has it: MP_REACH_NLRI of SAFI 128 for both address families, the
length counting the label and the distinguisher (24 + 64 bits), then
label, distinguisher, prefix. The next hop has a distinguisher of zero
in front (RFC 4364 §4.3.2): 12 octets for an IPv4 one, 24 for an IPv6
one — which a VPN-IPv4 route may have (RFC 8950) and a VPN-IPv6 route
always has, an IPv4 next hop written IPv4-mapped (RFC 4659 §3.2.1). A
withdrawal is MP_UNREACH_NLRI with the label field `0x800000`, the
End-of-RIB the empty MP_UNREACH_NLRI of the family. The decisions:

* **The tables of a VPN family are one per distinguisher**
  (`BgpShard::v4vpn`, `ShardAdjIn::v4vpn` and the IPv6 two), and BMP
  reads them as one (`TableSet::PerRd`, `tables::walk`): distinguisher
  after distinguisher, the prefixes of each in order. Where a dump
  stands is a `RouteKey`, not a place in a table, so a table that comes
  or goes between two chunks is no matter: the walk goes on behind the
  key.
* **The journals stay with each table, and the shard notes which tables
  changed** (`VpnWatch`): a turn's upkeep reads the tables touched in
  that turn and no other, so a router with ten thousand distinguishers
  does not look at ten thousand journals each time one route changes. A
  table made while the family is watched is watched from its first
  route, and one made while the Adj-RIBs-In are swept (`pause`) is
  silent like the rest. Every place that makes a VPN table goes through
  `BgpShard::vpn4` / `vpn6` — next-hop tracking did not, and would have
  made a table nobody watched.
* **The Loc-RIB reports the label of the row** (`BgpRib::label`), as for
  labeled unicast: the label the PE bound for a route learned from it,
  the VRF's label for a route a VRF exports, and not the transit label
  of Inter-AS option B (`local_label`), which is the Adj-RIB-Out's. **A
  row without a label is written with label 0**: that is what the
  router's own sender writes for a route exported over SRv6
  (`vpnv4_service_label`), and a station should read in the Loc-RIB
  what a neighbor reads. RFC 9252 §5.1 has implicit null there when the
  SID is not transposed; if the sender changes, this follows.
* **The next hop is the row's** (`BgpRib::nexthop`), else the
  attributes'. For a route a VRF exports that is the router-id
  (VPN-IPv4) or `::` (VPN-IPv6), or the locator's address over SRv6:
  the address a neighbor is told is written per neighbor, when the
  route is sent. **A next hop that changes is a change**: the journal
  of selected paths compares it too (`same_selected`), since for a VPN
  row it is not in the attributes.
* **A VRF has no VPN family** (`BmpInstance::holds`, as for labeled
  unicast): the VPN table is the default instance's. What a VRF exports
  is in it under the VRF's distinguisher whether or not the VRF reports
  to the target, and the peer distinguisher of the header stays zero —
  the distinguisher of a VPN route is in its NLRI.

The taps are the two of §3.8 again: the journals of the per-distinguisher
tables, and the log of what was received, written where the VPN
Adj-RIBs-In are (`adj_in_add_v4` / `adj_in_remove_v4` with a
distinguisher, `adj_in_add_v6vpn` / `adj_in_remove_v6vpn`). VPN routes
are handled by the main task at every shard count.

*As built* (phase 5c-3): **an EVPN route is the key of its route type
under a route distinguisher** (`EvpnKey { rd, prefix: EvpnPrefix }`),
and the first family whose routes are no prefixes. What names a route
became a trait (`RouteName`, of `RouteKey` and `EvpnKey`), the NLRI of a
`BmpRoute` an enum (`BmpNlri::Prefix` / `Evpn`), and where a dump stands
a `Position` of either kind; the journals, the log of what was received
and the dump are written over the trait. EVPN is sent as RFC 7432 §7
has it: MP_REACH_NLRI of AFI 25 / SAFI 70, the next hop 4 or 16 octets
with no distinguisher in front, the NLRI of the route type from the
codec (`EvpnRoute::nlri_emit`), a path identifier in front where the
session has them — written here, a zero included, since the codec
writes one only when it is not zero. A withdrawal is MP_UNREACH_NLRI,
the End-of-RIB the empty one of the family. The decisions:

* **The NLRI is put together from the row** (`evpn::announced`, which is
  `evpn_route_from_row`, the function the router's own sender uses): the
  key, and what the row keeps of the NLRI beside it — the label of an
  Ethernet A-D route, the Ethernet Segment and the two labels of a
  MAC/IP route, the Ethernet Segment, gateway and label of an IP Prefix
  route, the flags (and the maximum response time) of the RFC 9251
  routes. **A change in one of them is a change**: the journals compare
  them (`same_evpn_selected`, `same_evpn_candidate`) beside what
  `same_selected` compares, since none is in the attributes.
* **A withdrawal has zero in every field that is no part of the key**
  (`evpn::withdrawn`). The router's own withdrawal of a MAC/IP route
  writes a VNI it derives from the distinguisher into the label field;
  BMP writes zero. A receiver matches a withdrawal on the key (RFC 7432
  §7), the path that had the label is gone, and a number read off the
  distinguisher is no label of any path.
* **A row without a next hop says `0.0.0.0`.** Every EVPN row in the
  tree has one (`BgpNexthop::Evpn`), an originated one the VTEP or the
  router-id; the fallback is there so that a row that has none is told
  rather than dropped.
* **The tables are the BGP task's, and they keep a journal**
  (`LocalRib::bmp_evpn`, an `EvpnJournal` of the selected routes and of
  the candidate paths). EVPN is not in the shard: its Loc-RIB is
  `LocalRib::evpn`, a table per distinguisher with no journal of its
  own. Every write of it goes through three functions of `LocalRib` —
  `update_evpn`, `remove_evpn`, `select_best_path_evpn` — and those note
  the change; `Bmp::evpn_upkeep` reads the journal after the shard's
  upkeep, each turn. A neighbor's Adj-RIB-In (`peer.adj_in`) is written
  in two places of the receive path, `route_evpn_update` and
  `route_evpn_withdraw`, which tell the log the other families share
  (`ReceivedLog::added_evpn` / `removed_evpn`). The sweep of a session
  that ends pauses both the log and the journal of candidate paths, as
  it does for the other families — the Peer Down takes the neighbor's
  two RIBs — and leaves the journal of selected routes recording: the
  Loc-RIB's peer stays up and is sent the withdrawals.
* **The dump is handed the tables** (`Ribs { shard, evpn }`, the second
  being `EvpnTables` over `LocalRib::evpn` and the peers): it walks them
  distinguisher after distinguisher, within one in the order of
  `EvpnPrefix` — route type, then key (`evpn::walk`) — a chunk at a
  time, and goes on behind the key it stopped at, whether or not that
  route is still there.
* **The routes the router originates are in the Loc-RIB** like a
  neighbor's: they are rows of the same tables.
* **A VRF has no EVPN family** (`BmpInstance::holds`): the table is the
  default instance's, and the IP Prefix route a VRF originates is in it
  under the VRF's distinguisher.
* **Pre-policy follows the table, and for EVPN the table does not keep
  what the router turns down.** `route_evpn_update` stores the row in
  the Adj-RIB-In and then, where inbound policy denies the route or its
  next hop is one of the router's own VTEPs, withdraws it again
  (`route_evpn_withdraw`). So `received-routes` does not list such a
  route, and BMP — which reports the table (§3.8) — announces it in the
  pre-policy view and withdraws it at once. The other families keep the
  row. This is a property of the EVPN receive path, not of BMP: if the
  row is kept there one day, the view follows without a change here. A
  unit test pins what a station is sent today.

One defect of the receive path came out of it and is fixed with the
phase: the Flags octet of a received Selective Multicast Ethernet Tag
route (type 6) was not kept on the row — the two Synch types' was — so a
reflected SMET route, and BMP, said flags 0.

*As built* (phase 5c-4a): **MUP is two families in one set of tables.**
`LocalRib::mup` and a neighbor's `adj_in.mup` are a table per route
distinguisher keyed by `MupPrefix`, which holds IPv4 MUP and IPv6 MUP
routes together; a station is promised each family by itself (its own
MP capability in the Loc-RIB's OPEN, its own End-of-RIB, its own
statistic). So there are two `BmpFamily` values, `MupV4` and `MupV6`,
and one key type, `MupKey` (`RdKey<MupPrefix>`, the third `RouteName`
and the third `Position`). What EVPN had of its own and MUP needs too
moved to `held.rs`. The decisions:

* **One name in the configuration, `mup`, for both** — the name
  `router bgp afi-safi` has, where it is both too
  (`BmpFamily::named_with`). A target is shown the two or neither, a
  view at a time, and `show bgp bmp` lists the name once
  (`BmpTargetConfig::monitored_names`). Underneath, everything a
  station is told of stays per address family.
* **A route is of the family of the address its key has**
  (`mup::family`, which is `MupPrefix::afi`): the prefix of an ISD or
  an ST1, the address of a DSD, the endpoint of an ST2. One of a route
  type the router does not know has no address the router reads, and is
  IPv4 MUP — as the router's own sender writes it — whichever family it
  came in. The dump of a family walks the shared tables and passes the
  routes of the other by (`held::walk` with a filter); the journal is
  two (`MupJournal { v4, v6 }`), so that a family nobody is shown
  notes nothing.
* **The NLRI is put together from the row** (`mup::announced`, which is
  `MupPrefix::to_route_with`, the function the router's own sender
  uses): the key and, for a Type 1 Session Transformed route, the
  tunnel the row keeps beside it (`BgpRib::mup_st1`: TEID, QFI,
  endpoint, source). **A change of the tunnel is a change**
  (`same_mup_selected`, `same_mup_candidate`): it is in no attribute.
  What the router does not keep is not said as it came: the
  architecture type is always 3GPP-5G, and the endpoint length of an
  ST2 is the whole one (64 or 160 bits).
* **A withdrawal has zero where the tunnel was said**
  (`mup::withdrawn`, which is `MupPrefix::to_route`).
* **The next hop is the one in the row's attributes** (`BgpNexthop::
  Ipv4` or `Ipv6`), of either kind whatever the family: an IPv4 MUP
  route over SRv6 has an IPv6 one, and the Loc-RIB's OPEN says that it
  may (RFC 8950; `fabricated_open` does so for every IPv4 family). **A
  row without one says the unspecified address of the route's family.**
* **The tables keep a journal as the EVPN ones do**
  (`LocalRib::bmp_mup`): every write of `LocalRib::mup` goes through
  `update_mup`, `remove_mup` and `select_best_path_mup`, which note the
  change for the family of the route; `Bmp::held_upkeep` — which was
  `evpn_upkeep` — reads the journals of both kinds of table each turn.
  A neighbor's Adj-RIB-In is written in `route_mup_update` and
  `route_mup_withdraw`, which tell the log (`ReceivedLog::added_mup` /
  `removed_mup`); the sweep of a session that ends pauses the log and
  the journals of candidate paths.
* **MUP has no inbound policy**, so the post-policy view says what the
  pre-policy one does; and **what the router does not take is in no
  table** — a Type 2 route without a TEID, which the receive path
  treats as withdrawn before it stores anything — so nothing is said of
  it. This is where MUP differs from EVPN, whose refused routes pass
  through the Adj-RIB-In.
* **A VRF has no MUP family** (`BmpInstance::holds`). The task of a VRF
  does hold a `LocalRib::mup` — the copy of the routes the VRF imports,
  written beside the three functions and so with no journal — and none
  of it is the VRF's own: each is a route of the default instance's
  tables and is reported there.

*As built* (phase 5c-4b): **Flow Specification and BGP Link-State are
tables without a distinguisher.** `LocalRib::flowspec_v4` /
`flowspec_v6` and `LocalRib::bgp_ls` are tables of candidates and
selected rows keyed by the NLRI itself (`FlowspecNlri`, `BgpLsNlri`:
the fourth and fifth `RouteName` and `Position`), written through
wrapper functions — the shape of EVPN and MUP with one table where
those have one per distinguisher, so `held.rs` has what both need and
a walk of one table (`walk_one`). There are three `BmpFamily` values,
`FlowspecV4`, `FlowspecV6` and `LinkState`, under the names a neighbor's
`afi-safi` has: `flowspec-ipv4`, `flowspec-ipv6`, `link-state`. The
decisions:

* **A flow specification is reported without the path identifier of
  its key** (`flowspec::named`). `FlowspecNlri` carries the identifier
  the route was received with (`id`), and the tables are keyed by it:
  the two paths of a neighbor that sends identifiers are two rows. To a
  station the route is the components, and the identifier of a
  neighbor's path goes in front of the NLRI as for every family —
  written once, by `update.rs`, never by the NLRI's own emitter.
* **The Loc-RIB has a flow specification once.** The key of the Loc-RIB
  table has the identifier too, so the same flow specification held
  under two identifiers is two rows there, each with a selected path —
  and a Loc-RIB has no identifier to tell them apart with. A station is
  sent the flow specification with the path of the lowest identifier
  (`flowspec::selected`, which the changes are read through), the dump
  passes the other rows by (`selected_after`), and the statistic counts
  it once (`selected_count`). Withdrawing one of the rows therefore
  withdraws nothing while another is left: the station is sent the
  path that now is the lowest. A change to a row that is not the
  lowest may say the unchanged route again; it never says a wrong one.
  That the Loc-RIB selects under each identifier is the router's
  behaviour, which BMP reads and does not change.
* **It has no next hop** (`Nexthop::None`): MP_REACH_NLRI with a next
  hop of length zero, and no NEXT_HOP attribute beside it whatever the
  path's attributes hold. The Loc-RIB's OPEN does not say an IPv4 flow
  specification may have an IPv6 next hop (`fabricated_open` leaves
  SAFI 133 out of the extended next hop capability).
* **Validity is not membership.** A flow specification that does not
  pass validation (RFC 9117) is in the Adj-RIB-In and may be the
  selected path; it is reported in both. `flowspec_revalidate` moves no
  row, so it tells BMP nothing.
* **A Link-State object is its NLRI, whole** (`BmpNlri::LinkState`),
  announced and withdrawn alike; what it is like is in the BGP-LS
  Attribute (`attr.bgp_ls`, type 29), which goes out with the path's
  attributes. **A change of the Attribute alone is a change**: it is
  part of the attributes the comparison of two rows reads.
* **The next hop of a Link-State route is the one in the row's
  attributes**, IPv4 or IPv6. An object the router originates
  (`route_bgpls_originate`, from the IS-IS producer by way of
  `Message::BgpLs`) has none and says `0.0.0.0`; it is under
  `ORIGINATED_PEER`, so in no neighbor's RIB. Found with this phase
  and fixed in it, outside BMP: the row of an originated object had an
  AS path of one AS_SEQUENCE with no AS in it (`As4Path::from(vec![])`),
  which an internal neighbor — and a station — was sent as a zero Path
  Segment Length, a malformed AS_PATH (RFC 7606 §7.2). It has a path
  of no segment now (`As4Path::new()`), as the egress already gave a
  row without one.
* **The path identifier rule is the general one.** A neighbor whose
  session negotiated ADD-PATH receive for the family has an identifier
  in front of each NLRI, as its OPENs say. For Link-State that is
  always zero: the router reads no identifier in that family.
* **Neither family has an inbound policy**, so the post-policy view
  says what the pre-policy one does.
* **The tables keep a journal as the EVPN and MUP ones do**
  (`LocalRib::bmp_flowspec`, `bmp_link_state`): `update_flowspec`,
  `remove_flowspec`, `select_best_path_flowspec` and the three of
  BGP-LS note the change. A neighbor's Adj-RIB-In is written in the
  receive path of each family, which tells the log by the route's name
  (`ReceivedLog::added_named` / `removed_named`, over `RouteName`);
  the sweep of a session that ends pauses the log and the journals of
  candidate paths.
* **A VRF has neither family** (`BmpInstance::holds`).

**SR Policy and route target membership are left out** (decided
2026-12-08). **SR Policy** is kept as decoded candidate paths
(`SrPolicyDb`), without the attributes, the next hop or the path
identifier it came with, and with no table per neighbor; **route
target membership** is a set of route targets per neighbor, with no
rows. Neither can be sent as the UPDATE it was without keeping more
than is kept today, and a route put together from what is left would
tell a station something no neighbor said. So neither is a name of
`afi-safi` under a target, a session that carries them is reported
with its OPENs as any other, and the Statistics Reports do not count
them. Reporting them is its own piece of work — keeping the rows —
if a station needs it.

### 3.8 Where each view is tapped

Definitions first, so each view is testable against a `show` command:

* **Pre-policy Adj-RIB-In** = the peer's Adj-RIB-In rows, as
  `show bgp neighbor X received-routes` renders them. Whatever the receive
  path drops before storing a row (malformed, treat-as-withdraw) is not in the
  view.
* **Post-policy Adj-RIB-In** = the peer's candidate rows in the Loc-RIB.
* **Loc-RIB** = the selected path per prefix, including locally originated
  routes.

| View | Live tap | Dump source |
|---|---|---|
| Loc-RIB | where a best-path delta is reduced on main: `selected` non-empty = announce the first row, empty = withdraw | `LocalRibTable.1` (main's replica at shards > 1) |
| Adj-RIB-In post-policy | the same reduce: `added` = announce; rows of that `ident` in `replaced` with no `added` = withdraw. Where main computed the decision itself, the tap can read it directly | candidate rows of the peer in `LocalRibTable.0` (replica at shards > 1) |
| Adj-RIB-In pre-policy | where main hands a received route or withdraw to the shard (`route_ipv4_update`, `route_ipv4_update_batch`, `route_ipv6_update`, …) — the pre-policy attribute is in hand there at every shard count | `ShardAdjIn` (a pool gather at shards > 1); `peer.adj_in` for the main-owned families |
| Adj-RIB-Out post-policy | where an `adj_out` row is recorded — main, the per-peer egress task, or the group egress engine | the same `adj_out` owner |
| Adj-RIB-Out pre-policy | derived from the Loc-RIB by peering type | — |

Notes:

* **Every tap for the first three views is on the main task**, at every shard
  count. The pool already returns the accepted row (`added`) and the displaced
  rows (`replaced`) with the source `ident`, which is all the post-policy view
  needs. No shard thread has to know about BMP. `BestPathV6.added` is `None`
  for IPv6 unicast today; that family is not pool-dispatched, so main has the
  decision, but filling `added` there too would give one tap site for both.
* A route denied after having been accepted produces a delta with the removed
  row, hence a post-policy withdraw. A route denied on first sight produces no
  delta and no event — correct, it was never announced post-policy.
* **The Loc-RIB choke point is the first task of the Loc-RIB PR.** Best-path
  changes come from received routes, withdraws, session teardown, origination
  (`network`, redistribute), NHT flips, soft-in replays and VRF import. The
  hypothesis is to tap the advertise fan-out entries (`route_advertise_to_peers`,
  `route_advertise_batch`, the v6 / labeled / VPN / EVPN siblings), which every
  change that peers must hear about already reaches; the alternative is the
  table mutation itself. A parity test settles it: after churn, the collector's
  Loc-RIB must equal `show bgp`. Three edge cases to pin there:
  * a best path whose next hop is unreachable — not in the Loc-RIB view;
  * `suppress-fib-pending` — report at selection, not at the FIB ack;
  * multipath members — best path only until a path-status encoding exists.
* **Adj-RIB-Out is last** because of its three owners, and because the group
  engine applies split horizon at fan time rather than storing it per member.

*As built* (phase 6a) — **the Adj-RIB-Out tap is the table too**, for the
one owner that is the BGP task:

* **Where the tables are.** `Peer::adj_out` on the BGP task holds every
  family. The two opt-in egress models move the **IPv4 unicast** table
  alone: the per-peer egress task (`router bgp sharding peer-sharding`,
  `ZEBRA_BGP_PEER_TASK`) keeps one per neighbor, the per-group task
  (`ZEBRA_BGP_EGRESS_GROUP_TASK`, no configuration leaf) one per update
  group with split horizon applied at fan time. Under either, the BGP
  task's `adj_out.v4` is a shadow that is not kept. Shard workers hold no
  Adj-RIB-Out at any shard count; a VRF's task holds those of its own
  neighbors.
* **A row is the Loc-RIB's path with the attributes that go out**: the
  ones the per-peer transform and outbound policy left, next hop
  included. Not in the row: the IPv6 next hop of RFC 8950 toward a
  neighbor on an interface (`Peer::enhe_next_hop`, added when the
  UPDATE is encoded), the label a VPN route goes out with (computed at
  the send), and the path identifier on the wire, which is the row's
  `local_id` when the session sends them.
* **A defect found on the way, and fixed first** (a commit of its own):
  the rows are keyed by the Loc-RIB's `local_id`, and the writers used
  `add`, so for a neighbor without ADD-PATH a best path that moved to
  another candidate was put *beside* the one it replaced.
  `advertised-routes` listed both, and whatever sends the table again
  sent both. Every writer now records with the neighbor's ADD-PATH
  state (`AdjRib<Out>::record_out`): one row for a prefix without it.
  The two egress engines had the same fix in July; their
  `record_adj_out` still uses `add` and was left alone.
* **The tap** is a journal in `AdjRibTable<Out, P>` (`SentJournal`): the
  `(prefix, local_id)` of every row `add`, `record_out` or `remove`
  puts in, replaces with one that says something else, or takes out —
  the wildcard `remove(prefix, 0)` included. It exists only while a
  target is shown the family's view (`Bmp::watch_sent`, at each commit
  and at each session's start), and raises one flag shared by all
  tables, so a turn in which no Adj-RIB-Out changed costs one load.
  `Bmp::adj_rib_out_upkeep` reads the journals once per turn and
  reports each path as it is then (`adj_rib_out::changes`): for a
  neighbor that is sent path identifiers every `(prefix, local_id)` by
  itself, otherwise the prefix once.
* **What "the same" is** for a row that replaces another: the same
  attributes (which hold the next hop) and the same label. Which
  candidate of the Loc-RIB the path is does not show on the wire.
* **The session's start and end.** `route_clean_sweep` empties the
  tables through `AdjRibTable::clear`, which empties the journal: the
  Peer Down says it all. At the step that takes a session to
  Established the journal starts from nothing and everything the table
  holds already is noted (`Bmp::sent_session_starts`): the session-up
  sync may have written before the hook runs, and a neighbor that comes
  up has no dump.
* **The dump** is one more `AdjInDump`, with `DumpStep::Sent` steps,
  behind that of the Adj-RIBs-In (`Feed::adj_out`): a neighbor and a
  family at a time, by prefix, read from `Held::peers`, closed by an
  End-of-RIB. It shares `DumpClaim` with the others.
* **RFC 8950.** `adj_rib_out::path` gives a route of an
  `interface-neighbor` the next hop the session has now: the link-local
  address (16 octets), or the global and the link-local one (32 —
  `update.rs` writes both). `EnheNextHop::Missing` reports nothing: the
  router holds such routes back. `Bgp::enhe_catch_up_v4` sends the
  neighbor its table again when the next hop comes or changes, and
  notes the whole table for the station (`AdjRibTable::note_all`).
* **Withheld** in 6a: the IPv4 unicast view under either opt-in egress
  model (`adj_rib_out::held_here`): no route, no End-of-RIB, and a line
  in `show bgp bmp`. Reported since 6c, by the egress task. In 6a the
  flag under a family other than IPv4 and IPv6 unicast was not staged,
  and logged; since 6b it is taken under every family.
* **Not as the RFC has it, and known**: a row is written when the route
  is *queued* for the neighbor, up to the MRAI before its UPDATE leaves
  (and the IPv4 dump of a new session at shards > 1 writes its rows
  after the bytes); AS numbers are written with four octets whatever
  the session negotiated, as in the other views; the End-of-RIB the
  router sends the neighbor is not passed on; a route put in and taken
  out again within one turn is reported as a withdraw alone; a dump
  taken while an `interface-neighbor` has no next hop reports nothing
  of IPv4, though the neighbor may still hold what it was sent before.
* **A burst.** A neighbor that comes up with a full table, or whose RFC
  8950 next hop changes, has its whole Adj-RIB-Out noted at once. Past
  the queue's bound that is an overrun and a resync (§3.5), as a full
  table withdrawn from the Loc-RIB in one turn is.

*As built* (phase 6b) — **the Adj-RIBs-Out of the other families**:
labeled unicast, VPN, EVPN, MUP, Flow Specification and BGP Link-State,
read the way 6a reads the two unicast ones.

* **One table type.** `AdjRibTable<D, P>` is generic over its key, and
  the EVPN, MUP, Flow Specification and Link-State tables — four copies
  of it before — are aliases. Every Adj-RIB-Out table therefore has
  6a's journal (`add`, `record_out` and `remove` note what they change,
  `same_sent` tells a row sent again as it is), and `same_sent` now
  compares all a row says of its NLRI: the labels, the ESI, the EVPN
  gateway, the SMET fields and a MUP session's tunnel.
* **The tables that are one per distinguisher** (VPN-IPv4, VPN-IPv6,
  EVPN, MUP) are a `SentByRd<P>`: the `BTreeMap` of 6a behind a wrapper
  that reads as the map (`Deref`) and is written through `table(rd)` —
  which gives a table made later the watch the family has, and marks it
  written — or `get_mut(&rd)`, which makes none. `take_noted` reads
  only the tables written since the last turn. `AdjRib::remove` and
  `contains_key` no longer make an empty table for a distinguisher
  they are asked about.
* **What a row does not say is read from where the sender reads it.**
  The label of a VPN route is not on its row (the row keeps the label
  the route was learned with): `adj_rib_out::SentAs` holds the
  neighbor's `Vpnv4LabelRule` — the rule `vpnv4_service_label` sends
  by, split out of it — and calls `vpnv6_service_label` with the row's
  own attributes for VPN-IPv6, as the sender does. A labeled-unicast
  row is the advertised form already, an EVPN row has all its NLRI
  says, a flow specification has no next hop.
* **Two writers now keep the next hop on the row.** A MUP route and a
  Link-State object go out with their next hop in MP_REACH_NLRI and
  none among the attributes, and their rows had none: `mup_adj_out_attr`
  and `bgpls_send_reach` write it into the row's attributes (the
  UPDATE's are as before). No other reader of those rows reads the
  attribute's next hop.
* **MUP's two families share the tables**, as its Adj-RIBs-In do: a
  noted key is of the family `mup::family` says, the tables are watched
  while either family is shown, and the dump walks them once for each.
* **Statistics.** `stats::sent` counts every family the session carries
  (17), and their sum (15) is the total for every session — but one
  whose IPv4 unicast table an egress task holds.
* **Known, and left**: the label of a VPN route is worked out when it
  is reported, from the neighbor's knobs as they are then — a knob
  changed without the route being sent again reports the new label for
  a route the neighbor holds under the old one, until it is sent; the
  VNI of an EVPN MAC/IP route falls back to the route target in the
  row's attributes, which are the ones outbound policy left, so a
  policy that rewrites route targets could make the VNI reported
  differ from the one sent; route target membership and SR Policy are
  not reported (§9).

*As built* (phase 6c) — **an egress task reports the table it holds**
(`bmp/egress.rs`), in the shape of phase 4b: the owner says what
changed, and the BGP task (or a VRF's) does the reporting.

* **Who is followed.** `Peer::bmp_sent` (`SentFollow`: the epoch of
  the Peer Up and whether a target is shown IPv4 `adj-rib-out-post`)
  is set by `Bmp::follow_sent` at the session's Peer Up, after a
  change of targets (`watch_sent`) and dropped at Peer Down. It rides
  in every `SyncCtx` (`bmp_sent: Option<SentTap>`, with the instance's
  queue), so the `AddMember` / `Refresh` deltas carry it, and goes on
  its own as `BmpTap { all }`. The per-group engine keeps one per
  member in the member's ctx.
* **The changes.** Each write of the task's table is bracketed by
  `SentLog::before` / `after`, which compare what the prefix says (id,
  source member, interned attr) and note the paths that differ, with
  the member the path came from *before*. `SentLog::report` resolves
  the notes against the table as it is then, per member that is
  shown: told a path it holds now when it changed or the member did
  not hold it before (it was that member's own), told the withdrawal
  of one it held and no longer does. Split horizon is the filter
  `row.ident != member`, the engine's own fan-time rule. A member that
  joins a group, a session that begins (`BmpTap { all: true }`), and
  `enhe_catch_up_v4` (`sent_again_v4`) walk the whole table for that
  member, a report at a time (`REPORT_MAX` = 256 paths).
* **Back-pressure.** The task sends on the instance's bounded queue
  with `reserve_owned`, polled in its `select!` *after* the deltas
  (`biased`): it never blocks its egress on BMP, and what it says is
  read from the table when it is sent, so a late report is current.
* **The dump.** `DumpJob::Sent` for IPv4 when `egress::holder` finds
  the neighbor's group task or PET: `BmpDump { after, max = room }`;
  the job is `asked` until `SentNote::Chunk` comes back
  (`Bmp::sent_chunk` → `dump_sent`). The question is queued with the
  changes and answered first, so no change read earlier arrives after
  a chunk read later. A question dropped unanswered (`SentAnswer`'s
  `Drop`: the task went away) answers `None`; the dump un-asks and the
  next tick asks whoever holds the table then, or reads it empty.
* **The counts.** `SentCount` (a mutex the task writes, the BGP task
  reads): the paths of the table and, per source member, its own;
  a member is sent `total − own`. Counted while any member has a tap,
  rebuilt from the table when counting starts. `stats::sent(peer,
  egress::count(..))`: `Some(None)` — a task holds it and has not
  counted yet — leaves IPv4 and the total out of that report.
* **Stale notes.** Every `SentV4` carries the epoch it was made under;
  `Bmp::sent_changes` drops one whose epoch is not the neighbor's Peer
  Up now.
* **`held_here` stays** for one thing: the BGP task's own `adj_out.v4`
  is a stale shadow under those models and is never watched. The
  dump, the counts and the tap key on `egress::holder`, not on the
  process-wide switch, so the unit tests reach the code.
* **Known, and left**: a neighbor that moves to another update group
  is told the new group's table (`AddMember` of a new member walks it),
  but a route the old group sent it and the new one does not hold is
  not withdrawn at the station — what the regroup itself sends the
  neighbor was not checked; the per-peer engine is fanned only the
  plain (non-ADD-PATH) peers, so a PET of an ADD-PATH neighbor holds
  and reports what it is given; reports can trail the UPDATE by the
  time the instance's queue is full.

*As built* (phase 3) — **the Loc-RIB tap is the table mutation**, the
alternative above, not the advertise fan-out:

* `select_best_path` has some 140 callers, and at shards > 1 the pool
  selects and main's table only mirrors (`BgpShard::mirror_v4`). What they
  share is the write of the selected map, `LocalRibTable.1`. That write is
  now one function, `LocalRibTable::set_selected`, and it notes the prefix
  in a **journal** on the table (`BestJournal`, the table's fifth field)
  when the selected path is put in, taken out, or replaced by one that
  says something else (another source, other attributes, another RFC 8950
  next hop).
* The journal is **off unless a target is shown the family's Loc-RIB**
  (`apply_bmp_commit_diff` turns it on and off), so a router without BMP
  pays one branch per selection.
* It names prefixes, not changes. Once per turn of the BGP task's loop
  (`event_upkeep` → `Bmp::loc_rib_upkeep`) the prefixes are sorted,
  de-duplicated, looked up, and reported **as they are then**: a prefix
  that changed twice in a turn is one message. That is state compression
  per turn, for free; the coalescing queue of §3.5 would be the same
  across turns.
* The three edge cases come out of the table as intended, with no code of
  their own: an unreachable next hop is not selected, hence a withdraw;
  `suppress-fib-pending` does not gate selection; a multipath set reports
  its best path.
* The parity test is BDD (`bgp_bmp_loc_rib.feature`): the station's table
  after the dump, after churn, after a neighbor is lost and back, and
  after a restart, matched whole against what `show bgp` holds.
* **Who the Loc-RIB is.** The emulated peer carries the router's AS and
  BGP Identifier, so `loc_rib_upkeep` also compares them with what each
  session was told: a difference is a Peer Down (reason 6) and a Peer Up,
  and the dump again. A router with no AS or no identifier yet announces
  no Loc-RIB. The comparison is skipped while a commit is open: a
  replaced `router-id` is deleted first, and for that moment the router
  goes by the identifier the RIB picked — BDD caught that as a Peer Up
  for a router that never was.

*As built* (phase 4a) — **both taps of the Adj-RIBs-In are table
mutations too**, not the hand-over on the main task the table above
names:

* The first cut noted what was received where the main task hands an
  UPDATE on (`route_ipv4_update_batch` and its siblings), as planned.
  BDD showed that this reports the UPDATEs, not the table: a neighbor
  that withdrew a route the router had refused on arrival (its own AS in
  the path — never in the Adj-RIB-In) was reported as a withdrawal, and
  every route refresh reported the whole table again. A station can live
  with both; the definition at the head of this section cannot.
* So **what was received is noted where a row enters or leaves the
  unicast Adj-RIB-In**: `BgpShard::adj_in_add_v4` / `adj_in_remove_v4` /
  `adj_in_add_v6` / `adj_in_remove_v6`, the only writers of those tables
  on the receive path, write the `ReceivedLog` on the shard. A row put in
  place of one that says the same (`route::same_candidate`: the source,
  the path identifier, the attributes, the RFC 8950 next hop, and
  whether it is a stale row) is not noted; a row taken out is noted only
  if it was there. The log and the dump read the same rows.
* **What policy left is noted by the candidate table**: a
  `PathJournal` (`LocalRibTable.5`) names the `(prefix, source, path
  identifier)` of a candidate that `LocalRibTable::update` put in or
  changed, that `remove` took out, or that `mirror_v4` did either to on
  the main task's replica at shards > 1. Policy that newly denies a
  route removes its candidate, hence a withdrawal; a soft reset that
  changes nothing replaces rows by their like, hence nothing.
* Both are **off unless a target is shown the view** of the family, and
  both are read **once per turn** of the BGP task's loop
  (`Bmp::adj_rib_in_upkeep`): what was received in the order it
  happened, then the candidate paths sorted, de-duplicated and reported
  as they are then — so a route is told as received before it is told as
  accepted, and a path that changed twice in a turn is one message.
* **Shards > 1.** What policy left needs nothing new: the mirror is a
  candidate table. What was received of IPv4 is with the workers — the
  rows and, now, the tap. It is **withheld**: accepted in the
  configuration, not sent, and said so (`Not sent:` in `show bgp bmp`, a
  warning at commit). IPv6 unicast is not spread over the workers and is
  sent. Phase 4b is therefore two things, not the one gather the plan
  named: the dump (a chunked gather like `ShardMsg::DumpAdjInV4`), and
  the changes — each worker's own `ReceivedLog`, returned with its
  results.
* *As built* (phase 4b): **a worker keeps the same `ReceivedLog`** for
  the IPv4 tables it holds — the wrappers that write it are the
  worker's too — and hands it over after each message it handles
  (`BgpShard::bmp_flush`, `ShardOut::BmpReceivedV4`), each change
  marked with the neighbor's epoch (§3.6). The BGP task puts that at
  the end of its own log, and the once-per-turn read goes on as before:
  nothing downstream knows where a change was noted. The view is no
  longer withheld, and `Not sent:` is gone with it.
* The workers note only while a target is shown the view
  (`ShardMsg::BmpReceivedV4`), **in runs**: each time the view begins
  the BGP task starts a new run, the workers hand over under the run
  they were told, and what comes under an earlier one is dropped. A
  view taken away and given back while the BGP task is behind on the
  workers' results would otherwise report, after the new session's
  dump, a route as a worker noted it before the gap — whatever became
  of it unnoted in between.
* Found on the way, outside BMP and not fixed here: a neighbor that is
  sent path identifiers (`add-path send`) is not sent a `network` added
  or deleted while its session is up, until a soft reset out; and
  `soft in` replays IPv4 unicast and VPNv4 only.

### 3.9 VRF

* A `BgpVrf` task holds clones of the target senders and taps its own peers
  and shard the same way the global task does.
* Its peers use **peer type 1** with the VRF's RD as distinguisher; a VRF with
  no RD uses **peer type 2** with a locally unique value.
* Its Loc-RIB is an emulated peer of **type 3** with the RD, the VRF's
  router-id, and the VRF name in the Table Name TLV.
* Targets are configured once under the global `router bgp`; which VRFs feed
  them is a per-VRF opt-in. Not in the first sender PRs.

*As built* in phase 5b-1 — the opt-in, and a Peer Up and a Peer Down for
the neighbors of a VRF. The Adj-RIBs-In and Statistics Reports of those
neighbors are 5b-2, further down, and the VRF's Loc-RIB is 5b-3,
after that:

* **The opt-in is `router bgp vrf <name> bmp target <target>`**, a list
  of target names under the VRF (`BgpVrfConfig::bmp_targets`). A name
  that no target has is kept and means nothing until one does. It is not
  part of `runtime_structure_eq`: opting in or out never starts the
  VRF's task again.
* **One queue per session, fed by several tasks.** What a session's queue
  holds is `Fed { from: BmpInstance, event }`. `BmpInstance` is 0 for the
  default instance and a number never used twice for each run of a VRF's
  task. The target task's map of what is announced (§3.6) is keyed by
  `(BmpInstance, BmpPeerId)`: two instances count their neighbors from
  the same idents and number their Peer Ups from the same epochs, and
  without the instance in the key one would answer for the other. Nothing
  else in the task changed — an event is still looked up, stamped and
  written, or dropped as stale.
* **The VRF's handle follows the target.** The default instance owns the
  target: it starts the task, configures it, stops it, and is the only
  one the task reports to. A VRF's `TargetHandle` is made from a
  `TargetSeed` — the target's id, configuration, shared counters, control
  channel, and the session that is open with its queue's sending end —
  and has no task of its own. Its `Drop` is what tells the two kinds
  apart at the end (below).
* **Told by the default instance** over `BgpVrfMsg::Bmp`:
  `Targets(Vec<TargetSeed>)` is the whole of what the VRF reports to, as
  it is now, sent when the task is started (`spawn_vrf_task`, the one
  place all four ways of starting it pass) and at the end of a commit
  that changed a target or a VRF's list (`Bmp::vrfs_dirty`);
  `Notice(BmpNotice)` passes on a session's Up or Down to the VRFs whose
  list has the target. `Targets` is authoritative: it carries the session
  the default instance feeds, so a VRF that missed a notice between a
  callback and its `CommitEnd` is put right by it, and one that is told
  the same twice says nothing twice (`TargetHandle::refollow`).
* **Peer type and distinguisher** (`BmpScope`, fixed for the life of a
  task): a VRF with an RD is type 1 with the RD's eight octets; one
  without is type 2 with **the number of its kernel table** as a 64-bit
  value — unique among the VRFs that exist, and a number an operator can
  find again (`ip -d link show`). A VRF with neither — no RD, and no
  kernel device yet — has no scope and reports to no target; the kernel
  device showing up starts its task again, with one.
* **Where a session is seen**: `Bmp::session_transition`, shared by the
  two kinds of task, after the one `fsm()` call of `BgpVrf::process_msg`,
  and `BgpVrf::remove_peer`. The record of the Peer Ups is kept only
  while the VRF reports to a target, as in the default instance:
  collected from the Established sessions with the first target and
  dropped with the last.
* **How a Peer Down comes about that no FSM step makes**:
  * the VRF stops reporting to a target (`Bmp::leave`): reason 5 for each
    session it had announced there — they go on;
  * the VRF's task ends: a task is aborted when its handle is dropped and
    cannot say goodbye, so the goodbye is the `Drop` of its
    `TargetHandle`s, which puts `BmpEvent::InstanceGone` on each session
    it fed. The target task ends every peer that instance still has
    announced with reason 2, FSM event 2 — the connections closed with
    the task, without a NOTIFICATION. If the queue has no room for it the
    session is reset: it cannot go on with peers nobody will report down.
  * the task that replaces it may have a neighbor up before the old one
    is dropped. A Peer Up for a peer another instance has announced
    under the same peer type, distinguisher and address ends that
    announcement first (`Announced::displaced`), and a Peer Down for
    what is not announced is not sent: a station reads down, then up,
    never an up followed by the old task's down.
* **Overruns are counted on the target** (`TargetShared`, once per
  session), since any instance that feeds a queue can find it full.
* **Sessions only** (until phase 5b-2, below): a VRF's handle started no
  dump and announced no Loc-RIB, and a round of Statistics Reports was
  not passed on. `afi-safi` and `stats-interval` of a target applied to
  the default instance.
* **Two VRFs with one RD** are not told apart, by a station or here:
  nothing stops the configuration, and a neighbor at the same address in
  both is one peer to the station. The second Peer Up ends the first
  announcement (the rule above), so the station follows the session that
  came up last and is not told when the other ends. Give each VRF its
  own RD.
* **Not built**: restricting a VRF to some of its neighbors; a VRF's own
  targets (FRR's `bmp targets` under a VRF instance) — one session
  carries the default instance and the VRFs, which is what the peer
  types are for.

*As built* in phase 5b-2 — what the neighbors of a VRF sent, what
inbound policy left of it, and Statistics Reports about them. Nothing
was added to the receive path, and the configuration did not change: a
target's `afi-safi … adj-rib-in-pre` / `adj-rib-in-post` and its
`stats-interval` now hold for every instance that reports to it.

* **The same tables, the same taps.** The task of a VRF has a
  `BgpShard` of its own and runs the receive path the default instance
  runs (`route_from_peer`, `LocalRibTable::update`, `route_clean`),
  without a pool. What phase 4a reads is therefore already there: the
  `ReceivedLog` of what was received (`shard.bmp_received`) and the
  `PathJournal` of what policy left (`shard.v4.5`, `shard.v6.5`), with
  `route_clean` holding both while a session's routes go (§3.6). A row
  the VRF imports, redistributes or originates carries no neighbor's
  ident and is no neighbor's route: it is in neither RIB of any.
* **What the tables note** is set in one place for both kinds of task,
  `Bmp::watch_adj_ribs_in` (`Bmp::watch_ribs` since 5b-3, which made it
  set the Loc-RIB's tap too): per family, each of the two exactly while
  some target this instance reports to is shown it. The default instance
  runs it at the end of a commit that changed a target
  (`bmp_apply_targets`), a VRF whenever it is told its targets
  (`BmpVrfMsg::Targets`) — after it has joined their sessions, so a dump
  starts from the tables as they are and what changes from then on is
  noted. A VRF that reports to no target notes nothing. In this phase
  its `BestJournal` stayed off: the Loc-RIB is 5b-3.
* **Once per turn of the VRF's loop** (`BgpVrf::bmp_upkeep`, after the
  drain of the priority lane and before the `select!`) the changes are
  read and told with `Bmp::adj_rib_in_upkeep`, the default instance's.
* **Every instance has a dump of its own.** `Bmp::session_opened` — a
  session opened, or this instance joined one that is open — queues the
  Peer Ups and starts the Adj-RIBs-In dump of that instance's neighbors
  (`AdjInDump`), whichever instance it is; the Loc-RIB follows only where
  there is an identity for it, which a VRF did not have before 5b-3. The
  wake-ups are the VRF's own (`Bmp::tick_rx`, an arm of its loop), and it
  walks its own tables, with no shard workers to ask. A VRF that starts
  to report on an open session is therefore dumped by itself, and
  nothing of the other instances is sent again.
* **The dumps share half of the queue: `DumpClaim`.** The runtime is
  multi-threaded and the tasks dump side by side onto one queue. "Look
  at the depth, then queue up to a chunk" (§3.4) is safe for one dump
  and not for several: two that look at the same moment each see the
  same room. A dump therefore claims a chunk on the target
  (`TargetShared::dump_claimed`) *before* it looks, takes what the depth
  and the other claims leave, gives the rest back at once and the claim
  itself when its rows are queued (a guard `dump_tick` holds for the
  iteration). Rows that are claimed and already queued are counted
  twice until the guard drops, which errs on the side of waiting. One
  chunk is not covered: at shards > 1 the default instance asks a worker
  for a chunk and queues it when the answer comes (§3.4, phase 4b),
  after the tick that claimed its room. The dumps can then be over the
  half by that chunk, a thousand rows; the claim is not carried across
  the answer.
* **A round of Statistics Reports is passed on** like a session's Up and
  Down (`Bgp::bmp_relay`, `BmpNotice::StatsDue`), and each VRF sends its
  part: a report per neighbor it has announced on that session, from the
  counters on the peer and its own tables (`BgpVrf::bmp_stats_report`,
  `stats::neighbor`). No gather: there is no pool. The rule of §3.10 —
  whole or not at all, at most half of what is free — holds per part,
  and the count of skipped rounds moved to the target (`TargetShared`),
  so `show bgp bmp` counts a VRF's skipped part too.
* **The room of a round is reserved, not measured**
  (`TargetHandle::stats_feed`). Each instance looks at the queue by
  itself, and parts that come due together each see the same free
  room: three of them could ask for more than there is, and a report
  would end the session as an overrun — which §3.5 says it never does.
  So a part first passes the half-of-what-is-free rule and then takes
  all its places in one step (`try_reserve_many`): it has them all or
  none, and a part that finds them gone is skipped and counted like one
  that did not fit.
* **A change of what a target is shown** ends its session (§4). The
  default instance's handle lets go of the session in that commit
  (`TargetHandle::reconfig`), so the seed a VRF is sent at the commit's
  end names none: the VRF stops feeding the old session before its
  tables note anything for the new views, and joins the next one when
  its `Up` is passed on.
* **`show bgp bmp` is as it was.** `Adj-RIB-In: initial dump …, N
  routes` is the default instance's dump; a VRF's dump is not in it, and
  nothing says whether one is running. The routes a VRF sends are in
  `route monitoring` among the messages sent, and in `Queued`.
* **Not built**: the VRF's Loc-RIB (5b-3); a count or a state of a
  VRF's dump in `show`; an End-of-RIB for a neighbor that comes up after
  the session opened, as in the default instance (§3.4).

*As built* in phase 5b-3 — the Loc-RIB of a VRF, as a peer of its own
next to the default instance's:

* **Who the peer is has two parts.** What can change under a running
  task is `LocRibIdentity`, as in phase 3: the AS and the BGP
  Identifier. What cannot is new, `LocRibOwner`: the table's name and
  the peer distinguisher. The default instance's is `global` and zero.
  A VRF's is the VRF's name and the distinguisher of its neighbors
  (`BmpScope::distinguisher`: the RD, or the kernel table), made once
  when the task is spawned (`Bmp::of_a_vrf`, `Bmp::loc_rib_owner`).
* **A VRF can always say who it is** (`BgpVrf::bmp_identity`): the
  router's AS and the VRF's router-id, both handed to the task at spawn,
  and a change of either starts another task (`compute_vrf_respawn`,
  `respawn_vrfs_on_router_id`). So there is no "not in the middle of a
  commit" as in the default instance; a VRF that was spawned without a
  router-id announces no Loc-RIB (`LocRibIdentity::is_known`) until the
  task that has one replaces it.
* **A zero distinguisher is the default instance's.** `rd 0:0` is a
  route distinguisher zebra-rs accepts, and its eight octets are zero. A
  Loc-RIB announced under it would be the default instance's to a
  station — and to the target task, whose `Announced::displaced` would
  end the router's own Loc-RIB for it and then drop its routes. Such a
  VRF has no owner (`LocRibOwner::of_a_vrf` is `None`), announces no
  Loc-RIB and notes nothing for one. Its neighbors are reported: their
  peer type, 1, tells them from the default instance's.
* **A name that RFC 9069 has no room for is left out.** §5.2.1 allows 1
  to 255 octets and the VRF's name is a plain string. A longer one is
  not cut — the name it would then be is not the VRF's — and the Peer
  Up, and the Peer Down with it, carries no table name; the
  distinguisher tells the table.
* **The rest is the default instance's code, run by the VRF's task.**
  `Bmp::session_opened` announces the Loc-RIB after the Peer Ups of the
  neighbors and starts its dump; `Bmp::follow` and `Bmp::notice` are
  handed the identity for that. The dump is `DumpJob::LocRib`, after
  the instance's Adj-RIBs-In, under the same `DumpClaim`.
  `BgpVrf::bmp_upkeep` runs `Bmp::upkeep`, the Adj-RIBs-In and the
  Loc-RIB, once per turn. `Bmp::stats_report` adds the Loc-RIB's report
  to the VRF's part of a round wherever the handle has one announced,
  counted in the VRF's tables (`stats::loc_rib`).
* **The tap** is the table's `BestJournal`, as in phase 3.
  `Bmp::watch_ribs` sets it with the two Adj-RIB-In taps, for both
  kinds of task — the default instance no longer sets it by itself in
  `bmp_apply_targets` — and only for an instance that has an owner.
* **What is in it** is every row the VRF has selected
  (`shard.v4.1`, `shard.v6.1`), whoever it is from: a neighbor's, one
  the VRF redistributes or originates, and one it imports. Each is
  reported as the table has it, and a row that is no neighbor's has the
  VRF's router-id as its IPv4 next hop where the default instance has
  `0.0.0.0` (`originate_self_network_v4`, `redist_inject_v4`,
  `handle_import_v4`); the IPv6 ones have `::`, or none
  (`handle_import_v6`), which is `::` on the wire too (§3.7). The PE,
  the RD and the label of the VPN route an imported row came from are in
  the VPN table, which a target is sent since phase 5c-2 (§3.7).
* **How it ends.** The target task's record of what a session has
  announced now holds the Peer Up itself (`Announced`, an
  `Arc<BmpPeerUp>` in place of a copy of its header), so the Peer Down
  of an announcement whose instance is over can be made from it:
  `event::peer_down_with_instance` is reason 2 for a neighbor, as
  before, and for a Loc-RIB reason 6 with the name the Peer Up told
  (`loc_rib::peer_down`, which reads the name there and no longer
  assumes `global`). Three ways lead to it:
  * the VRF stops reporting to the target: `Bmp::leave` feeds the
    reason-5 Peer Downs of the neighbors and drops the handle, whose
    `InstanceGone` ends the Loc-RIB after them;
  * the VRF's task ends: `InstanceGone` ends the neighbors, by ident,
    and then the Loc-RIB — the order of `BmpPeerId`;
  * the VRF's task is started again: the new instance's Peer Up of the
    Loc-RIB displaces the old one (`Announced::displaced`: the same peer
    type, distinguisher and zero address), so a station reads down, then
    up, and what the old task still feeds finds no announcement.
* **Two VRFs with one RD are one Loc-RIB to a station**, the one
  announced last: the other's routes are dropped by the target task
  from then on, as the neighbors of two such VRFs at one address are.
  Nothing checks that RDs differ.
* **`show bgp bmp` is as it was.** `Loc-RIB: initial dump …` is the
  default instance's; a VRF's is not in it.
* **Not built**: a state of a VRF's Loc-RIB or of its dump in `show`; a
  per-VRF say in what is shown — the target's `afi-safi` leaves hold
  for every instance that reports to it; the F flag, as in phase 3.

*As built* (phase 6d) — **a VRF reports what its own neighbors are
sent**, with the code of phase 6a (§3.8) and nothing of its own:

* A VRF's task holds the Adj-RIBs-Out of its neighbors (`Peer::adj_out`
  in its own `PeerMap`) and writes them with the shared advertise code,
  so the journal in the table is written there already. What 6a kept
  to the default instance were three checks of `Bmp::from`, and they
  are gone: `Bmp::sent_shown` (which tables note), `session_opened`
  (the dump, `DumpStep::Sent`, which a VRF's `dump_tick` could run
  already: it passes its peers in `Ribs`), and the statistics.
* The VRF's task calls what the BGP task calls: `Bmp::watch_sent` in
  the `Targets` handler, behind `follow` and `watch_ribs` — a session
  joined there starts its dump from the tables as they are, and what
  changes after is noted; `Bmp::adj_rib_out_upkeep` in
  `BgpVrf::bmp_upkeep`; `stats::sent` in `BgpVrf::bmp_stats_report`.
  The session's start is `Bmp::session_transition`, shared.
* A VRF's neighbors carry the unicast families alone, so their report
  has statistic 15 beside 17 whenever both of a session's families are
  counted: always, but for IPv4 under an egress task.
* A VRF that starts to report on an open session dumps the tables of
  its neighbors there, what they were sent while it did not report
  included; one that stops takes them away with the reason-5 Peer
  Downs, and its tables stop noting (`watch_sent` with no target).
* **The egress tasks.** The shared advertise code gives IPv4 unicast to
  the per-peer or per-group task on the process-wide switch, whichever
  task calls it; since 6c the task reports to the instance whose queue
  is in its tap, a VRF's as well. Not run in a VRF.
* **RFC 8950 in a VRF.** The next hop is read from
  `Peer::enhe_next_hop`, as the encoder reads it. A VRF's task has no
  catch-up of its own when that changes (`enhe_catch_up_v4` is the BGP
  task's): whatever a VRF's neighbor on an interface is then sent, the
  station is told the same. Not run.
* **`show bgp bmp`**: the `Adj-RIB-Out:` line is the default
  instance's first pass, as the `Adj-RIB-In:` one is. A router whose
  neighbors are all in VRFs reads `complete, 0 routes` there.
* A VRF has no `advertised-routes` command, and no `clear … soft out`:
  the Adj-RIB-Out a station is shown is the one place on the router
  where what a VRF's neighbor is sent can be read.

### 3.10 Statistics

Sent every `stats-interval` per monitored peer, only the types zebra-rs has.
*As built* in phase 5a:

| Stat | Source |
|---|---|
| 3, 4, 5 — CLUSTER_LIST / AS_PATH / ORIGINATOR_ID loops | `Peer::update_faults`, counted in `route_from_peer` |
| 11, 12 — treat-as-withdraw updates / prefixes | the same |
| 7, 9 — routes in Adj-RIB-In (total, per AFI/SAFI) | the tables' sizes: `ShardAdjIn` and `MainAdjIn`; at shards > 1 the IPv4 unicast part from the workers (`ShardMsg::BmpStatsV4`) |
| 8, 10 — routes in Loc-RIB (total, per AFI/SAFI) | the selected tables' sizes, on the Loc-RIB emulated peer, for the families the session is shown |
| 0 — prefixes rejected by inbound policy | **not counted** (below) |
| 1, 2, 13 — duplicate advertisements / withdraws / updates | not counted; low value, skip unless asked |
| 6 — loops in a confederation | not counted: confederations are not implemented |
| 15, 17 — routes in Adj-RIB-Out post-policy (total, per AFI/SAFI) | *phase 6a*: the size of `peer.adj_out.v4` / `.v6` (`stats::sent`); since *6d* for a VRF's neighbors too; since *6b* of every family's table. 17 for each family the session carries and the BGP task holds; 15 only when the session carries no family that is not counted — which since 6b is IPv4 unicast under an egress task alone: a sum of a part is not sent as the total. Since *6c* the egress task counts IPv4 unicast (`egress::SentCount`); only a report made before it has counted leaves IPv4 and 15 out |
| 14, 16 — Adj-RIB-Out pre-policy | not kept (§9) |

* **The counters are on the peer, not in BMP** (`Peer::update_faults`,
  `UpdateFaults`): per session — zeroed where the FSM enters Established —
  and counted whether or not a target exists, so a target configured later
  reads what the session has seen. All five are counted at one place,
  `route_from_peer`, which every UPDATE of every family passes on the BGP
  task at every shard count, and which already decides `loop_reject` and
  `treat_as_withdraw`. `inbound_loop_reject` became `inbound_loop`, which
  says *which* check failed: the first of AS_PATH, ORIGINATOR_ID,
  CLUSTER_LIST. One UPDATE is one count, whatever it announced;
  treat-as-withdraw comes before a loop; an UPDATE that announces nothing
  counts nothing; route target membership, which is not loop-checked, is
  not counted as a loop.
* **Stat 0 is left out.** Inbound policy is applied in about a dozen
  places, per family, and for IPv4 unicast inside the shard at every shard
  count, so a counter needs a hook at each and a way back from the workers.
  It is also a counter of *events* (a prefix rejected again after a route
  refresh counts again), so it cannot be derived from the tables as
  "received − accepted". Its own piece of work if a station needs it.
* **The gauges are read when the report is made**, from table lengths that
  are O(1): no counter to keep in step. A route is a prefix, and a path
  where the session negotiated ADD-PATH receive for the family (then the
  rows are summed). Every family the session carries that has an Adj-RIB-In
  table is listed, zero included, and stat 7 is their sum: IPv4 / IPv6
  unicast, labeled unicast, VPN, EVPN, MUP (split by the address family of
  the route's key — the two share a table), Flowspec, BGP-LS. RTC and SR
  Policy are kept elsewhere and are not counted. Stat 8 is the sum over
  the families the session is shown the Loc-RIB of, not the whole Loc-RIB.
* **The target task keeps the time, the BGP task the numbers.** The timer
  is an arm of the session's `select!`: first due one interval after the
  session opened, re-armed when it fires and when `stats-interval` changes
  (which does not restart the session). On expiry the task sends
  `BmpNotice::StatsDue { target, id, session }` with `try_send`: if the BGP
  task's channel is full the round is dropped there. The BGP task builds
  the round (`Bmp::stats_report`) and feeds one `BmpEvent::Stats` per
  peer, each under the epoch of that peer's Peer Up, so the task's
  `Announced` map gives the header and drops a report of a Peer Up that is
  over, as it does a route (§3.6). All reports of a round carry one time.
* **A round is whole or not at all**: it is queued only if it fits in half
  of what is free in the session's queue (`TargetHandle::stats_room`),
  else skipped and counted (`stats_skipped`, `rounds skipped` in the show).
  The check and the feed are one synchronous step on the BGP task, so a
  round can never overrun the session. *(Since phase 5b-2 several tasks
  feed one queue, and one task's step no longer says that:
  `TargetHandle::stats_feed` takes the room of a round in one
  reservation, §3.9.)*
* **At shards > 1** the IPv4 unicast Adj-RIBs-In are the workers'. A round
  is then a gather (`StatsGather` on the session's `Feed`):
  `ShardMsg::BmpStatsV4 { round, add_path }` is broadcast, each worker
  answers once among its results with `(ident, epoch, routes)` for every
  neighbor it knows a Peer Up of (§3.6, `bmp_epochs`), and the round is
  built on the last answer. One gather per session at a time: a round that
  comes due while one waits is skipped. A neighbor that carries IPv4
  unicast and for whose current Peer Up not every worker answered — its
  session began, or ended and began again, while they were asked — is left
  out of that round; everything else in the round is sent. A session that
  ends drops its gather with its feed, and late answers match no round.
  (`CountAdjInV4All`, which `show bgp summary` uses, does not serve: it
  answers on a oneshot, outside the order of the worker's results, names
  no Peer Up, and counts prefixes where the paths of an ADD-PATH neighbor
  are wanted.)

## 4. Configuration

New module `zebra-bgp-bmp.yang` (prefix **`zbbmp`** — `zbmp` is taken),
augmenting `router bgp` in both the `set` and `delete` trees, as
`zebra-bgp-mup-controller.yang` does.

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
      source-address 192.0.2.1;
      min-retry 30;
      max-retry 720;
      stats-interval 60;
      afi-safi ipv4 {
        adj-rib-in-pre;
        adj-rib-in-post;
        loc-rib;
      }
      afi-safi ipv6 {
        loc-rib;
      }
    }
  }
}
```

| Leaf | Type / default | Notes |
|---|---|---|
| `target <name>` | list key | several targets, each an independent session and queue |
| `address`, `port` | ip-address, port; both required | a target without them stays idle |
| `source-address` | ip-address, optional | bound before connect |
| `min-retry`, `max-retry` | seconds, 30 / 720 | RFC 7854 §3.2 suggested values |
| `stats-interval` | seconds, 0 = off (default), up to 86400 | phase 5a; a change does not restart the session |
| `afi-safi <name>` | the shared `afi-safi` name enum | families to monitor |
| `adj-rib-in-pre`, `adj-rib-in-post`, `loc-rib` | presence flags (`type empty`) | name it to enable, as in `tracing` |
| `adj-rib-out-post` | presence flag | *phase 6a*: for `ipv4` and `ipv6`; since *6b* under every family. `adj-rib-out-pre` does not exist (§9) |

Behaviour:

* **Commit-time diff**, like `mup-c`: callbacks stage and mark dirty; the diff
  at `CommitEnd` spawns, reconfigures or tears down target tasks.
* *As built* in phase 2 the module has `target <name>` with `address`,
  `port`, `source-address`, `min-retry` and `max-retry`. Phase 3 adds
  `afi-safi <name>` with `loc-rib`; `adj-rib-in-pre` / `adj-rib-in-post`
  come with phase 4, `stats-interval` with phase 5: a leaf is added with
  the code that reads it.
* *As built* in phase 5a: `stats-interval`, the one leaf besides the
  retry pair that is not part of what a session promised the station
  (`BmpTargetConfig::session_changed` does not look at it).
* *As built* in phase 4a: `adj-rib-in-pre` and `adj-rib-in-post` beside
  `loc-rib`, each a presence leaf of its own. Adding or removing any of
  them restarts the session, as for `loc-rib`. A view that is configured
  and cannot be sent — IPv4 `adj-rib-in-pre` at shards > 1 — is kept in
  the configuration and in `Monitoring:`, and named under `Not sent:`.
  (Phase 4b sends it, and there is no such view any more.)
* *As built* in phase 3 the key of `afi-safi` is **an enumeration of its
  own, `ipv4` and `ipv6`**, not the shared `afi-safi` name enum: the
  shared one would offer `vpnv4`, `evpn` and the rest at the prompt and
  accept them into a configuration that then monitors nothing. The names
  are the shared ones, so a family joins by adding its `enum`. A family
  entry with no flag under it monitors nothing and does not touch the
  session.
* A change to `address`, `port` or `source-address` reconnects the target. A
  change to its monitored views resets the session (a collector cannot be told
  that a view stopped other than by Peer Down / a new session); adding a
  family can be done in place later as an optimization.
* All peers are monitored. Restricting a target to some neighbors is a later
  leaf (`neighbor` opt-out or a peer-list reference), not in the first PRs.
* *As built* in phase 5b-1: `router bgp vrf <name> bmp target <name>`, a
  keyed list under the VRF in `zebra-bgp-vrf.yang`, one callback
  (`config_vrf_bmp_target`) on the default instance's task. It takes
  effect at `CommitEnd` with the targets (§3.9).
* **FRR equivalence**, for the SONiC template port: `bmp targets NAME` ↔
  `target NAME`; `bmp connect HOST port P min-retry A max-retry B` ↔
  `address` / `port` / `min-retry` / `max-retry` (FRR takes milliseconds);
  `bmp monitor ipv4 unicast pre-policy | post-policy | loc-rib` ↔ the presence
  flags; `bmp stats interval` ↔ `stats-interval`; `bmp mirror` and
  `bmp listener` have no counterpart yet (§9).

## 5. Show, tracing, docs

* `show bgp bmp` — per target: state (idle / connecting / waiting / up),
  collector address, uptime, reconnect count and last close reason, monitored
  views, queue depth and high-water mark, overrun count, messages sent per
  type, dump progress while one is running. JSON form alongside, as for other
  shows. *As built* in phase 2: everything but the views, the high-water mark
  and the dump progress; phase 3 adds them — `Monitoring:`, `Loc-RIB:
  initial dump running|complete, N routes`, `Queued: N, at most M of
  65536` (the peak of the session that is up) — and `route monitoring`
  among the messages sent. Phase 4a adds `Adj-RIB-In: initial dump
  running|complete, N routes` and `Not sent: <view> (<why>)`; phase 4b
  takes the second out again. Phase 5a adds `Statistics: every N seconds,
  M rounds skipped` (only with `stats-interval` set) and `statistics
  report` among the messages sent. Phase 5b-2 changes nothing here
  (§3.9): `rounds skipped` counts a VRF's part of a round as well, and
  `Adj-RIB-In:` stays the default instance's dump. Phase 5b-1 adds a line per VRF that
  has `bmp target`, under `Peers reported up` (which stays the default
  instance's): the VRF's sessions reported up — read from a counter its
  task keeps (`BgpVrfHandle::bmp_peers_up`) — the targets, the peer type
  and distinguisher, the names no target has, or why the VRF is not
  reported; `vrfs` in the JSON.
* A `bmp` tracing category under `router bgp tracing` for session events.
  *As built*: instance-scoped only, like `sharding`; it gates the session
  up / down lines, and an overrun is a warning whether or not it is set.
* Book: a new BGP chapter ("BGP Monitoring Protocol", `ch-02-50-bgp-bmp.md`),
  plus the RFCs in `appendix-b-supported-rfcs.md` as each lands (RFC 7854
  and RFC 9069 are in, with what of each is sent).
* `CHANGELOG.yaml`: the entries are written when a release is cut, not by
  the feature PR. Phase 2 is the first an operator can see, so the next cut
  owes one; the codec alone changed nothing they run.

## 6. Phasing

Each phase is one PR, smallest first. A later phase is not started before the
earlier one is reviewed — its shape may change the next.

| # | PR | Content | Depends on |
|---|---|---|---|
| 1 | `bmp-packet` codec — **done** | common header, per-peer header (all flags and peer types), Initiation, Termination, Peer Up, Peer Down, Route Monitoring, Statistics Report; emit + parse; round-trip and truncation tests. **No daemon change** | nothing |
| 2 | Sender skeleton — **done** | YANG + config + commit diff; target task with connect / backoff / Initiation / Termination; the bounded per-session queue and overrun → reset (§3.5 layers 2 and 3, brought forward from phase 3: Peer Up already needs a queue); keep both OPENs of the connection that wins (also after an RFC 4271 §6.8 collision); Peer Up / Peer Down for global-instance peers (`iter_all()`, so unnumbered peers are included); `show bgp bmp`; the `bmp` tracing category; BDD collector | 1 |
| 3 | Loc-RIB (RFC 9069) — **done** | emulated peer, IPv4 + IPv6 unicast, the `afi-safi` leaves, paced dump, live deltas, session epoch | 2 |
| 4a | Adj-RIB-In — **done** | post-policy and pre-policy, IPv4 + IPv6 unicast: the two leaves, the dump at session open, the changes from the tables, path identifiers, the L flag. At shards > 1 everything but pre-policy IPv4, which is withheld and said so | 3 |
| 4b | Adj-RIB-In, pre-policy IPv4 at shards > 1 — **done** | the dump asks the workers for their parts of a neighbor's table, a chunk at a time; each worker's own change log comes back with its results, marked with the session's epoch (§3.4, §3.6, §3.8) | 4a |
| 5a | Statistics Reports — **done** | `stats-interval`; per neighbor the loop and treat-as-withdraw counters (new, on the peer) and the Adj-RIB-In sizes per family; the Loc-RIB's sizes; the gather from the workers at shards > 1 (§3.10). Stat 0 is not counted | 4 |
| 5b-1 | VRF instances: sessions — **done** | the per-VRF opt-in `bmp target`; Peer Up and Peer Down for a VRF's neighbors with peer type 1 (the RD) or 2 (the kernel table); the session queue tagged by instance; a VRF's task ending, starting again or ceasing to report (§3.9) | 5a |
| 5b-2 | VRF instances: what the neighbors sent — **done** | the Adj-RIBs-In of a VRF's neighbors, before and after inbound policy, from the VRF's own tables with the default instance's taps; a dump per instance, sharing half of the queue (`DumpClaim`); a round of Statistics Reports passed on to the VRFs (§3.9) | 5b-1 |
| 5b-3 | VRF instances: the Loc-RIB — **done** | a VRF's Loc-RIB as an emulated peer of type 3 with the distinguisher of the VRF's neighbors, the VRF's name and its router-id; announced, dumped, kept up to date and counted by the VRF's own task with the default instance's code; taken back with reason 6 when the VRF stops reporting, ends or starts again (§3.9) | 5b-2 |
| 5c-1 | Labeled unicast — **done** | `afi-safi label-v4` / `label-v6` in the three views, each route with its label; a route carries its family, the tables are reached by family (`tables.rs`), and the Statistics Reports count the Loc-RIB of each (§3.7) | 5b |
| 5c-2 | VPN — **done** | `afi-safi vpnv4` / `vpnv6` in the three views: the per-RD tables read as one, a route named by distinguisher and prefix (`RouteKey`), RD and label in the NLRI, the route a VRF exports in the default instance's Loc-RIB (§3.7) | 5c-1 |
| 5c-3 | EVPN — **done** | `afi-safi evpn` in the three views: a route named by distinguisher and the key of its route type (`EvpnKey`), its NLRI put together from the row, the main task's EVPN tables with a journal of their own and walked by the dump, the routes the router originates in the Loc-RIB (§3.7) | 5c-1 |
| 5c-4a | MUP — **done** | `afi-safi mup` in the three views, IPv4 MUP and IPv6 MUP under the one name: a route named by distinguisher and the key of its route type (`MupKey`), in the RIB of the address family of its key, its NLRI put together from the row with the tunnel of a session; the main task's MUP tables with a journal per family; what EVPN and MUP share in `held.rs` (§3.7) | 5c-3 |
| 5c-4b | Flow Specification and BGP Link-State — **done** | `afi-safi flowspec-ipv4` / `flowspec-ipv6` / `link-state` in the three views: a route named by its NLRI (`FlowspecNlri` without its path identifier, `BgpLsNlri`), one table per family and no distinguisher; a flow specification with no next hop, valid or not, once in the Loc-RIB whatever the identifiers it is held under; a Link-State object with its BGP-LS Attribute, the ones IS-IS gives the router in the Loc-RIB (§3.7) | 5c-4a |
| — | SR Policy, route target membership — **left out** | Not held as routes; not reported (§3.7) | — |
| — | A neighbor's Adj-RIB-Out holds one path for a prefix — **done** | the fix phase 6 stands on: without ADD-PATH a best path that moved to another candidate left a second row (§3.8) | — |
| 6a | Adj-RIB-Out (RFC 8671), post-policy, IPv4 + IPv6 unicast — **done** | the `adj-rib-out-post` leaf; the O flag; the journal in the table, the dump behind the Adj-RIBs-In, the changes once per turn; path identifiers by the send direction; the RFC 8950 next hop of the session; statistics 15 and 17; default instance and default egress model, the IPv4 view withheld and said so under the two task models (§3.8, §3.10) | 5 |
| 6b | Adj-RIB-Out, the other families — **done** | labeled unicast, VPN, EVPN, MUP, Flow Specification and BGP-LS: one generic table with 6a's journal, `SentByRd` for the tables that are one per distinguisher, the VPN label from the sender's own rule (the row does not hold it), the next hop kept on MUP and Link-State rows. Statistic 15 is the total for every session (§3.8) | 6a |
| 6c | Adj-RIB-Out, the two egress task models — **done** | the per-peer task's table and the per-group engine's, where split horizon is applied at fan time: the task notes, resolves per member and sends on the instance's queue (`bmp/egress.rs`), answers the dump and counts | 6a |
| 6d | Adj-RIB-Out, VRF instances — **done** | a VRF's neighbors, from the VRF's task: the three checks that kept 6a to the default instance lifted, and the VRF's task calling `watch_sent`, `adj_rib_out_upkeep` and `stats::sent` (§3.9) | 6a |

Phase 4 may split in two (one shard, then the pool gather) if the gather
turns out larger than expected. *As built* it did: once the tap of what
was received moved into the table (§3.8), the workers have to supply the
changes as well as the dump.

Phase 6 was split when it was reached: the three owners and the families
whose row does not hold all that is sent are each a piece of their own,
and the part every one of them stands on — the flag, the journal, the
dump step, the statistics — is 6a.

Phase 5 was split in three when it was reached: its three parts share
nothing but the phase number, and Statistics Reports — the smallest, and
the one a station charts from the first day — went first.

Phase 5b was split in three again. The sessions come first because they
carry everything the other two stand on — the opt-in, the instance tag
on the queue, how a VRF's task follows a target and what becomes of its
peers when it ends — and need no tap in a VRF's tables.

Phase 5c was split by table shape when it was reached. Labeled unicast
went first because its tables are the unicast ones again — keyed by a
prefix, one per address family — so it is the phase that takes "IPv4 or
IPv6 unicast" out of the sender's code without a new kind of table. The
VPN tables are per RD, EVPN and the rest are keyed by NLRIs of their
own: each needs its own walk and its own encoding, and builds on the
family a route now carries. *As built*, EVPN added what the rest will
use: a route named by something other than a prefix (`RouteName`,
`BmpNlri`, `Position`), and tables of the main task that keep their own
journal.

## 7. Testing

* **Codec**: round-trip every message; fixed byte vectors for the headers;
  truncated and oversized inputs return errors, never panic.
* **Sender unit tests**: backoff schedule; overrun marks the target and stops
  the feed; an event with a stale epoch is dropped; dump parks over the
  high-water mark and resumes below it.
* **BDD**: a scripted collector in `bdd/tests/scripts/` (next to the existing
  scripted BGP senders) that accepts the session, parses BMP, and writes one
  line per message for the steps to assert on. *As built*:
  `bmp_collector.py`, standard library only, one line of `key=value` words
  per message (a step matches with `should eventually contain`, and the
  step splits a command on spaces, so JSON would not pass through it). It
  closes its connections when `<log>.close` is touched, and **exits when
  its log is removed or replaced**: a `spawn`ed script outlives the
  feature's namespaces, and one left from an earlier run took the trigger
  file meant for the next run's. `bgp_bmp.feature` covers the first two
  scenarios below, the collector restart, and a deleted target; the Peer
  Down reasons there are 4, 2, 3 and 1, the last two made with
  `maximum-prefix`, which is what makes a zebra-rs send a NOTIFICATION on
  demand. *As built* in phase 3 the collector decodes Route Monitoring
  (4-octet AS, no ADD-PATH — the Loc-RIB's encoding) and keeps **the
  table a station would hold** in `<log>.rib`, rewritten whole after each
  change: a summary line per connection and peer whose `prefixes=` is the
  sorted list, so one `should eventually contain` asserts the table, no
  more and no less, and a line per route with its path and next hop,
  which shows the *current* state where the log would also match an old
  one. `bgp_bmp_loc_rib.feature` covers the third, fourth (Loc-RIB only)
  and last scenarios below, plus a neighbor lost and back, a family taken
  out of the configuration, and a new `router-id`. **Not in BDD**: a
  collector that stops reading (unit-tested: the overrun, and the dump
  that parks at half the queue). *As built* in phase 4a the collector
reads the ADD-PATH capabilities of the two OPENs of a Peer Up and
decodes that neighbor's UPDATEs with path identifiers when the neighbor
sends them and the router receives them; a message says `view=pre` or
`view=post` (the L flag), and a neighbor has two tables,
`<address>/pre` and `<address>/post`, a path identifier shown as
`prefix#id`. `bgp_bmp_adj_rib_in.feature` covers the dump of both RIBs
of two neighbors (one with path identifiers), a route announced and
withdrawn, a route policy denies, a neighbor lost and back, a change of
policy, a station that restarts, and a RIB taken out of the
configuration; `bgp_bmp_adj_rib_in_shards.feature` runs the router with
4 shards: both RIBs of a neighbor, from the workers and from the mirror
(phase 4b: what was received of IPv4 too, a route policy denies among
it), a station that restarts, and a session that ends while the workers
still hold its routes. Its negative
assertions are the two things the first cut got wrong (§3.8): no
withdrawal of a route that was never kept, and a route sent again as it
is told once. *As built* in phase 5a the collector decodes Statistics
Reports (`name=value` per statistic, `adj_rib_in_1/1` for a per-family
one) and keeps **the last report of each peer** in `<log>.stats`, a line
per peer, dropped at that peer's Peer Up or Peer Down: a report is a
state, so the log holds every value a number went through and only this
file can show one that went *down*, or that is of the session that is
up. `bgp_bmp_stats.feature` covers the two kinds of report, the tables
growing and shrinking, an UPDATE refused for z1's AS in its path (made
by an outbound policy on the neighbor: a zebra-rs does not offer a route
back to the neighbor it has it from), the counters starting again with
the session, and `stats-interval` changed and taken away under one
session; `bgp_bmp_adj_rib_in_shards.feature` asserts the neighbor's
report at 4 shards, across a station restart and a new session of the
neighbor. *As built* in phase 5b-1 `bgp_bmp_vrf.feature` has a PE with
two VRFs whose CEs have the same address: one VRF with an RD (type 1),
one without (type 2, its table), the second opted in while its session
is up; a session ending, the station coming back, the VRF opting out
(reason 5), its `rd` changed (its task starts again: down under the old
RD, up under the new, with nothing of BMP configured in between) and its
BGP deleted (reason 2). The `not contain` of the VRF that has not opted
in and the Peer Up after the `rd` change were each run against a build
broken for it. *As built* in phase 5b-2
`bgp_bmp_vrf_adj_rib_in.feature` has the same PE with both VRFs
reporting, a station shown both Adj-RIBs-In of IPv4 and sent reports
every second: the CEs at one address announce one prefix in common, and
the PE denies one of the first CE's routes and prepends to another. It
covers the dump under each VRF's header, with End-of-RIBs, and the
connected route of a VRF in no neighbor's RIB; a route announced and
withdrawn, in one VRF and not the other; the reports of each neighbor;
a session of a CE ending and coming back; the station restarting; and a
VRF opting out and in again on the open session, which is dumped by
itself — a route sent meanwhile is told once, in the dump, a step that
was run against a build whose tables kept noting while the VRF did not
report, and failed there. The collector keeps the tables and the last
report of a VRF's neighbor under `<address>@<distinguisher>`, and
writes nothing once its log is removed (a report on its way brought a
file back after a Teardown). *As built* in phase 5b-3
`bgp_bmp_vrf_loc_rib.feature` has that PE with four VRFs that report and
a station shown the Loc-RIB of IPv4: one VRF with an RD, a CE and a
connected route; one without an RD; one with a router-id of its own
that imports everything it has from the first; and one with `rd 0:0`.
It covers the Peer Up of each table — the distinguisher, the VRF's
router-id, the name — next to the default instance's; the dump of each
with its End-of-RIB, an imported route with the importing VRF's
router-id as its next hop; a route learned and withdrawn, told in the
VRF that has it and in the one that imports it; the report of each
table; the station restarting; a VRF opting out — its Loc-RIB taken
back with reason 6 after its neighbor's reason 5 — and in again, which
is dumped by itself; and an `rd` changed, the table ending under the
old distinguisher and starting under the new. That nothing of the VRF
with `rd 0:0` reaches the station was run against a build without the
check of the zero distinguisher: there the step failed, and so did the
default instance's table, displaced by the VRF's. The collector names
the Loc-RIB of a VRF `loc_rib@<distinguisher>`. *As built* in phase 5c-1
`bgp_bmp_labeled.feature` has a router with two sessions to one
neighbor — IPv4 labeled unicast and IPv4 unicast between the IPv4
addresses, IPv6 labeled unicast between the IPv6 ones — a third router
behind the neighbor, so that one route comes with a label the neighbor
bound itself (24000) and not implicit null, and a station shown every
RIB of both labeled families. It covers the dump of each table with its
End-of-RIB, a route policy denies and one it changes, the OPEN of the
Loc-RIB naming the families; a labeled route announced and withdrawn in
each family, told in three RIBs; a prefix that is a unicast and a
labeled route, of which the unicast one is withdrawn; the IPv4 session
ending — its tables forgotten, the Loc-RIB's routes withdrawn, the IPv6
session untouched — and coming back; the station restarting; the
reports counting each family; and `label-v4` taken out of the target.
Two steps say that something is not there: that no withdrawal names a
label, and that a route of the family taken out is not told. Both were
run against a build with `0x000000` as the withdrawn label and with a
target shown every family for a view it is shown of any; each failed
there, and nothing else did. The collector reads SAFI 4, writes
`family=` and `label=`, and keeps the labeled routes of a RIB in a
table of their own, `<rib>/label`. An IPv6 labeled route learned over
the IPv4 session — next hop `::ffff:192.168.50.2` — was in both
Adj-RIBs-In and not in the Loc-RIB: its next hop does not resolve, so
it is not selected, and the feature carries the family on an IPv6
session to have a selected route. *As built* in phase 5c-2
`bgp_bmp_vpn.feature` has two PEs in one AS — VPN-IPv4 and IPv4 unicast
between the IPv4 addresses, VPN-IPv6 between the IPv6 ones — each with
VRFs that export: the neighbor's two VRFs export the same prefix, which
is two routes under two distinguishers and a third as unicast, and the
router under test has one VRF more than its neighbor, so that the label
of its own VRF (24002) is not the label its neighbor gave the VRF of the
same name (24001). It covers the dump of each table with its End-of-RIB,
a route policy denies and one it changes, the OPEN of the Loc-RIB naming
the families, the routes of three distinguishers in one Loc-RIB with the
exported ones among them; a VPN route announced and withdrawn in each
family, told in three RIBs; a network a VRF starts to export, told in
the Loc-RIB alone; one of the two routes of a prefix withdrawn and
announced again, the other and the unicast route untouched; the IPv4
session ending — its tables forgotten, the Loc-RIB's routes withdrawn
under their distinguishers, the exports and the IPv6 session untouched —
and coming back; the station restarting; the reports counting each
family; and `vpnv4` taken out of the target. Two steps say that
something is not there: that no withdrawal names a label, and that a
route of the family taken out is not told. Both were run against a
build with `0x000000` as the withdrawn label and with a target shown
every family for a view it is shown of any; each failed there, and
nothing else did. What a whole table holds is matched as one line, so
the feature has no step that says a route is absent from a table. The
collector reads SAFI 128, writes a VPN prefix behind its distinguisher
(`[65001:21]10.2.1.0/24`), refuses a next hop whose distinguisher is not
zero, and keeps the VPN routes of a RIB in a table of their own,
`<rib>/vpn`, sorted by distinguisher. Not run live: a VPN-IPv4 route
with an IPv6 next hop, a VPN-IPv6 route with an IPv4-mapped one, a
route exported over SRv6 (label 0) and a neighbor that sends path
identifiers for a VPN family; the unit tests of the UPDATE and of the
dump have each. *As built* in phase 5c-3 `bgp_bmp_evpn.feature` has two
PEs in one AS, each with a VXLAN of VNI 10 on a bridge and a dummy
access port, so that each originates the Inclusive Multicast route of
the VNI and a MAC/IP route for every static FDB row on the port; the
neighbor also has a VRF that originates an IP Prefix route, and
announces the same prefix as a unicast route. Inbound policy prepends
an AS to every EVPN route, which is how the two RIBs of the neighbor
differ. It covers the dump of each table with its End-of-RIB — three
route types under three distinguishers in one Loc-RIB, the router's own
routes among them by way of its own VTEP — the OPEN of the Loc-RIB
naming the family; a MAC/IP route announced and withdrawn, told in
three RIBs; a MAC/IP route the router originates, told in the Loc-RIB
alone; an IP Prefix route announced and withdrawn with the label of its
VRF; the session ending — its tables forgotten, the Loc-RIB's routes
withdrawn, the router's own untouched — and coming back; the station
restarting; the reports counting the family; and `evpn` taken out of
the target. Two things are said not to be there: that no withdrawal has
a label — run against a build that leaves the label of a withdrawn
MAC/IP route as the router's own withdrawal has it, where the three
steps that say so failed and nothing else did — and that a route of the
family taken out is not told, which waits for a unicast route announced
after it — run against a build that notes what is received of every
family and queues a change whatever the target is shown, where that
step failed and nothing else did. That the dump of the session after it
has nothing of EVPN is said by its count of routes. The collector reads
AFI 25 / SAFI 70,
writes a route as `show bgp evpn` writes its key behind the
distinguisher (`[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02]`),
the label, second label, Ethernet Segment, gateway and flags that are
not zero as words of their own, `withdraw_label=` for a withdrawn route
whose label is not zero, and keeps the EVPN routes of a RIB in a table
of their own, `<rib>/evpn`, sorted by distinguisher and route type. Not
run live: route types 1, 4, 6, 7 and 8, an IPv6 next hop, a second
label, a neighbor that sends path identifiers for EVPN, and a route the
router turns down; the unit tests of the UPDATE, of the dump and of the
receive path have each. *As built* in phase 5c-4a `bgp_bmp_mup.feature`
has a MUP PE that is also a MUP controller as the neighbor: two VRFs
with a segment each (an ISD and a DSD of IPv4 MUP), one whose sessions
`pfcp-inject` establishes (an ST1 each, of the family of the UE's
address) and one that is given an Interwork segment with an IPv6
prefix later; the router itself has a Direct segment, by way of its
controller address — an IPv6 next hop on an IPv4 MUP route. It covers
the dump of each table with an End-of-RIB for each of the two families,
routes of four distinguishers in one Loc-RIB, the OPEN of the Loc-RIB
naming both families and the extended next hop capability, and the
one name in `show bgp bmp`; a session announced with its tunnel, told
again when the UE is given another, and withdrawn with the session; a
segment of IPv6 MUP announced and withdrawn; a segment the router
originates, told in the Loc-RIB alone; the session ending and coming
back; the station restarting; the reports counting each family; and
`mup` taken out of the target. Two things are said not to be there and
were run against a build that has them: that no withdrawal says a
tunnel — a build whose withdrawals write a TEID, where the two steps
that say so failed and nothing else did — and that a route of the
family taken out is not told — the build of phase 5c-3's control, which
notes what is received of every family and queues a change whatever
the target is shown, where that step failed and nothing else did. That
an originated route is not told under the neighbor waits for its
withdrawal from the Loc-RIB and was not run against a broken build. A
third control showed a step that cannot fail, which was taken out: that
the sweep of a session that ends is not told route by route holds with
the pause of the journals removed too, since a change of a neighbor
that is no longer up is dropped later; the unit test of the receive
path pins the pause. The collector reads SAFI 85 of AFI 1 and 2 as
`ipv4-mup` and `ipv6-mup`, writes a route as `show bgp mup` writes its
key (`[ST1][65001:100][ue=192.0.2.5/32]`), the tunnel of an announced
session as `teid`, `qfi`, `endpoint` and `source`, `withdraw_tunnel=`
for a withdrawn one that is not zero, and keeps the MUP routes of a
RIB, of both families, in one table, `<rib>/mup`. Not run live: a Type
2 Session Transformed route, a route type the router does not know, a
neighbor that sends path identifiers for MUP, a route without a next
hop, and a neighbor whose session carries one of the two families; the
unit tests of the UPDATE, of the dump and of the receive path have
each. *As built* in phase 5c-4b `bgp_bmp_flowspec.feature` has two
scripted speakers as the neighbors — the router originates no flow
specification — an internal one that sends three IPv4 flow
specifications and an external one that sends three IPv6 ones, which
the router holds as invalid (it has no unicast route to what they
match) and reports all the same. It covers the dump of each table with
an End-of-RIB for the family its session carries, a route with no next
hop (the collector takes an MP_REACH_NLRI of SAFI 133 whose next hop
has a length for a message it cannot read), the two families in one
Loc-RIB and in its OPEN, which has no extended next hop capability; a
flow specification sent again with another community, told again; one
withdrawn; the session ending and coming back; the station restarting;
the reports counting each family; and one of the two families taken
out of the target. `bgp_bmp_link_state.feature` has two IS-IS
topologies of two routers each: the router's own, whose six objects it
originates, and that of a BGP neighbor in another AS, which sends its
six. It covers the dump of each table, the neighbor's with its objects
alone and the Loc-RIB with the twelve — the originated ones with the
next hop `0.0.0.0` and an AS path with nothing in it; the BGP-LS
Attribute of a link and of a prefix; an originated object whose metric
changes, told again in the Loc-RIB alone; a neighbor's object whose
metric changes, told again in every RIB; an object announced later and
withdrawn; the session ending and coming back; the station restarting;
the reports counting the objects; and `link-state` taken out of the
target, after which the session is shown no RIB. The steps that say
something is not there — a family taken out is not told, nothing of
the router's own is said of a neighbor, a neighbor's table is gone with
its Peer Down — each wait for something that is told after it would
have been, and were not run against a broken build: the gate of the
first (`BmpTargetConfig::shows`) is the one phase 5c-4a's control
broke. One was, without being meant to: the feature was first run on a
build whose originated objects had an AS_SEQUENCE with no AS in it,
where the collector wrote `as_path=` for what is now `as_path=empty`.
The collector reads SAFI 133 of AFI 1 and 2 as `flowspec-ipv4` and
`flowspec-ipv6` and AFI 16388 / SAFI 71 as `link-state`, writes a flow
specification as its components (`[dst:10.27.1.0/24][dport:=80]`) and
an object as its kind, protocol and descriptors
(`[link][isis-l2][0000.0000.0001][0000.0000.0002]`), the BGP-LS
Attribute as `ls_attr=` with each TLV as type and value, and keeps the
routes in tables of their own, `<rib>/flowspec` and `<rib>/link-state`.
Not run live: a flow specification of more than a destination prefix,
a neighbor that sends path identifiers for Flow Specification — so
that a flow specification is in the Loc-RIB once —, an IPv6 next hop
on a Link-State route, an IPv6 prefix object; the unit tests of the
UPDATE, of the dump and of the receive path have each. *As built* in
phase 6a `bgp_bmp_adj_rib_out.feature` has z1 send two neighbors what
it holds — one through an outbound policy that denies a prefix and
prepends to another, one with path identifiers — and at every step
the station's table of a neighbor (`<address>/out`, the collector's
name for the O flag with the L flag) is what the neighbor's own
`received-routes` lists: the dump, a route sent and taken back, three
changes of policy and a soft reset that tell what they change and
nothing else, a neighbor that goes and comes back, the station
restarted, a view taken out, and the two statistics in each report.
*As built* in phase 6d `bgp_bmp_vrf_adj_rib_out.feature` has two VRFs
originate routes toward a CE each, at one address, one through an
outbound policy: the tables `<address>@<distinguisher>/out` against
each CE's `received-routes` through the dump, a route sent and taken
back, a change of policy told in one VRF and not in the other, a
session that ends and comes back, the station restarted, and a VRF
that stops reporting and starts again on the open session.
*As built* in phase 6b each family's own feature
(`bgp_bmp_labeled`, `_vpn`, `_evpn`, `_mup`, `_flowspec`,
`_link_state`) shows its target the Adj-RIB-Out too: the table
`<address>/out/<family>` against the receiving router's own table —
the label and the next hop the neighbor holds, which for VPN-IPv6, MUP
and Link-State are not the Loc-RIB's — through the dump, a route the
router originates and takes back, the session that comes back, the
station restarted and the family taken out, with statistics 15 and 17.
`bgp_bmp_flowspec` gained a router that is sent what the scripted
speakers announce: one flow specification of six, the others kept back
by NO_EXPORT, NO_ADVERTISE and validation, and withdrawn from it when
its community changes. Not run live: a VPN route passed on between
ASes (the router's own label behind its own address), a neighbor that
is sent path identifiers in one of these families, and an outbound
policy on them — the unit tests have the first two.
`bgp_bmp_adj_rib_out_peer_task.feature` has the router with `sharding
peer-sharding`: since 6c both families are reported — the IPv4 dump
asked of the neighbor's task, a route given to it and one it withdraws,
the session that comes back (the new task's table told as it fills,
no End-of-RIB), a station that restarts — with statistics 15 and 17.
`bgp_bmp_adj_rib_out_group_task.feature` starts the router with the
per-group egress task and two neighbors in one update group: each is
reported its own Adj-RIB-Out without its own route, a withdrawal
reaches the member that held the route only, a route both originate
moves to the other member's table when the first withdraws it, and
each report counts that member. Not run live: an `interface-neighbor`
(the RFC 8950 next hop and the table sent again when it changes),
which the unit tests have; an ADD-PATH neighbor under either task; a
regroup; either task in a VRF. The path identifiers a neighbor is sent are read by the
collector in the other direction than those it sends (`<address>/out`
has its own reader). Scenarios:
  * Initiation first, then Peer Up for an already-Established peer, with both
    OPENs decodable;
  * Peer Down with the right reason for a NOTIFICATION sent, one received, and
    a plain TCP close;
  * dump then End-of-RIB; the collector's table equals `show bgp`;
  * a route announced, changed and withdrawn after the dump arrives in each
    monitored view; a route denied by import policy appears pre-policy only;
  * a collector that stops reading is reset and resynchronized, while BGP
    sessions and convergence are unaffected;
  * collector restart: reconnect after backoff, full dump again.
* **Traps from earlier BDD work** apply: a `not contain` assertion (denied
  route absent post-policy) is mutation-tested first; a positive assertion is
  anchored on a row only the peer under test can originate.
* **Interop** (manual, before calling a phase done): one real collector —
  goBMP or OpenBMP — reads the feed without decode errors.

## 8. Locked decisions (2026-12-06)

1. **First PR = the codec crate only.** `crates/bmp-packet`, emit + parse, no
   daemon change.
2. **Config shape = the zebra-rs block style of §4** — FRR semantics, zebra-rs
   syntax, seconds rather than FRR's milliseconds. The SONiC template port
   translates; FRR's literal `bmp targets` / `bmp connect` / `bmp monitor`
   words are not mirrored.
3. **Route Monitoring is synthesized from RIB rows**, for the dump and for
   live changes, pre-policy included. The raw received PDU is not forwarded;
   carrying it from the reader task through `Event::UpdateMsg` would only be
   needed for Route Mirroring, which stays deferred (§9).
4. **The router connects; no passive listener.** FRR's `bmp listener` (an
   accept path, an address restriction and a per-address session limit,
   RFC 7854 §3.2) stays deferred (§9).

## 9. Deferred / out of scope

What was found along the way and not fixed is in
`bgp-bmp-followups.md`.

* **Route Mirroring** (type 6) — needs the raw received PDUs (§8, decision 3).
* **Passive listener** — §8, decision 4.
* **Coalescing queue** (state compression) — §3.5.
* **Adj-RIB-Out pre-policy** (and statistics 14, 16) — derivable from the
  Loc-RIB; build only on request.
* **Admin Label TLV** (RFC 8671 §6.3.1) — optional; not sent.
* **Per-neighbor monitoring filter** and **Loc-RIB filtering** (F flag).
* **Multipath / backup paths in the Loc-RIB view** — waits for a path-status
  encoding.
* **GROW drafts**: BMP TLV support (the "BMP v4" framing), the Path Status
  TLV, Route Event Logging. Not planned until they are RFCs or a collector we
  care about requires one.
* **TLS / authentication** — BMP has none; the session belongs on a management
  network. TCP-AO / MD5 on the BMP socket could reuse `bgp/auth.rs` if asked.
* **A collector.** zebra-rs is the sender only.

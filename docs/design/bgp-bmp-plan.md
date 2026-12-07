# BGP Monitoring Protocol (BMP) sender — design & phasing plan

Plan for a BMP sender in zebra-rs BGP: the router opens a TCP session to a
monitoring station (collector) and streams its BGP state to it, read-only —
session events, the per-peer Adj-RIB-In before and after inbound policy, the
Loc-RIB, and later the Adj-RIB-Out. The collector never peers with the router
and cannot change it. References consulted: RFC 7854 (BMP), RFC 8671
(Adj-RIB-Out), RFC 9069 (Loc-RIB), RFC 9736 (Peer Up TLV namespace), and FRR's
`bmp targets` configuration model.

Status: **design agreed (2026-12-06). Phase 1 — the codec,
`crates/bmp-packet` — is in the tree; phases 2 to 6 are not started.** The
four decisions in §8 are locked.

## 0. What is already in the tree

Verified against `main` at `aa4ff91b` (v26.12.2); the RPKI row at `c5d13fb7`.

| Piece | State |
|---|---|
| BMP code | none — no codec, no YANG, no task |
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
| 1 | Statistics Report | yes | phase 5 |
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
  the RD for a VRF.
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

## 3. Architecture

```
  BGP main task ──┐
  (global)        │  BmpEvent (Arc'd rows, not bytes)
                  ├──▶ per-target bounded queue ──▶ target task ──TCP──▶ collector
  BgpVrf tasks ───┘     try_send, never awaited      encode + write
        ▲                                                │
        └──────── depth gauge / target up / target down ─┘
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
  * `config.rs` — staged target configuration and the commit diff.
  * `event.rs` — `BmpEvent`, peer identity, the view enum.
  * `target.rs` — the per-target task: connect, backoff, encode, write.
  * `dump.rs` — the initial-dump cursor driven by the owning BGP task.
  * `show.rs` — `show bgp bmp`.
* **`zebra-rs/yang/zebra-bgp-bmp.yang`** — the config augment (§4).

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

(A sketch — the first sender PR fixes the real shape.)

* A route event is an NLRI and an `Arc<BgpAttr>` the RIB already holds, so a
  tap is a pointer clone. **Encoding happens in the target task**, off the BGP
  main loop.
* The tap is `Option`al state on `Bgp` / `BgpVrf`. With no target configured
  it is one `is_none()` branch per site.
* Each target has a view/family filter; the tap checks it before building an
  event, so an unmonitored view costs nothing.
* **The BGP task never awaits a collector.** Sends are `try_send` on a bounded
  queue; what happens when it is full is §3.5.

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

### 3.9 VRF

* A `BgpVrf` task holds clones of the target senders and taps its own peers
  and shard the same way the global task does.
* Its peers use **peer type 1** with the VRF's RD as distinguisher; a VRF with
  no RD uses **peer type 2** with a locally unique value.
* Its Loc-RIB is an emulated peer of **type 3** with the RD, the VRF's
  router-id, and the VRF name in the Table Name TLV.
* Targets are configured once under the global `router bgp`; which VRFs feed
  them is a per-VRF opt-in. Not in the first sender PRs.

### 3.10 Statistics

Sent every `stats-interval` per monitored peer, only the types zebra-rs has:

| Stat | Source today |
|---|---|
| 7, 9 — routes in Adj-RIB-In (total, per AFI/SAFI) | `ShardAdjIn::count` + `MainAdjIn`; `ShardMsg::CountAdjInV4All` at shards > 1 |
| 8, 10 — routes in Loc-RIB (total, per AFI/SAFI) | table sizes, on the Loc-RIB emulated peer |
| 0 — prefixes rejected by inbound policy | **not counted** — needs a per-peer counter (a cumulative counter, so "received − accepted" is not it) |
| 3, 4, 5 — CLUSTER_LIST / AS_PATH / ORIGINATOR_ID loops | **not counted** — add where the checks sit |
| 11, 12 — treat-as-withdraw updates / prefixes | **not counted** |
| 1, 2, 13 — duplicate advertisements / withdraws / updates | not counted; low value, skip unless asked |
| 14–17 — Adj-RIB-Out | with phase 6 |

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
| `stats-interval` | seconds, 0 = off (default) | phase 5 |
| `afi-safi <name>` | the shared `afi-safi` name enum | families to monitor |
| `adj-rib-in-pre`, `adj-rib-in-post`, `loc-rib` | presence flags (`type empty`) | name it to enable, as in `tracing`; `adj-rib-out-*` join in phase 6 |

Behaviour:

* **Commit-time diff**, like `mup-c`: callbacks stage and mark dirty; the diff
  at `CommitEnd` spawns, reconfigures or tears down target tasks.
* A change to `address`, `port` or `source-address` reconnects the target. A
  change to its monitored views resets the session (a collector cannot be told
  that a view stopped other than by Peer Down / a new session); adding a
  family can be done in place later as an optimization.
* All peers are monitored. Restricting a target to some neighbors is a later
  leaf (`neighbor` opt-out or a peer-list reference), not in the first PRs.
* **FRR equivalence**, for the SONiC template port: `bmp targets NAME` ↔
  `target NAME`; `bmp connect HOST port P min-retry A max-retry B` ↔
  `address` / `port` / `min-retry` / `max-retry` (FRR takes milliseconds);
  `bmp monitor ipv4 unicast pre-policy | post-policy | loc-rib` ↔ the presence
  flags; `bmp stats interval` ↔ `stats-interval`; `bmp mirror` and
  `bmp listener` have no counterpart yet (§9).

## 5. Show, tracing, docs

* `show bgp bmp` — per target: state (idle / connecting / up), collector
  address, uptime, reconnect count and last close reason, monitored views,
  queue depth and high-water mark, overrun count, messages sent per type, dump
  progress while one is running. JSON form alongside, as for other shows.
* A `bmp` tracing category under `router bgp tracing` for session events and
  overruns.
* Book: a new BGP chapter ("BGP Monitoring Protocol"), plus the RFCs in
  `appendix-b-supported-rfcs.md` as each lands.
* `CHANGELOG.yaml` entry from the first PR an operator can see (phase 2);
  the codec alone changes nothing they run.

## 6. Phasing

Each phase is one PR, smallest first. A later phase is not started before the
earlier one is reviewed — its shape may change the next.

| # | PR | Content | Depends on |
|---|---|---|---|
| 1 | `bmp-packet` codec — **done** | common header, per-peer header (all flags and peer types), Initiation, Termination, Peer Up, Peer Down, Route Monitoring, Statistics Report; emit + parse; round-trip and truncation tests. **No daemon change** | nothing |
| 2 | Sender skeleton | YANG + config + commit diff; target task with connect / backoff / Initiation / Termination; keep both OPENs of the connection that wins (also after an RFC 4271 §6.8 collision); Peer Up / Peer Down for global-instance peers (`iter_all()`, so unnumbered peers are included); `show bgp bmp`; BDD collector | 1 |
| 3 | Loc-RIB (RFC 9069) | emulated peer, IPv4 + IPv6 unicast, paced dump, live deltas, bounded queue and overrun → resync, session epoch | 2 |
| 4 | Adj-RIB-In | post-policy and pre-policy, IPv4 + IPv6 unicast, at one shard; then the pool gather for the pre-policy dump at shards > 1 | 3 |
| 5 | Breadth | Statistics Reports with the new counters; VRF instances; labeled-unicast, VPN, EVPN and the other families | 4 |
| 6 | Adj-RIB-Out (RFC 8671) | post-policy across the three egress models; stats 14–17 | 5 |

Phase 4 may split in two (one shard, then the pool gather) if the gather
turns out larger than expected.

## 7. Testing

* **Codec**: round-trip every message; fixed byte vectors for the headers;
  truncated and oversized inputs return errors, never panic.
* **Sender unit tests**: backoff schedule; overrun marks the target and stops
  the feed; an event with a stale epoch is dropped; dump parks over the
  high-water mark and resumes below it.
* **BDD**: a scripted collector in `bdd/tests/scripts/` (next to the existing
  scripted BGP senders) that accepts the session, parses BMP, and writes one
  JSON line per message for the steps to assert on. Scenarios:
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

* **Route Mirroring** (type 6) — needs the raw received PDUs (§8, decision 3).
* **Passive listener** — §8, decision 4.
* **Coalescing queue** (state compression) — §3.5.
* **Adj-RIB-Out pre-policy** — derivable from the Loc-RIB; build only on
  request.
* **Per-neighbor monitoring filter** and **Loc-RIB filtering** (F flag).
* **Multipath / backup paths in the Loc-RIB view** — waits for a path-status
  encoding.
* **GROW drafts**: BMP TLV support (the "BMP v4" framing), the Path Status
  TLV, Route Event Logging. Not planned until they are RFCs or a collector we
  care about requires one.
* **TLS / authentication** — BMP has none; the session belongs on a management
  network. TCP-AO / MD5 on the BMP socket could reuse `bgp/auth.rs` if asked.
* **A collector.** zebra-rs is the sender only.

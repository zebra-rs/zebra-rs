# BGP best path and next-hop tracking — follow-ups not fixed

Status as of 2026-12-16. Four PRs are merged:

- **#2876**: CLUSTER_LIST length and the peer address as best-path tie
  breaks.
- **#2878**: the IGP cost to the next hop (RFC 4271 9.1.2.2 (e)); multipath
  now requires equal IGP costs.
- **#2884**: next-hop tracking follows the next hop an inbound policy sets;
  a prefix stops depending on a received next hop no path of it uses.
- **#2886**: with a shard pool, a release no longer takes the tracking a
  queued UPDATE needs; main's read replica takes a change of IGP cost.

This file lists what was found along the way and **not fixed**, the
decisions taken without confirmation, and the paperwork owed. Each entry says
how it was found: *seen* (in a run or a test) or *read* (in the code, not
reproduced). It also says where to start.

## 1. Not fixed

### 1.1 Per-VRF instances track no next hops

A per-VRF BGP instance has no next-hop cache (`nexthop_cache: None`), so
none of the four PRs reach it:

- every path has IGP cost 0, so step (e) never decides between two paths;
- a path's next-hop reachability is not followed;
- an inbound `set next-hop` is not tracked.

Pre-existing. *Read.*
Start: where `inst.rs` builds the VRF instance's `BgpTop`, and
`route_soft_in_peer_table`, which replays there (the VRF instance replays
on a policy change, while the global instance sends a Route Refresh).

### 1.2 A shard pool keeps the received next hop's dependency

When inbound policy denies a route or sets another next hop, the inline
shard (N=1) hands the received next hop back
(`ShardOut::ReleaseNexthopV4`). Pool workers (`ShardNht::Pool`) do not:

- the prefix stays a dependency of a next hop none of its paths uses, and
  is re-evaluated for nothing when that next hop changes;
- a policy that denies a neighbor's whole table keeps one dependency per
  prefix.

Withheld in #2884 because another neighbor's UPDATE with the same next hop
could be on its way to the worker. **#2886 likely removes that reason**:
the reduce now tracks again the next hop of every path a delta adds
(`nht_retrack_added_v4`), and a delta always comes after the release that
preceded it at the worker. Letting the pool release too needs a test of
that ordering (deny from A, then B's UPDATE with the same next hop, both
dispatched before either is reduced). *Read.*
Start: `shard/dispatch.rs` `received_nexthop_unused_v4`.

### 1.3 A released next hop stays registered with the RIB

`NexthopCache::release_dep` keeps the cache entry, and with it the RIB
registration, after its last dependency goes. This is on purpose:
unregistering cost two RIB messages per denied prefix, and the next route
with that next hop finds its state at once.

The entry goes only when a later `untrack` leaves it without dependencies.
A next hop that only denied routes ever used therefore stays registered
until BGP restarts. The leak is bounded by the number of distinct such next
hops. *Read.*
Start: `nht.rs` `release_dep`. One way: sweep dep-less entries from
`event_upkeep` after a hold time.

### 1.4 `TrackNexthopV4` overlaps the reduce's re-track

Since #2886 the reduce tracks the next hop of every received path a delta
adds, so the path an inbound `set next-hop` produced is tracked twice:

- by `nht_retrack_added_v4` on the `BestPathV4` delta;
- by `ShardOut::TrackNexthopV4` right after it.

When the next hop is already resolved, its re-evaluation is queued twice.
This is harmless, since re-evaluation is idempotent. *Read.*
Cleanup: drop `TrackNexthopV4` once the soft-in replay
(`handle_soft_in_v4`) is checked to report the paths it restamps as
`added`.

### 1.5 The global instance's soft-in replay is unreachable

The `soft-reconfiguration inbound` node was removed from the YANG model in
8d261f5c9, on purpose. In the global instance, a policy change and
`clear … soft in` therefore send a Route Refresh. `apply_soft_in_peer`,
`route_soft_in_peer_table` and `ShardMsg::SoftInV4` are reached there only
from tests. #2884 still made them track next hops the way ingest does.
*Read.*
Decide: remove the global path, or bring the knob back.

### 1.6 Next-hop tracking cannot be seen

No command shows BGP's next-hop cache (next hop, state, IGP cost,
dependent prefixes, registered or not). The registration, release and
re-track behaviour of #2884 and #2886 is therefore covered by unit tests
only; BDD can only observe its effect on best-path selection.
Start: a `show bgp nexthop` (FRR has one).

## 2. Checked: not affected

- **IPv6, VPN and labeled unicast.** Their UPDATEs are handled by main's
  own shard, in line (`bgp.shard.handle`, not `pool.dispatch`), and they
  track the next hop after policy. The race #2886 fixed needs a pool
  worker, so it cannot happen for them; nor can the missed `set next-hop`
  of #2884. *Read.*
- **Originated routes and RFC 8950 paths** are never tracked (the re-track
  skips them, as ingest does).

## 3. Decisions not confirmed

- **Confirmed by the user:** multipath requires an equal IGP cost.
- Best-path reasons renamed: "origin attribute" became "eBGP over iBGP" for
  the eBGP/iBGP step; "lowest peer" became "lowest peer address".
- `show bgp <prefix>` prints `Reason:` on the best path only (VPN detail
  prints it on every path).
- The soft-in replay takes the reachability and IGP cost from the Loc-RIB
  row it replaces when that row tracks the same next hop
  (`inherit_nexthop_state`).
- The RIB registration stays on release (§1.3).
- Pool workers do not release (§1.2).

## 4. Owed

- **CHANGELOG** for #2876, #2878, #2884 and #2886.
- **Upgrade note** for #2878. Multipath now requires an equal IGP cost to
  the next hop, so a prefix whose equal paths reach next hops at different
  IGP costs installs fewer paths after the upgrade. Step (e) can also pick
  another best path than before.

The book is up to date: `ch-02-44-bgp-bestpath-med.md` has the IGP cost step,
the `IGP metric` field, and the rule that multipath needs equal IGP costs.

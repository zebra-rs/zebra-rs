# IS-IS — follow-ups not fixed

Status as of 2026-12-16. This file collects what the IS-IS work of
#2765 to #2872 left open, and a few older items (2.1): choices made in
merged PRs that the maintainer has not confirmed, defects found along
the way and **not fixed**, and open design questions. A few daemon
defects found during the same work are in section 4. The PR that fixes
an item takes it out of this file.

Each defect says how it was found: *seen* (in a run), *measured* (a run
with numbers), or *read* (in the code, not reproduced). Where it helps,
it says where to start.

## 1. Choices in merged PRs, not confirmed

Each was stated in the PR body. The PR was merged without a comment on
it, which is not a confirmation.

### 1.1 Leaving a level (#2818)

- **A LAN neighbour is told nothing.** When a level is taken off a LAN
  circuit, the Hellos of that level stop and the neighbour keeps its
  adjacency until the hold time runs out, as for a router that is gone.
  Telling it would take a last Hello with an empty neighbour list, which
  is new wire behaviour. Same question as 3.3.
- **`is-type` keeps the near end's adjacencies.** A router that leaves a
  level with `is-type` keeps that level's adjacencies until the hold
  time, so that the purge of its own LSPs is flooded over them. Its
  point-to-point neighbours end their side on its next Hello (the rule
  below). Purge-then-teardown is not a one-liner: flooding is
  asynchronous through `Message::Srm`.
- **The receive rule reads the neighbour's circuit type only.**
  `packet::hello_p2p_recv` ends an adjacency whose level is missing from
  the circuit type of the neighbour's Hello (`!has_level(pdu_level,
  level)`). It does not look at this link's own level.

### 1.2 A bounce and BFD (#2777)

A network-type change, and passive to active, are a link-down plus
link-up (a *bounce*), not a leave. Nothing is released for an Up
neighbour: its BFD session stays subscribed and its hold-down pin stays.
The reason is that the adjacency is expected back, and releasing would
flap the peer's BFD and get this router pinned there. If the adjacency
never comes back (a network-type mismatch), the session stays subscribed.

### 1.3 Link-down and the hold-down (#2796)

A kernel link-down forgets the BFD hold-down (the pins are drained). One
behaviour, whichever of netlink and BFD reports first; FRR also drops
the session with the adjacency. Cost: a session that failed on an
IP-only fault and then sees a link flap comes back on Hellos alone. The
alternative keeps the pin for one hold time.

### 1.4 Level-1-2 circuits and BFD (#2806)

- The stand-in timer for a neighbour held down at both levels runs for
  the longer of the two hold times.
- A neighbour held down at both levels and heard from at one keeps its
  session; the silent level's pin goes.
- A BFD Down event where BFD is not enabled is ignored.

### 1.5 Send and link-up logging (#2813)

- A PDU the kernel refuses because the interface is down (`ENETDOWN`) or
  gone (`ENXIO`) is a debug line, not a warning.
- A link the kernel refuses to bring up is a warning that names the
  link (it was an info line).
- One line per interface per 10 s.
- The kernel is still asked to bring every link up at every start (no
  skip from the cached state).

### 1.6 Daemon logging and pid file (#2796)

- **`--daemon` with the default `--log-output=stdout` writes no log at
  all.** The "a daemon defaults to syslog" branch in `rib/logging.rs`
  is dead since 5aa47d67 (2025-06-05): a log configuration is always
  passed. Either restore syslog as the daemon default, or keep stdout
  and say so.
- **The default pid file.** The book and the `--pid-file` help say a
  daemon writes `/var/run/zebra-rs.pid` by default. Since a9dfe52c
  (2026-05-20) no pid file is written without `--pid-file`. Either the
  default comes back or the text goes.

### 1.7 SPF and the router's own links (#2872)

- **SPF takes this router's first hops from its live adjacencies, not
  from its own LSP.** An entry of the own LSP that pairs with no Up
  adjacency is left out of the base, MT 2 and Flex-Algo graphs
  (`own_entry_interfaces` in `isis/graph.rs`). The other way was to
  build the own LSP before each SPF. The choice follows ISO 10589
  Annex C.2.4, step 0, which takes the first hops from the adjacency
  database. That was cited from memory: the ISO text is not in `rfc/`.
- The LAN case is not covered by it; see 3.1.

## 2. Narrow metrics (`metric-style`)

Questions open since the narrow-metric work (#2757 to #2763, in
v26.12.2):

- **Per-level `metric-style`.** The style is instance-wide: level 1
  narrow with level 2 wide is not possible.
- **Warnings only in `show isis summary`.** No log line is written when
  a feature is configured but not advertised, or when a router's
  reachability is in the style this one does not read.
- **The `segment-routing srv6` entry of the narrow-style warning may be
  over-eager with multi-topology.** End.X SIDs also ride TLV 222. Not
  looked at.
- **No maximum-metric link exclusion in the wide SPF.** A link
  advertised at 2^24-1 is not left out of the SPF, and the interface
  `metric` leaf is a `uint32` with no range. Pre-existing. *Read.*
- **The IPv6 topology graph (`graph_mt2`) carries no incoming links.**
  It matters only if a reverse SPF (TI-LFA) runs on it. *Read*, impact
  not tested.

The order of external and internal metrics across levels, once open
here, was settled by #2832 (RFC 5302 section 3.2).

### 2.1 Prefix Attribute Flags (#2747)

#2747 (2026-12-03, before the range of this file) decodes and shows the
RFC 7794 Prefix Attribute Flags sub-TLV that Cisco IOS sends with wide
metrics. Left open:

- zebra-rs does not originate the sub-TLV.
- Nothing acts on its flags: R on a prefix passed between levels, N for
  a node SID.
- Bits 5 and 6 have no name: the IANA registry was not checked (they may
  be the U and UP flags of the unreachable-prefix work).
- Not tested against a live Cisco router: the test octets were rebuilt
  from two dumps.

## 3. IS-IS, found and not fixed

### 3.1 Routing

- **A LAN member that is lost is still a path until the pseudonode's
  LSP drops it.** SPF takes this router's own links from its
  adjacencies (the own LSP's entries that still pair with one), so a
  lost point-to-point neighbour is no first hop at once. On a LAN the
  router's own entry is the pseudonode, whose adjacency stays; the
  members are listed by the pseudonode's LSP, which the Designated IS
  rebuilds after `lsp-gen-interval`. Until then the shortest path to
  what is behind a lost member goes through it, has no next hop, and
  the routes behind it are gone though another way is up. *Read*, not
  run.
- **A TI-LFA repair may name the Adjacency-SID of the wrong parallel
  link.** `adj_sid_label_for_link` (`tilfa.rs`) takes the first Adj-SID
  under any IS reachability entry that names the far router: with
  parallel links between two routers of the repair path, it can be the
  label of a link other than the one the repair runs over. The traffic
  still reaches the same router. *Read* (while fixing the Adjacency-SID
  next hops of parallel links).
- **Mirror SID repair across levels.** A level-1 route in use has no
  in-route Mirror SID repair when only level 2 has the Mirror SID.
  *Seen* (#2844).
- **No code copies routes between levels.** Level 1 is not advertised
  into level 2, and nothing is leaked down with the up/down bit; every
  origination site calls `with_distribution(false)`. From a grep of
  `isis/lsp.rs`, not a full read: a question as much as a finding.

### 3.2 Adjacencies

- **A level-1 adjacency whose neighbour changed its area lingers until
  the hold time.** *Read.*
- **An adjacency that fell from Up to Init and then timed out keeps its
  BFD session**, when the session itself never failed (the adjacency
  keeps its `bfd_key`). *Read.*
- **A queued hold-down expiry can release early** if the session goes
  Up and Down again before the queued message is handled. Millisecond
  window. *Read.*
- **Interface flags are read once.** The framing and the default circuit
  type come from the flags a link had when IS-IS first saw it; a later
  change is not followed. *Read.*

### 3.3 Hellos

- **The far end is not told when IS-IS leaves an interface without
  BFD.** It holds the adjacency for the hold time of the last Hello.
  With BFD it drops within the detection time. Same question as the
  LAN case in 1.1.
- **Deleting a whole interface entry can send one stray Hello with the
  default hold time.** The leaves of one commit are applied one at a
  time: the multiplier leaf is gone while IS-IS is still enabled. *Seen*
  once (state Up, 30 s); not seen on another run.
- **Hellos into a link that is down.** One Hello is sent at the moment
  a link goes down (`ENETDOWN`, a debug line since #2813), which is
  harmless. To check: whether the Hello timer, re-armed by
  `addr_update`, keeps sending into the down link periodically.

### 3.4 Flooding and the LSDB

- **The LSP flood guard does not count the LLC header.** `flood.rs`
  compares `lsp-mtu` with the interface MTU without the three LLC
  octets. *Read.*
- **A neighbour that never acknowledges is re-sent to every 5 s with no
  log line** (point-to-point retransmission, #2788).
- **CSNP handling does not leave out zero-lifetime LSPs.** #2816 left
  CSNP and PSNP on the full LSDB on purpose (`Lsdb::iter` rather than
  `Lsdb::live`).
- **The source MAC of a CSNP or PSNP is not compared** with the
  neighbour's.
- **Two versions of an LSP with the same sequence number and different
  checksums are read as the same.** `Recency` (`lsdb.rs`) compares the
  sequence number and whether the LSP is a purge, not the checksum.
  ISO 10589 7.3.16.2 treats this as LSP confusion. *Read* (#2792).
- **A purge of an LSP that is not held is stored and sent on.**
  `lsp_recv` takes no database entry the same way as a newer version
  (`None | Some(Ordering::Greater)`). ISO 10589 7.3.16.4 a says to
  acknowledge such a purge and not keep it. *Read* (#2792).
- **Fragments of a router whose LSP number zero is missing or purged
  are still read** by the prefix maps and BGP-LS (not by the graphs, so
  no route comes of it). *Read* (#2816).
- **`lsp-refresh-interval` above the LSP lifetime lets a router's own
  LSP run out.** The book says the refresh is clamped to the lifetime
  minus 65 s. *Read* (#2810).
- **During graceful restart an LSP's expiry is dropped.** The
  `restarting` gate drops the expiry message, and the one-shot timer has
  already fired, so the entry has no timer left. *Read* (#2810).
- **The lifetime is rounded down a second per hop:** the farthest router
  purges first (17 s against 18 s). *Seen* (#2810).
- **A router whose LSP is only held as a purge is listed** by system ID
  in `show isis database` and `show isis neighbor`, and the Holdtime
  column counts the purge's minute like a lifetime. *Seen* (#2810).

### 3.5 Show and logging

- **Where the up/down bit is still not shown.** #2857 shows it in
  `show isis database detail` (`(Metric: N, Down)` in TLVs 135, 235, 236
  and 237) and in `show isis route` (`30 down`, `[metric 30, down]` in
  `detail`, `"down"` in JSON). Not marked: the SPF tree of `show isis
  route` and `show isis topology` (left out on purpose: FRR's tree does
  not mark it either), and `show isis flex-algo … route`. *Read.*
- **The external flag of a wide IPv6 prefix is not shown.** The X flag of
  TLVs 236 and 237 is not printed in `show isis database detail`; only
  the old-style TLV 130 shows `External Metric`. The `show isis route`
  table does not mark an external route either. *Read.*
- **20 of the 25 `warn!` sites under `zebra-rs/src/isis` carry no
  `proto="isis"` field** (count of 2026-12-09), though the book
  (Conditional Tracing, "Warnings stay on") says warnings are tagged
  with it. The sites added in #2813 have it.

## 4. Daemon

Found during the IS-IS work (#2796, #2813):

- **A second daemon given a running daemon's `--pid-file` overwrites
  that file before it fails** at the bind. Writing the pid file after
  the bind would avoid it.
- **A panic in a daemonized process goes to `/dev/null`.** There is no
  panic hook.
- **Addresses swept from the host's `lo` are not restored for good.**
  A BDD run from another checkout on the same host swept the host
  daemon's `lo` addresses (`sweep_host_loopback_addrs`); `addr_recover`
  gave up after 3 deletions in 60 s. Open: restore the addresses, and
  whether `addr_recover` should retry when its 600 s cool-down ends
  (`lo` never bounces). *Seen* (2026-12-03, #2746).
- **zebra-rs brings up the kernel's fallback tunnel devices**
  (`gre0`, `ip6tnl0`, `ip6gre0`) like every other link. Documented
  since #2813, not changed.

## 5. Tests and interop

- **No FRR or vendor interop run for #2777 to #2818 and #2852.** The
  #2832 work ran FRR 10.3.1. A candidate is a level taken off a
  point-to-point circuit, with FRR as the neighbour. For #2834 (a DIS
  that returns to a level) FRR ran against the fix only, not against
  the build without it.
- **FRR does not use the up/down bit to choose a route.** zebra-rs puts a
  route to a prefix that came down behind one that did not, at any cost
  (RFC 5302 section 3.2, RFC 5308 section 5; confirmed by the maintainer
  2026-12-09). FRR 10.3.1 shows the bit and ignores it: next to an FRR
  router the two can use different routes to such a prefix. *Measured*
  with the scripted router of `isis_updown_bit`: a level-1 entry with
  the bit, zebra-rs `[115/15]` (level 2), FRR `[115/30]` (level 1); an
  IPv6 prefix at level 2 whose nearer router's entry has the bit,
  zebra-rs `[115/20]`, FRR `[115/10]`. Neither the book nor this file
  said so before.
- **Unit tests only, not seen in a lab:**
  - #2841: the SR-MPLS Flex-Algo routes, and the SRv6 colour-steering
    End SID where both levels have one (level 1's is used). Only BGP
    colour steering reads them.
  - #2844: a hold-down that runs out at one level while the other level
    still wants the backup; a backup installed again when the next hop
    toward the protector changes.
  - #2846: `distribute rib` turned on where level 2's route is the one
    in use (level 1's is sent first, then level 2's).
- **The `vpp_*` BDD features were not run** in the wide passes of #2832's
  follow-ups and #2857: the host had no VPP.
- **`isis_lsp_expiry` no longer checks that refreshes arrive.** #2821
  took out the step that waited for one exact sequence number. A step
  on a range of sequence numbers would keep the check, at about 15 s a
  run.

## 6. CHANGELOG and upgrade notes

Done at the v26.12.3 cut (2026-12-10): its entry covers the IS-IS work
of #2765 to #2857 and the daemon start log of #2796, and its upgrade
notes cover IS-IS over GRE (#2770), `min-lsp-arrival-time` off by
default (#2781, #2788) and `lsp-gen-interval secondary-wait` (#2852).
Left:

- **Owed at the next cut**, merged after v26.12.3: #2871 (an
  Adjacency-SID label is installed on its own link only, not on every
  parallel link to the same neighbour) and #2872 (SPF takes this
  router's own links from its adjacencies; a lost point-to-point
  neighbour stops being a first hop at once).
- #2777's PR description still blames the harness's one-second start
  sleep for a failure whose cause was a stop-then-start race on the vty
  address.

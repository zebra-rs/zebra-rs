# IS-IS — follow-ups not fixed

Status as of 2026-12-09 (main `6e3d491c`). This file collects what the
IS-IS work of #2765 to #2852 left open: choices made in merged PRs that
the maintainer has not confirmed, defects found along the way and **not
fixed**, open design questions, and what still owes a CHANGELOG entry. A
few daemon defects found during the same work are at the end.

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

## 3. IS-IS, found and not fixed

### 3.1 Routing

- **SPF runs on the old own LSP against the new neighbour table.** After
  an adjacency is lost, SPF runs at once while the router's own LSP
  still lists the neighbour, so the routes behind the adjacency are
  gone until the LSP is rebuilt. *Measured* before #2852: no route for
  5.2 s when the change came 12 s after start, 0.5 s when it came 20 s
  after. Since #2852 the gap is 50 to 200 ms in the usual case, and can
  still reach 5 s deep in a burst (`lsp-gen-interval maximum-wait`).
  Fixing it means building the own LSP before SPF, or having SPF read
  the new neighbour table. Needs a design choice.
- **An Adjacency-SID label gets a next hop on every parallel link to
  the neighbour at that level.** Label 15000 is installed via `i1` and
  `i2` at once. `build_adjacency_ilm` resolves by system ID over all
  links. *Measured* (in the #2832 follow-ups).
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

- **The up/down bit is not shown.** `show isis database detail` and
  `show isis route` do not mark a prefix whose entry carries it; FRR
  prints `Down`.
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
- **zebra-rs brings up the kernel's fallback tunnel devices**
  (`gre0`, `ip6tnl0`, `ip6gre0`) like every other link. Documented
  since #2813, not changed.

## 5. Tests and interop

- **No FRR or vendor interop run for #2777 to #2818 and #2852.** The
  #2832 work ran FRR 10.3.1. A candidate is a level taken off a
  point-to-point circuit, with FRR as the neighbour.
- **`isis_lsp_expiry` no longer checks that refreshes arrive.** #2821
  took out the step that waited for one exact sequence number. A step
  on a range of sequence numbers would keep the check, at about 15 s a
  run.

## 6. CHANGELOG and upgrade notes owed

CHANGELOG entries are written at the release cut. Owed from #2765 on:

- IS-IS: #2767, #2770, #2774, #2777, #2780, #2781, #2783, #2785, #2786,
  #2788, #2789, #2796, #2806, #2813, #2818, #2852; and #2832 with its
  follow-ups #2834, #2837, #2841, #2843, #2844, #2846.
- Daemon: #2796. RIB: #2813.
- Upgrade notes:
  - #2770: IS-IS over GRE peers differently.
  - #2781 and #2788: flooding timing.
  - #2852: `lsp-gen-interval secondary-wait` defaults to 200 ms; set
    `secondary-wait 5000` to keep the old spacing.
- #2777's PR description still blames the harness's one-second start
  sleep for a failure whose cause was a stop-then-start race on the vty
  address.

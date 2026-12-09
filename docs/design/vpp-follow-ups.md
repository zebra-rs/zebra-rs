# VPP data plane — follow-ups

Snapshot of what is left of the VPP integration, as of 2026-12-09:
zebra-rs `main` after PR #2853 (decisions D10 – D14), and the `zebra-rs/vpp`
fork at `b33eb3105`. Phases 0 to 6 of the plan are built and were run.
This memo gathers in one place what is still to do, so that the next piece
of work can be picked from a list instead of being re-derived from the
plan.

The plan, `vpp-zebra-rs-plan.md`, stays the reference: each item below
names the section it comes from, where the detail is. When an item is
done, mark it done here and in the section it came from.

What orders the work:

- **D10 — EVPN first.** What EVPN needs comes before the rest: questions
  12 and 13 (§2 below) and the EVPN gaps of §5.
- **D11 — VPP sits beside the eBPF engine.** The contract stays shared:
  additions to it stay additive, and what both engines can do is tested on
  both.
- **D14 — a restart of zebra-rs is to be hitless**, by graceful restart.
  The leftover sweep stays at 120 s for now.

Not on this list, because they are settled: VPP restarts together with
zebra-rs (D13), and `--claim-main-bgp` stays an explicit flag (D12).

---

## 1. Hitless restart (D14)

| Item | Where | Notes |
|---|---|---|
| **Graceful restart with VPP as the data plane.** Restart zebra-rs on a VPP router whose BGP, OSPF and IS-IS neighbours act as helpers, and show that nothing is lost. | plan §8.2, §9.4 | All three protocols have a restarter in zebra-rs. Nothing was ever run with graceful restart on VPP. The first run of §9.4 lost the neighbours' routes because their sessions dropped. This is a BDD feature, mostly. |
| **OSPF's leftovers outlive the RIB's sweep.** OSPF keeps them while its graceful restart lasts and sweeps them itself; the engine loses them at the RIB's sweep. | plan §9.4 | With the sweep at 120 s (D14), the answer for now is to raise `--leftover-sweep-time` on such a router. Write that into the book when the feature above is done. |
| **End the leftover sweep and the resync on convergence.** | plan §8.2 | Deferred by D14. When every configured protocol has converged, with the timer as the bound. |
| **What subscribers re-send after an engine comes up** (an Ethernet segment, for one) arrives after the replay, outside the resync markers. | plan §9.4 | No engine holds such state across a resync yet. Matters once one does. |
| **A `ResyncEnd` that fails is not retried.** The engine keeps its stale state until the next resync. | plan §9.4 | |

## 2. Open questions with a known shape

From plan §11. 12 and 13 come first (D10).

| # | Question | Notes |
|---|---|---|
| 12 | **Local bias at an Ethernet segment.** Over VXLAN and SRv6 the plugin has the non-DF PE send its own ports' flooded frames to the segment (RFC 8365 §8.3.1). The contract's `SetEsRole` says such a PE withholds them. | Both ends of a segment must do the same. A segment with one PE on VPP and one on the eBPF engine has to be checked before it is run (D11 makes that a supported setup). Plan §9.8. |
| 13 | **Service SIDs change across a restart of zebra-rs**, for a VNI and for a wire. Forwarding comes back when BGP advertises the new ones. Labels are given out anew the same way. | Mostly zebra-rs: keep the SIDs (and labels) of a service stable across a restart. Plan §9.8. |
| 10 | **Source of the SRv6 encapsulation.** It is the first local SID installed, so it is not the same in every run, and a change of it remakes every policy. | Configure it in zebra-rs, the loopback by default. Plan §9.6. |
| 11 | **The implicit null label.** The tee drops it; the plugin guesses it for host routes of the default table with a gateway and no label, and misses a PE behind a shorter prefix. | A flag on the nexthop in the contract, set where the neighbour advertised implicit null. Additive (D11). Plan §8.2, §9.7. |
| 14 | **Size of a frame over SRv6.** A frame that no longer fits a link after the 40 bytes of encapsulation is dropped, and no host is told. | Decide the behaviour first. Plan §9.8. |
| 16 | **A PDR's address must be one of VPP's.** VPP hands UDP only packets addressed to it. A UPF whose N3 address is on a Linux loopback alone would need those packets punted. | Decide the behaviour first. Plan §9.9. |
| 17 | **A branch of a replication segment on this router.** The plugin takes `local` branches; zebra-rs sends every branch as remote. | zebra-rs side. Plan §9.9. |
| 8 | **cradle-rs lacks the three RPCs of Phase 2b** (`GetCapabilities`, `ResyncBegin`, `ResyncEnd`). | cradle-rs work, outside this tree. Plan §8.1. |

## 3. zebra-rs

| Item | Where | Notes |
|---|---|---|
| **Tee blackhole and unreachable routes.** | plan §8.1, §8.2 | On VPP a FIB miss is a drop, and a covering less-specific route forwards instead. Needs a contract addition. |
| **Withdraw the inclusive multicast route of an EVPN-over-MPLS instance whose bridge is deleted.** | plan §8.2, §9.7 | EVPN (D10). |
| **Gate features on capabilities.** `GetCapabilities` is asked and kept; only the resync reads it. | plan §8.2 | For example, advertise EVPN multihoming only to an engine that filters non-DF traffic. |
| **Explicit local pop.** zebra-rs infers a local pop from the nexthop address (`rib/route.rs`), for the cradle tee. | security review of PR #2847 | Make it an explicit flag. The same pop is already reachable through the router's own node-SID label, so this is hardening, not a hole. |
| **Labels which are switched get no backup** from zebra-rs. | plan §9.9 | TI-LFA protects routes; MPLS entries are not given their backup. |
| **A label has one nexthop.** zebra-rs tees the first member of an ECMP label; the contract has no group for a label. | plan §9.5 | Contract addition. |
| **A branch of this router in a replication segment** | plan §9.9 | Question 17. |
| **The repair path to an egress-protection mirror SID** was not run from zebra-rs; the feature sends what it would. | plan §9.9 | |
| **`delete router bgp vrf` leaves the VRF's imported routes** in the kernel, and so in VPP. | plan §9.5 | Not specific to VPP. |
| **One label for an EVPN instance.** Distinct unicast and BUM labels were not run. | plan §9.7 | The plugin already makes a tunnel per label. |
| **A bridge domain id above 65535**: zebra-rs has 16 bits for it. | plan §9.7 | |
| **Stale entries in plan §8.2.** "Put the configured addresses back on a link that comes back under its old name" and "decide what a zebra-rs with an external engine does with the routes its predecessor left" are settled by D13 and D12. | plan §8.2 | Mark them settled there. |
| Cosmetic: engine-neutral names beside `system ebpf` and `show ebpf`. | plan §8.2 | |

## 4. The contract

All additive, so that the eBPF engine can take them too (D11).

| Item | Where | Notes |
|---|---|---|
| **Real status codes**: `UNIMPLEMENTED`, `FAILED_PRECONDITION`, `NOT_FOUND`. | plan §8.1 | Everything is `INTERNAL` today and the client only logs it. |
| **Batch or streaming RPCs for IPv6 routes and for deletes.** | plan §8.1, §9.4 | IPv6 installs and mass withdrawals reach VPP at about 45k routes/s, against 1M/s for batched IPv4 adds. |
| **ECMP does not batch.** A route with several next hops is a group and a route, and zebra-rs takes a new group id for each install, so there is never a run. | plan §9.4 | Not measured. |
| **The tee's queue has no bound.** A million deletes queue in 0.3 s and drain in 23 s. | plan §9.4 | |
| **Blackhole / unreachable routes** | plan §8.1 | See §3. |
| **Implicit null flag on a nexthop** | plan §8.2 | Question 11. |
| **A group for an MPLS label** | plan §9.5 | See §3. |
| **MPLS per port**: a port flag that lets the engine refuse labels from a customer. | plan §9.5 | MPLS is enabled on every port today, as in Linux. |

## 5. The plugin and VPP

### Routing and MPLS

| Item | Where |
|---|---|
| **A popped label's payload is taken to be of the gateway's family.** 6PE with penultimate hop popping would be dropped. zebra-rs does not send such a path today. | plan §9.5 |
| **Two group members with the same gateway and interface and different labels** are one path in VPP's FIB; the first is used. | plan §9.5 |
| **A nexthop set again as one that can have no entry** keeps its routes on the old entry's address until they are sent again. | plan §9.9 |
| **The first call of a new client waits for the flush**, and a call being executed when VPP exits is answered `CANCELLED`, not `UNAVAILABLE`. | plan §9.3 |

### SRv6

| Item | Where |
|---|---|
| **End.B6.Encaps, and USP/USD on a SID with an adjacency (End.X)** answer `UNIMPLEMENTED`; zebra-rs does not send them. | plan §9.6, §9.9 |
| **A uN with a table of its own, End.DX2 and the other L2 behaviours.** | plan §9.6 |
| **VPP's uA always shifts.** At the end of a carrier it should go on with the next SRH segment, as uN does. | plan §9.6 |
| **End.X, End.DX4 and End.DX6 were not run**: no SID of them was made. | plan §9.6 |
| **The encapsulation cannot be pinned to the nexthop's gateway** (§5.2 of the plan). With TI-LFA this is the thing to solve. | plan §9.6 |
| **A nexthop whose segments are taken away** leaves the routes through it without a path until they are sent again. | plan §9.6 |
| **A SID that changes and cannot be made again is gone**; the old one is taken out first. | plan §9.6 |
| **A packet for this router at a SID** goes to VPP's own stack; nothing sends it to Linux. | plan §9.9 |
| **A C-SID is 16 or 32 bits**, the block ends at a byte. | plan §9.9 |
| **An argument of a SID is at most 32 bits.** | plan §9.8 |
| **VPP bug, not fixed:** `sr localsid … behavior end.dt4 <table>` (and End.T, End.DT6) with a missing table makes a SID with no table, and `show sr localsids` then asserts in a debug build. The plugin makes the table first; the CLI is exposed. | plan §9.6 |

### L2 and EVPN (D10: first)

| Item | Where |
|---|---|
| **A segment whose PEs are on different engines** was not run. | plan §9.8, question 12 |
| **Single-active redundancy over MPLS and SRv6, and a segment with E-Tree**, were run in the plugin's test only, or not at all. | plan §9.8 |
| **VPWS with a segment** (`bgp_evpn_vpws_multihoming`, run on the eBPF engine) was not run on VPP. | plan §9.8 |
| **End.DT2U and End.DT2M are not told apart**: a frame to End.DT2U for an unknown address is flooded. | plan §9.8 |
| **A flow label beneath the instance label** is not read. | plan §9.7, §9.8 |
| **`AddFdbRemote` with a nexthop** is refused. | plan §9.8 |
| **`WatchFdb` walks the whole L2 FIB** every 250 ms in one piece on the main thread. Do it in slices, or from VPP's own scan. | plan §9.7 |
| **The MAC of a host may also be learned in the Linux bridge** before the port is bridged in VPP. Nothing reads it; it ages out. | plan §9.7 |
| **A VLAN of a bridged port, and QinQ**, were not run. The first is allowed, the second refused. | plan §9.7 |
| **An existing sub-interface is used as it is**, up or down, and left when the cross-connect goes. | plan §9.7 |

### Fast reroute, GTP-U, BFD

| Item | Where |
|---|---|
| **One more FIB object** on the path of each packet through a nexthop with a backup. Not measured. | plan §9.9 |
| **How long the switch to a backup takes**, and that it does not depend on the number of routes, was read from the FIB, not measured. | plan §9.9 |
| **GTP-U:** only one UE, one gNB and IPv4 were run from zebra-rs. QoS flow, sequence numbers and end markers are not sent (a G-PDU with them is taken). | plan §9.9 |
| **BFD:** the interval is at least 1 ms, and the process runs on the main thread among the calls; nothing faster than the feature's 50 ms was measured. IPv6 Echo was not run end to end. | plan §9.9 |

## 6. Measurement

Almost nothing was measured on a quiet host, a release build or a real NIC.

| Item | Where |
|---|---|
| **Forwarding with the gRPC server idle and busy** wants repeating on a quiet host and a release build. The main thread's longest slice was 3.5 ms against a 0.5 ms budget, because it shares its core with grpc++'s threads; if that matters, give them a core of their own. | plan §9.1 |
| **The forwarding rate with a full table**, on a quiet host and a NIC. | plan §9.3 |
| **What `no-route-sync` saves** with a full table in the kernel. | plan §9.2 |
| **Labelled forwarding, SRv6 policies and End.DT46, relays, replication, backups**: no rates. | plan §9.5 – §9.9 |
| **Programming many MAC addresses, and moving a segment's addresses.** | plan §9.7, §9.8 |

## 7. Tests

| Item | Where |
|---|---|
| **ECMP and routes that name a table** are tested with the test client only; no feature drives them from zebra-rs. | plan §9.3 |
| **The plugin's ASF test has no port**: it makes no cross-connect and forwards no packet. | plan §9.5 – §9.8 |
| **`make test` for the plugin** runs against a VPP started by hand; this host has no environment for VPP's own `make test`. | plan §9.3 |
| **IPv6 for BFD and GTP-U from zebra-rs.** | plan §9.9 |

## 8. Build, packaging and the book

| Item | Where |
|---|---|
| **Debian packages with the plugin** (`make pkg-deb`) were never built. | book, ch-19-01 |
| **A DPDK NIC in `startup.conf`, and `unix { exec … }`** for the taps, are in the book but were never run in the labs. | book, ch-19-02 |
| **A systemd unit that starts and stops VPP and zebra-rs together** (D13). | plan §7 D13 |
| **Rebase the fork on VPP master on a schedule, and build the plugin against master in CI** (D8). | plan §7 D8 |
| **Send the `__clib_export` markers upstream** alone, to shrink the carried diff (D7). | plan §7 D7 |

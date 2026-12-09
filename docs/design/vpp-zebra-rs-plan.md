# zebra-rs on VPP — integration design (Plan A vs Plan B)

Status: **Phases 0 to 6 of §9 are built and were run (§9.1 – §9.9); what
is left is in their "Not done" lists and in §11.** On 2026-12-09 five of
the open questions were settled (D10 – D14): VPP sits beside the eBPF
engine, and a restart of zebra-rs is to be hitless end to end.
Written: 2026-12-07. Revised the same day: Plan B is now a grpc++ server
inside VPP, not a separate daemon (D1); the plugin is carried privately (D7),
targets VPP master (D8), and listens on a path socket (D9).
Scope: how zebra-rs (control plane) and the cradle data-plane contract
(`cradle.proto`) should drive fd.io VPP. Compares the two candidate plans,
maps the contract onto VPP feature by feature, and recommends one.
Checked against: vpp `bb31c2618` (v27.02-rc0-1301), zebra-rs `aa4ff91b`,
cradle-rs `5cdc41d` (both at cradle version 1.1.10).

Path convention: `vpp/…`, `zebra-rs/…` and `cradle-rs/…` are the three
checkouts. Short zebra-rs paths such as `fib/cradle.rs` are under
`zebra-rs/zebra-rs/src/`; short cradle paths such as `control.rs` are under
`cradle-rs/crates/cradle/src/`. VPP behaviour described here was read from
source, not tested; anything I could only infer is marked *(inferred)*.

The two plans:

- **Plan A** — zebra-rs calls VPP directly through "VPP's Rust API".
- **Plan B** — VPP itself serves `cradle.proto`: a VPP plugin embeds a grpc++
  server and converts Cradle calls into VPP calls. zebra-rs is the
  `CradleClient` today, so VPP is the `Cradle` *server*. No new daemon.

---

## 0. Verdict

**Build Plan B: a VPP plugin (working name `cradle`) that embeds grpc++,
serves the existing `cradle.v1.Cradle` service on a path Unix socket, and
programs VPP from inside the process.** zebra-rs stays a `CradleClient`.
Forwarding features VPP lacks are added as C plugin code later. The plugin is
carried in a private branch of VPP master, not offered upstream.

Why, in order of weight:

1. **zebra-rs already speaks the contract.** It calls 52 of the 55 RPCs in its
   copy of `cradle.proto`, with a desired-state mirror and replay already in
   place (§1.1). Plan B reuses that. Plan A has to thread a third backend
   through a `FibHandle` that has no backend abstraction.
2. **Plan A's premise does not hold, and only Plan A depends on it.** There is
   no usable "VPP Rust API" (§1.3). Plan A must write a Rust client for the
   VPP binary API first. Plan B needs no client library at all: the plugin
   calls VPP's C functions directly, the way VPP's own linux-nl plugin does.
3. **Nothing new to deploy.** One process (VPP), one hop from zebra-rs, no
   binary-API serialisation between the translation and the FIB.
4. **Each future control-plane feature is implemented once in zebra-rs**
   instead of once per data plane.

What Plan B costs, and where this document deals with it:

- **gRPC runs inside the forwarding process.** A crash in grpc++, protobuf or
  the translation code stops forwarding, and RPC handlers share VPP's main
  thread. §4.2 sets the threading rules that contain this.
- **VPP is a C project.** This would be its first C++ plugin, with grpc++ and
  protobuf as new build and runtime dependencies. The plugin follows VPP
  master, so it is rebased and rebuilt as master moves, and upgrading it
  means restarting VPP (§4.4).
- **zebra-rs's tee awaits one RPC at a time inside the RIB loop**, so engine
  latency is RIB latency until that changes (§8.2).
- **The contract carries eBPF and Linux assumptions** that the plugin must
  emulate or that small additive proto changes must define away (§8.1).

What neither plan changes: **VPP itself cannot do part of the contract today**
— EVPN multihoming, E-Tree, EVPN over SRv6, and several SRv6 behaviours need
new VPP data-plane code (§5). That work is identical under A and B.

---

## 1. What exists today

### 1.1 zebra-rs

- **The FIB boundary is a concrete struct, not a trait.** `FibHandle`
  (`zebra-rs/zebra-rs/src/fib/netlink/handle.rs:589`, 8,155 lines) is the
  netlink writer, selected by `cfg(target_os)`. There is no trait in `fib/`.
- **Other data planes are "tees" bolted onto it.** `cradle: Option<CradleFib>`
  and `fpm: Option<FpmFib>` are fields of `FibHandle`. The cradle tee is
  hand-inlined: 65 references to `self.cradle` in `handle.rs`, 41 cradle
  wrapper methods on `FibHandle`, about 30 cradle-specific `rib::Message`
  variants, and dozens of call sites in `rib/` and `bgp/`.
- **The tee is substantial.** `fib/cradle.rs` is 3,156 lines: about 70 public
  methods, a `CradleMirror` of every teed object class, and an ordered
  `replay()` into a fresh engine.
- **The kernel stays primary for IP routes.** `route_ipv4_add` tees to cradle,
  then FPM, then installs in the kernel (`handle.rs:1730`). There is no mode
  that skips the kernel. For features the kernel cannot do (EVPN over
  SRv6/MPLS, ES, E-Tree, GTP, VPWS, replication slots) cradle is the only
  data plane.
- **Each tee call awaits its RPC inline** in the RIB task, with no timeout and
  no batching (`fib/cradle.rs:1116-1172`; `AddRoute4Batch` is never called).
  A gRPC error is logged and dropped; the mirror heals it at the next replay.
- **Engine supervision assumes a cradle binary.** With `system ebpf enabled`,
  the supervisor adopts an engine already answering `GetStats` at the
  endpoint, or spawns `$ZEBRA_CRADLE_BIN serve --grpc <endpoint>`
  (`cradle/supervisor.rs:117`, `:187`). An engine-up edge triggers a full
  replay. If an adopted engine stops answering, the supervisor falls back to
  spawning the binary.
- **Interfaces are Linux names and Linux ifindexes.** Names in `Port`,
  `L2Domain`, ES ports, `Xconnect`; ifindexes in `Nexthop.oif_index`,
  `Neighbor*.oif_index`, `LocalSid.oif`, and `FdbEvent.port` coming back.
- **All protocol I/O is kernel sockets** bound to Linux interfaces: TCP for
  BGP, raw IP for OSPF, `AF_PACKET` for IS-IS, UDP for BFD. Any VPP deployment
  therefore needs a Linux netdev per VPP interface that carries control
  traffic.
- **Earlier design notes already name this option.** For example
  `docs/design/bgp-evpn-ar-replicator-dataplane-plan.md` lists "Option B —
  VPP … via its binary API / a vpp-agent".

### 1.2 cradle-rs and the contract

- `cradle-rs/proto/cradle.proto` defines 69 RPCs: 53 routing/forwarding RPCs
  and 16 for Kubernetes (CNI, services, policy, L7, masquerade). zebra-rs's
  copy is a wire-compatible subset of 55.
- **The daemon has no backend abstraction either.** The tonic service
  (`cradle-rs/crates/cradle/src/control.rs:3585`) calls a `Control` layer
  that writes aya maps through a concrete `Dataplane` struct of about 120
  methods (`dataplane.rs`, 2,802 lines). None of that code carries over to
  VPP.
- **Reusable as-is:** the proto, and `cradle ctl` with its JSON config, which
  is a pure client of any `cradle.v1` server.
- **The contract assumes Linux owns the ports.** On an L3 `SetPort` the engine
  reads the kernel's addresses and derives connected and local routes itself
  (`kernel.rs:48-107`). Neighbours arrive only through `SetNeighbor4/6`. FIB
  misses, local traffic and ARP fall through to the kernel stack.
- **There is no version or capability handshake**, and every engine error is
  returned as `Status::internal`.
- **Why VPP is attractive at all:** most cradle eBPF tables — per-VRF FIBs,
  IPv6, nexthops, neighbours, MPLS, local SIDs — are capped at 4,096 entries
  (`cradle-rs/crates/cradle-ebpf/src/main.rs:94-199`); only the global IPv4
  table scales.
- **The gRPC hop is cheap when batched:** cradle measured 1M routes in 2.0 s
  end to end through `AddRoute4Batch` (`docs/design/large-fib.md:16`).

### 1.3 VPP

**"VPP's Rust API" could mean three things; none is ready to depend on.**

| Candidate | What it is | State |
|---|---|---|
| In-tree `vpp/docs/interfacing/rust/index.rst` | A two-line docs stub. No Rust code, no Cargo hook, no Rust generator anywhere in the tree. | "alpha stage", links a 2021 blog post |
| `ayourtch/vpp-api` crates (`vpp-api-transport`, `vpp-api-gen`, …) | External API client. The transport is built against `libvppapiclient.so`; the visible API is blocking. | Last transport release 0.1.5 (2021-11-26); README says tested with VPP 21.01 and "work-in-progress" |
| `rshearman/vpp-plugin-rs` | Framework for writing **in-process** VPP plugins in Rust (graph nodes, process nodes, CLI, a `.api` generator). Not an external client. | 0.3.0 (2026-10-24); supports VPP 26.06 (26.10 on main) only; binds no FIB or interface C functions |

**Facts that decide how gRPC can live inside VPP** (all verified in the
tree):

- **VPP is a C project.** `project(vpp C)` (`vpp/src/CMakeLists.txt:46`), and
  there is no C++ source under `src/plugins`. The only C++ in `src` is a VAPI
  test, which calls `enable_language(CXX)` in its own CMake file
  (`vpp/src/vpp-api/vapi/CMakeLists.txt:100`). That is the build precedent.
- **A plugin wrapping an external library exists.** The `ssh` plugin finds
  libssh with `vpp_find_path` / `vpp_plugin_find_library` and disables itself
  with a warning when it is missing (`vpp/src/plugins/ssh/CMakeLists.txt`).
  It drives libssh entirely from VPP's file poller on the main thread.
  grpc++ cannot be driven that way; it brings its own threads.
- **VPP's own HTTP/2 cannot serve gRPC.** It cannot send trailers
  (`vpp/src/plugins/http/http_plugin.rst:181`), and gRPC returns its status in
  trailers. Hence grpc++ on a Linux socket, not VPP's host stack.
- **Threads VPP did not create look like the main thread.** The thread index
  is thread-local and defaults to 0 (`vpp/src/vppinfra/unix-misc.c:35`). From
  such a thread, `vlib_rpc_call_main_thread` runs the callback inline
  (`vpp/src/vlib/threads.c:1925`), and `vlib_process_signal_event_mt` takes
  its "already on main" branch (`vpp/src/vlib/node_funcs.h:1193`). Neither is
  safe to call from a gRPC thread.
- **The established way to wake the main loop from elsewhere is an `eventfd`
  registered with `clib_file_add`**; the snort plugin
  (`vpp/src/plugins/snort/main.c:246-267`), memif and the session layer do
  this.
- **Library allocations land on VPP's heap.** `malloc`, `free` and C++
  `operator new`/`delete` are intercepted (`vpp/src/vppinfra/mem_intercept.c`)
  and routed to the main heap by default (`vpp/src/vpp/vnet/main.c:98`). The
  main heap is created locked, so this is thread-safe, but gRPC threads then
  contend with the main thread for that lock. A command-line switch turns the
  interception off (`main.c:160`).
- **`libvnet` hides its symbols from 27.02 on.** Only declarations marked
  `__clib_export` are callable from a plugin
  (`vpp/docs/aboutvpp/releasenotes/v26.10.rst:8-28`). The `fib_table_entry_*`
  functions are marked; every other function the plugin needs must be checked
  with `vpp/src/scripts/vpp-check-libvnet-exports.sh` and marked if missing.
- **Other plugins' functions are not linkable.** VXLAN, linux-cp, GTP-U and
  BFD are plugins in this tree. Another plugin reaches them through
  `vlib_get_plugin_symbol("x_plugin.so", "fn")`, as the ACL plugin's public
  header does, or through the binary API.
- **linux-nl is the model for direct programming.** It calls
  `fib_table_entry_*` on the main thread, with route add/delete marked
  MP-safe so the workers are not stopped
  (`vpp/src/plugins/linux-cp/lcp_router.c:1808-1825`).
- **grpc++ is available from the distribution.** On this host (Ubuntu 24.04,
  aarch64) `libgrpc++-dev` is 1.51.1 and protobuf is 3.21.12. The distro gRPC
  links the system OpenSSL, the same one VPP uses, so there is no
  BoringSSL/OpenSSL clash. grpc++ is not installed here, so nothing about it
  was compiled or run.

**The binary API** (relevant to Plan A, and to tests and tooling):

- The only external entry point is the API Unix socket: `/run/vpp/api.sock`
  with the legacy config; with the YAML config, none unless `api.socket.name`
  is set (`vpp/src/vlib/api/config.c:62-85`).
- The wire protocol is small (16-byte frame header, a connect handshake that
  returns the `name_crc → message id` table, big-endian packed structs), and
  schemas are published as `*.api.json`. Python's `vpp_papi` and GoVPP are
  native clients built this way.
- Several messages relevant here are marked `in_progress` and may change
  between releases: `ip_route_add_del_v2`, `lcp_itf_pair_add_del_v2/_v3`,
  `sr_localsid_add_del_v2`.

**linux-cp and linux-nl** (`vpp/src/plugins/linux-cp/`, state:
`experimental`):

- `linux_cp` creates a Linux tap for a VPP interface (an "LCP pair"), punts
  control traffic to it, and syncs VPP-side state to Linux. Each pair records
  the VPP `sw_if_index`, the Linux interface name and the tap's Linux ifindex.
- `linux_nl` listens to kernel netlink and mirrors into VPP: addresses,
  neighbours, IPv4/IPv6 routes with multipath, MPLS label routes, and VLAN
  sub-interfaces. It does **not** mirror interface-to-VRF binding, SRv6
  (`seg6`/`seg6local`), bridge FDB, or VXLAN devices.
- Its routes use FIB sources `lcp-rt` (priority 0x10) and `lcp-rt-dynamic`
  (0x11), which **outrank** routes added through the plain API source (0x80)
  (`vpp/src/vnet/fib/fib_source.h:245-275`, `lcp_router.c:1924-1928`).
- With the YAML config, the `linux-cp {}` and `linux-nl {}` startup sections
  cannot be used; pairs must be created through the API or CLI.

**VPP has no EVPN construct of any kind** — no Ethernet Segment, DF, ESI or
E-Tree. The only two files in `src/` that mention EVPN are SR documentation.

---

## 2. What both plans must build

These are the bulk of the work and are the same under A and B. Plan A
additionally needs a Rust client for the VPP binary API (§3.1); Plan B
additionally needs the gRPC front inside VPP (§4.2).

### 2.1 Interface identity and the slow path

zebra-rs needs Linux netdevs for its protocol sockets and names every port by
Linux name or ifindex. VPP owns the NICs and names them by `sw_if_index`. So:

- **linux-cp is mandatory.** Every VPP interface that zebra-rs configures or
  runs a protocol on gets an LCP pair.
- The translation layer keeps a map from Linux name and ifindex to
  `sw_if_index`, taken from linux-cp's pair table and kept current.
  `FdbEvent.port` is translated back the other way.
- This recreates cradle's deployment shape: the kernel keeps the control
  plane and the slow path, the engine does the forwarding. zebra-rs keeps
  installing IP routes in the kernel, which the host stack needs anyway to
  reach BGP peers through the taps.

### 2.2 Translating the object model

The contract and VPP disagree on what an object is. The translation layer
owns the difference, with its own object graph, reference counts and
ordering.

| Contract | VPP | What the translation layer does |
|---|---|---|
| `Nexthop{id}` and `NexthopGroup{id}`, referenced by routes | No shared-nexthop object; every route carries its full path set | Keeps the id tables and inlines paths into each route. zebra-rs's ids are content-addressed and never change meaning (`fib/cradle.rs:883-928`), so no route needs re-issuing when a nexthop is "updated". Ids are never freed by zebra-rs, so the layer needs its own cleanup rule. |
| MAC → remote endpoint (VTEP, PE+label, SID, ES group) | An L2 FIB entry points at exactly one interface (`vpp/src/vnet/l2/l2_fib.h:150`) | Creates one tunnel interface per (remote, bridge domain) on first use, puts it in the bridge domain, points MACs at it, and deletes it when the last user goes. |
| BUM replication slot per (bridge domain, remote) | Flood-list membership of the bridge domain | The same tunnel interface, joined with a split-horizon group. The contract's veth plumbing has no VPP equivalent and is not emulated. |
| SRv6 segment list on a nexthop | An SR policy (with a binding SID) plus one steering entry per prefix | One policy per distinct segment list, one steering entry per route. |
| L3 `SetPort` derives connected routes from kernel addresses | VPP derives them from addresses configured on its own interface | linux-nl has copied the tap's addresses to the VPP interface already (D4). The layer binds the VRF table. VPP refuses a table change on an interface that has addresses, so it takes them off, binds, and puts them back. |
| Replace-style lists (`L2Domain.members`, ES ports, `EsNhg`) | Incremental add/remove calls | Diffs against what it last programmed. |
| VRF = Linux table id; bridge domain = small integer | Table id is any u32 but must be created first, per address family; bridge-domain id is 1 … 2²⁴−1 | Uses the same numbers and creates tables on demand. |

### 2.3 Restart and resync

- Routes go in under the layer's own FIB source, so "everything this
  controller owns" is identifiable and kept apart from linux-nl's routes.
- A client that reconnects replays its whole desired state. To remove what
  was withdrawn while it was away without interrupting traffic, the engine
  needs to know where the replay begins and ends, then sweep what was not
  re-sent. VPP has the primitive (`ip_table_replace_begin/end`,
  `vpp/src/vnet/ip/ip.api:134-149`); the contract lacked the markers and
  has them since Phase 2b (§8.1, §9.4). The plugin does not use VPP's
  primitive (`fib_table_mark` and `fib_table_sweep` underneath): it walks
  a whole table to mark it and again to sweep it, each in one piece on the
  main thread, and knows nothing of the nexthops, groups and ports the
  plugin holds beside the routes. The plugin counts epochs of its own.

### 2.4 New VPP data-plane code

See §5.3. C plugin code with its own `.api` file. Same work under both plans.

---

## 3. Plan A — zebra-rs calls VPP directly

```
zebra-rs RIB task
 ├─ netlink FibHandle ─────────────► Linux kernel (taps from linux-cp)
 ├─ cradle tee (gRPC) ─────────────► cradle eBPF            [existing]
 ├─ fpm tee ───────────────────────► SONiC fpmsyncd         [existing]
 └─ vpp tee (NEW) ─ Rust API client ─► /run/vpp/api.sock ─► VPP
```

### 3.1 The Rust API client Plan A needs first

A pure-Rust, async, socket-only client generated from `*.api.json`:

- Transport: tokio `UnixStream`, the 16-byte framing, the connect handshake,
  per-connect message-id resolution, `context` correlation, and a reader task
  that always drains the socket — VPP applies no backpressure and buffers
  without bound toward a slow reader
  (`vpp/src/vlib/api/socket_api.c:139-154`).
- Codegen: scalars, sized enums and flags, aliases, discriminated unions,
  fixed and length-prefixed arrays and strings, and the two byte-order
  exceptions (`f64` is host order, `client_index` is opaque).
- Patterns: request/reply, `_dump`/`_details` terminated by `control_ping`,
  cursor streams that return `EAGAIN`, and `want_*` event subscriptions.
- A CRC check at connect against what the running VPP offers.

Adopting the 2021 crates or linking `libvppapiclient`/VAPI would not shorten
this meaningfully.

### 3.2 What has to be written in zebra-rs

- `fib/vpp.rs`: the translation layer of §2.2 and the resync logic of §2.3,
  including a mirror like `CradleMirror`. `fib/cradle.rs` at 3,156 lines is
  the lower bound for its size; the VPP object graph makes it larger.
- Wiring: either a third hand-inlined tee at every place the cradle tee is
  called today, or first a refactor that introduces a data-plane trait across
  `handle.rs`, the RIB messages and the BGP producers.
- A VPP counterpart of `cradle/inst.rs` (ports, bridge domains), new config
  under `system`, and `show` commands.

**Pros**

- Everything is Rust, in one repository, with no C or C++ to write for the
  control path.
- VPP stays untouched and stock for everything in §5.1; a translation bug
  cannot crash the data plane.
- Full RIB context at the point of translation: route protocol and distance,
  blackhole routes, recursive nexthops. Nothing has to be squeezed through a
  proto first.
- VPP-native features are reachable without touching the contract: delegated
  BFD sessions, recursive paths, per-route counters.
- No eBPF-shaped concepts to emulate (veth slots, the BUM sentinel, map
  flag bits).

**Cons**

- **A Rust client for the VPP API has to be written and maintained first**,
  tracking API CRCs, several of them `in_progress`.
- **No seam to plug into.** The cradle tee touches about 15 generic
  `FibHandle` methods, 41 wrappers and about 30 RIB message variants. A third
  backend triples that, or forces the trait refactor before any VPP work
  starts.
- **Every future data-plane feature is implemented three times in zebra-rs**
  (netlink, cradle tee, VPP tee).
- **VPP release coupling and VPP object lifecycles move into the routing
  daemon** — tunnel interfaces, SR policies, bridge-domain membership, their
  reference counts and ordering.
- **A translation bug or a VPP main-thread stall hits the RIB** and the
  routing protocols with it.
- Every operation is serialised through the binary API.
- None of the existing cradle tooling carries over: `cradle ctl`, the config
  schema, the zebra-driven BDD scenarios.

---

## 4. Plan B — grpc++ inside VPP

```
zebra-rs (fib/cradle.rs, cradle/inst.rs — reused)
 │ netlink (primary)                  │ gRPC cradle.v1 over a Unix socket
 ▼                                    ▼
Linux kernel ◄─ taps (linux-cp) ─┐  ┌───────────── VPP process ──────────────┐
 slow path, protocol sockets     │  │ cradle plugin (NEW)                    │
                                 │  │  gRPC threads: grpc++ server, stubs    │
                                 │  │      │ request queue + eventfd         │
                                 │  │      ▼                                 │
                                 │  │  main thread: process node             │
                                 │  │      translation (§2.2, §2.3)          │
                                 │  │      │ direct C calls                  │
                                 │  │      ▼                                 │
                                 └──┤  FIB, L2, MPLS, SR, linux-cp, vxlan …  │
                                    │  forwarding plugin (NEW, C, later §5.3)│
                                    └────────────────────────────────────────┘
```

### 4.1 What has to be written

- **The plugin**, in a private branch of the VPP tree as
  `src/plugins/cradle/` (D7, D8):
  - a vendored copy of `cradle.proto`, compiled at build time by `protoc` and
    `grpc_cpp_plugin` into C++ stubs;
  - the service implementation in C++;
  - the translation layer in C;
  - a plain-C bridge header between the two.
- **Build glue:** `enable_language(CXX)` in the plugin's CMake file, and
  dependency detection that disables the plugin with a warning when grpc++ or
  protobuf is absent, following the `ssh` plugin.
- **Configuration:** a startup stanza for the listen path, registered for
  both the legacy config and the YAML config. The default is
  `<runtime-dir>/cradle.sock`, beside VPP's own `api.sock` (D9).
- **Small proto and zebra-rs changes** (§8).

Nothing is written for a client library, a supervisor, or a second replay
mirror.

### 4.2 Threading — the rules that make it safe

grpc++ owns its own threads, and VPP's data structures belong to the main
thread. The design keeps them apart:

1. **gRPC threads never call a VPP function.** They parse the request, copy
   it into a plain-C request record, push the record onto a queue the plugin
   owns, and write to an `eventfd`. They use gRPC's callback API, so the RPC
   stays open after the handler returns.
2. **The main thread does all the work.** The `eventfd` is registered with
   `clib_file_add`; its read handler signals the plugin's process node. The
   node drains the queue, runs the translation, calls VPP's C functions, and
   completes each RPC with its status.
3. **The process node works in slices.** After a bounded amount of work it
   suspends, so a replay or a million-route load does not starve the main
   loop (CLI, API, timers, punted control traffic).
4. **Streams go the other way through the same kind of queue.** For
   `WatchFdb`, `WatchBfd` and `Dump`, the main thread enqueues events and a
   gRPC thread writes them. The queue is bounded; on overflow the stream is
   closed and the client re-subscribes, which the contract already defines
   as "replay the full set".
5. **gRPC threads stay off the cores VPP pins its own threads to**, the
   main core included: they run on the other CPUs VPP was started on.
   *(As first written they shared the main core. Phase 2 measured what that
   costs and moved them, §9.3.)*
6. **No C++ exception crosses into C**, and the server is shut down from a
   main-loop exit hook, before static destructors run.

The translation follows linux-nl's practice: route add and delete run
without stopping the workers; everything else takes the worker barrier.
One exception came out of Phase 2: removing everything a client left stops
the workers a slice at a time (§9.3).

**Alternative considered for step 2 — the in-process binary API.** A gRPC
thread could call `vapi_connect_from_vpp` and send ordinary API messages
through VAPI's C++ bindings. That avoids touching VPP internals from the
plugin, reaches other plugins uniformly, needs no export markers, and the
same code could run outside VPP unchanged. Against it: every call is
marshalled, and the only in-tree user of that entry point is a unit test
(`vpp/src/plugins/unittest/api_test.c:37`). Direct calls are the reason to be
in-process, so they are the primary design; this stays the fallback for a
feature whose C functions are awkward to reach.

### 4.3 The C / C++ boundary

- The C++ side includes gRPC and protobuf headers and the bridge header, and
  no VPP header. There is no precedent in the tree for including `vnet`
  headers from C++.
- The bridge header declares one plain-C request record per RPC and nothing
  VPP-specific.
- The C side includes VPP headers and never sees protobuf.
- Core `vnet` functions are called directly. Each must be exported from
  `libvnet`; the plugin's change adds `__clib_export` where it is missing.
- Functions of other plugins (VXLAN, linux-cp, GTP-U, BFD) are resolved with
  `vlib_get_plugin_symbol` at init. A missing plugin disables the features
  that need it and is reported through the capability RPC (§8.1).

Because the bridge is plain C, the same translation could later be fronted by
a `.api` file as well as, or instead of, gRPC. That is the way out if grpc++
in-process proves untenable: the translation stays in VPP and only the front
moves.

### 4.4 Lifecycle

- **VPP restarts ⇒ the engine restarts empty.** zebra-rs sees `GetStats` stop
  and resume, and replays. The plugin keeps no mirror of its own for this.
  A restart can also fall between two probes, so the plugin reports a
  `GetStats` entry named `engine_start_time` (its start time in nanoseconds,
  compared and never interpreted) and zebra-rs replays when the value
  changes. `GetCapabilities` (§8.1) reports the same value as `instance`
  since Phase 2b; the probe still reads it from `GetStats`, the one call
  every engine has.
- **zebra-rs restarts while VPP keeps forwarding.** First implementation: a
  new client session flushes everything the plugin owns and takes a fresh
  replay, which is what happens today when zebra-rs respawns the eBPF
  engine. With the resync markers of §8.1 the flush becomes a sweep and
  forwarding is not interrupted. *(The flush was built in Phase 2, the
  sweep in Phase 2b: §9.4.)* A unary gRPC call has no session the server
  could see end, so the client names itself: every call carries the
  metadata `cradle-client-instance`, a number that differs for each start
  of zebra-rs. The first call under another number than the last one with
  which the client changes anything decides: `ResyncBegin` keeps what is
  there until `ResyncEnd`, any other call flushes first. It is the
  counterpart of `engine_start_time`, in the other direction.
- **Upgrading the plugin means restarting VPP.** VPP cannot reload a plugin.
- **zebra-rs must never spawn an engine on a VPP host.** Its supervisor
  falls back to spawning the eBPF `cradle` binary when an adopted engine
  stops answering. An explicit external-engine mode is required before first
  use, not a later refinement (§8.2).

### 4.5 Variants considered

| Variant | Verdict |
|---|---|
| **grpc++ in a VPP plugin** | **Chosen** (D1). |
| Sidecar agent in Rust: a separate daemon serving `cradle.v1` and driving VPP over the API socket | Not chosen: a new daemon, and it needs the Rust API client of §3.1. It isolates failures better and can be upgraded without restarting VPP. |
| Sidecar agent in Go using GoVPP (the shape of Ligato's vpp-agent) | Not chosen: a new daemon and a third language. |
| gRPC on VPP's own HTTP/2 host stack | Not possible: no trailers. |
| A Rust plugin via `vpp-plugin-rs` | Not viable now: supports VPP 26.06/26.10 only and binds no FIB functions. |

### 4.6 Pros and cons

**Pros**

- **No new daemon and no client library.** One process to deploy, package,
  supervise and version.
- **One hop.** zebra-rs → VPP, and the translation calls the FIB directly
  with no binary-API serialisation.
- **No new backend in zebra-rs.** The tee, mirror, replay and `show`
  plumbing are reused. One contract serves two engines.
- **Each future feature is implemented once in zebra-rs.** The VPP engine
  picks it up when VPP can forward it.
- **No API CRC tracking.** The plugin is compiled against the VPP it ships
  with.
- **Everything VPP can do is within reach**, including other plugins and new
  forwarding code, without waiting for a binary API.
- **Testable without zebra-rs.** `cradle ctl apply` drives it as it drives
  cradle, and VPP's own Python test framework can speak gRPC to it.

**Cons**

- **Failure coupling with forwarding.** A crash in grpc++, protobuf, abseil
  or the translation takes the data plane down. Request parsing happens in
  the forwarding process.
- **Main-thread contention.** All programming runs on VPP's main thread and
  must be sliced; gRPC threads contend for the main heap lock.
- **First C++ in VPP, with heavy dependencies.** grpc++, protobuf, abseil,
  c-ares and re2 become build and runtime dependencies of a VPP package.
- **Tied to VPP internals, on a moving target.** There is no stable plugin
  ABI, and the plugin follows master: every rebase can change an internal
  function it calls, and the export markers are a carried patch.
- **No independent upgrade.** A fix to the translation needs a VPP restart.
- **The contract is cradle-shaped.** It exposes eBPF ABI numbers
  (`FIB_F_ECMP`, `SRV6_BH_*`, `MPLS_OP_*`), eBPF counter names in `GetStats`,
  dir24 fields in `GetFibSummary`, and Linux ifindexes. The plugin translates
  or stubs each one.
- **Information the proto does not carry** has to be added before VPP can use
  it: blackhole routes, a capability handshake, resync markers, usable error
  codes (§8.1).
- **zebra-rs's tee is synchronous**: every operation is a gRPC round trip
  inside the RIB loop until §8.2 lands.
- **A private branch to maintain.** The plugin, its export markers and later
  the forwarding plugin are a diff against VPP master that has to be rebased
  for as long as the integration lives.

---

## 5. What VPP can and cannot do for this contract

This section is independent of the plan. "Stock" means this tree with no new
forwarding code. Appendix A has the RPC-by-RPC table.

### 5.1 Works on stock VPP

- IPv4/IPv6 routing with VRFs, ECMP and weights; neighbours (VPP also resolves
  ARP and ND itself).
- MPLS: swap, penultimate-hop pop, pop-and-lookup in a VRF, label imposition
  with up to 12 labels, pipe and uniform TTL at both ends. The proto's
  defaults and VPP's differ, so the layer sets the mode explicitly. Built
  and run in Phase 3 (§9.5).
- SRv6 local SIDs: End, End.X, End.T, End.DT4, End.DT6, End.DX2/DX4/DX6, uN
  and uA (NEXT-C-SID), with locator-prefix SIDs. Built and run in Phase 3,
  but for End.DX2 (§9.6).
- SRv6 encapsulation via SR policy, for H.Encaps and H.Insert. Built and
  run in Phase 3: a policy for each nexthop with segments, and the routes
  through it by a recursive path instead of VPP's steering (§9.6).
- Bridge domains, access ports, VLAN sub-interfaces, static and learned MACs,
  MAC flush, and integrated routing through a BVI. Built and run in Phase 4
  (§9.7), as are the next three but for SRv6.
- EVPN over VXLAN, single-homed: one VXLAN tunnel per (remote VTEP, VNI) in
  the bridge domain, over IPv4 or IPv6. Symmetric IRB composes from an L3VNI
  bridge domain, a BVI carrying the router MAC, and static neighbours.
- EVPN over MPLS, single-homed, when a PE's unicast and BUM labels are equal:
  an L2-only MPLS tunnel per (PE, label). The pattern is covered by VPP's own
  VPLS test (`vpp/test/test_mpls.py:2810`). As built, a tunnel is made for
  each label of a PE, and one which no slot names is not flooded to, so
  labels which differ would do too; zebra-rs advertises one.
- VPWS over VXLAN, MPLS and SRv6 (End.DX2), one VLAN per service. As built
  for VXLAN and MPLS, with a sub-interface for the VLAN.

### 5.2 Works with caveats

- **Fast reroute.** VPP has no primary/backup path pair; its own header says
  "failover time is thus route number dependent"
  (`vpp/src/vnet/fib/fib.h:205-210`). A backup can be expressed with path
  preference. Making it independent of prefix count needs routes to recurse
  through a synthetic per-nexthop prefix *(inferred from the code, untested)*.
  An SRv6 repair path cannot be expressed as a backup at all. As built
  (§9.9) the synthetic prefix does it, and an SRv6 repair is a backup too:
  it is a path through the address of its policy.
- **SRv6 encap.** Costs one policy per nexthop with segments. The encap
  cannot be pinned to a chosen adjacency: VPP sends the packet by its own
  route to the first segment. More than one SID always gets a full SRH.
  The address VPP knows a policy by is in the default table, and has to be
  one that is routed nowhere. As built (§9.6) the routes are under the
  plugin's own FIB source, so the priority of the SR source, 0x10 as
  `lcp-rt`, does not come into it.
- **GTP-U.** One tunnel interface per (peer, TEID); decap is keyed on the
  peer's address, not on the local destination as `GtpPdr` specifies. As
  built (§9.9) VPP's GTP-U is not used: both directions are nodes of the
  plugin, and a PDR is keyed as the contract says.
- **MAC learning events.** VPP's event channel allows a single subscriber,
  flushes every learned MAC when the subscription starts
  (`vpp/src/vnet/l2/l2_api.c:234`), can drop events under load, carries no
  bridge-domain id, and ages in whole minutes. The layer must keep its own
  learned-MAC table, serve `WatchFdb` from it, and reconcile against the L2
  FIB. In-process, the plugin may be able to read the L2 FIB directly instead
  of using the event channel, which would remove most of these limits; that
  depends on which L2 functions `libvnet` exports and is not yet checked.
  As built (§9.7) it does read the L2 FIB, with `l2fib_table_dump` exported
  for it, and the event channel is not used: any number of watchers, the
  bridge domain in each event, nothing flushed and nothing dropped. The
  price is a walk of the table four times a second.
- **Interface scale.** Tunnel interfaces number remotes × bridge domains.
- **Split horizon.** One group id per interface, tested for equality
  (`vpp/src/vnet/l2/l2_output.c:113-121`). It can isolate the core, or local
  E-Tree leaves, but not several independent rules at once.

### 5.3 Needs new VPP data-plane code

Ordered by how much of the contract each one unblocks.

| # | New code | Unblocks |
|---|---|---|
| 1 | An L2 output feature that filters on (ingress interface, egress interface, BUM or unicast) | DF/non-DF filter, local bias, ESI-label split horizon, E-Tree toward remote leaves, per-ingress slot selection. **Built, in the cradle plugin, and not as one feature** (§9.8): an interface of the plugin which stands in the flood list for another one, so that the flooded frames are told from the others, and an output feature for the leaf ports alone. |
| 2 | A way to make a bridge member non-flooding (the internal `VNET_FLOOD_CLASS_NO_FLOOD`) | Unicast label ≠ BUM label, aliasing-group members, DT2U next to DT2M. **Needs no new code in-process:** the plugin sets the flood class of its tunnels (§9.7). |
| 3 | SRv6 L2 endpoints: End.DT2U and End.DT2M (with Arg.FE2) and a bridgeable SRv6 L2 interface | All of EVPN over SRv6. **Built, in the cradle plugin** (§9.8): one behaviour for both, registered with VPP's SRv6, the same interface of the plugin as what encapsulates, and End.DX2 for VPWS. |
| 4 | An L2 multipath member (one bridged interface hashing onto several tunnels) | `SetEsNhg` aliasing and mass withdraw for VXLAN and SRv6. **Built, in the cradle plugin** (§9.8), the same interface again, for MPLS as well. |
| 5 | End.DT46 / uDT46, and one MPLS label serving both IPv4 and IPv6 | Per-VRF SIDs and labels shared by both families. **Both built, in the cradle plugin:** the label as a node in front of VPP's own disposition (§9.5), End.DT46 as a behaviour registered with VPP's SRv6 (§9.6), and a uN with a table of its own (§9.9). |
| 6 | End.Replicate (RFC 9524), End.DX2V, End.M, REPLACE-C-SID, USP/USD | `SetReplSeg`, VLAN-demuxed E-Line, egress protection, RFC 9800. A VLAN of a port as an E-Line is built without the table of End.DX2V (§9.8): zebra-rs gives each service a SID of its own. **The rest built, in the cradle plugin** (§9.9): USP, USD and REPLACE-C-SID in a node of the plugin's endpoints, End.M with the mirror routes, and End.Replicate. USP and USD of End.X are not. |
| 7 | A primary/backup switch in the FIB, and SRv6 segments as a FIB path | Prefix-independent fast reroute, TI-LFA repairs. A route through segments is a recursive FIB path as built (§9.6). **Needs no new data-plane code** (§9.9): an entry of the plugin for each nexthop with a backup, with the two as paths of two preferences, which VPP switches by itself; the repairs of zebra-rs over SRv6 are inserted and did not need USD. |

BFD is a mismatch rather than a gap. The contract offloads only Echo and a
detection watchdog while zebra-rs keeps the state machine. VPP offers whole
sessions, and once VPP has one session it takes over UDP 3784/3785 for the
whole instance. The choices are: run zebra-rs's BFD over the taps with slow
timers, or add a delegated-session RPC. Partial offload on VPP is not worth
building. **As built (§9.9) it was worth it in-process**: the plugin sends
the Echo packets, takes those which come back with a feature before the
lookup, and watches the control packets on their way to Linux, without
VPP's BFD and without a session of VPP. The contract did not change.

The Kubernetes surface (16 RPCs) is out of scope; the plugin answers
`UNIMPLEMENTED`.

---

## 6. Side by side

| | Plan A — in zebra-rs | Plan B — grpc++ in VPP |
|---|---|---|
| New processes | None | None |
| Client library for VPP | A Rust binary-API client must be written | None needed |
| Translation layer | Rust, inside zebra-rs | C, inside a VPP plugin |
| New forwarding code for §5.3 | Same | Same |
| Change to zebra-rs | Large: third tee across ~15 methods, 41 wrappers, ~30 messages, or a trait refactor first | Small: §8.2 |
| Reuse of existing code | None of the cradle path | Tee, mirror, replay, `cradle ctl` |
| Cost of each future feature | Three implementations in zebra-rs | One in zebra-rs, one in the plugin |
| Path to the FIB | Socket, binary-API serialisation | gRPC, then direct C calls |
| What a translation bug can take down | The routing protocols | Forwarding |
| Coupling to VPP | API messages and CRCs, in the routing daemon | Internal C functions, in the plugin; rebuilt per VPP build |
| New languages and dependencies | None beyond Rust crates | C++, grpc++, protobuf, abseil in VPP |
| Independent upgrade of the translation | With zebra-rs | No; needs a VPP restart |
| VPP-native features | Reachable through the API | Reachable directly, but need a proto addition to be driven |
| Contract mismatch | None to emulate | eBPF/Linux-shaped fields to translate or stub |
| Testing without zebra-rs | No | Yes, with `cradle ctl` or VPP's test framework |

---

## 7. Decisions

**D1 — Plan B, as a grpc++ server inside a VPP plugin. No new daemon.**
Decided 2026-12-07.

**D2 — gRPC threads never touch VPP.** Handlers hand requests to the main
thread through a plugin-owned queue and an `eventfd`; a process node does the
work in slices with direct C calls (§4.2). The in-process binary API is the
fallback per feature, not the default.

**D3 — C++ stops at the bridge.** Generated stubs and the service are C++;
the translation is C behind a plain-C bridge header (§4.3). This keeps VPP
headers out of C++ and leaves room to front the same translation with a
`.api` file.

**D4 — linux-cp always; linux-nl stays, without its routes; the plugin is
the only writer of routes.** Start with stock linux-cp plus linux-nl as a
zero-code baseline (Phase 0). From Phase 2 VPP runs with
`linux-nl { no-route-sync }`, a switch added to linux-nl in the private
branch (§8.3). Decided 2026-12-08, after the Phase 0 experiment (§9.1):

- **linux-nl** goes on mirroring from the kernel what zebra-rs does to a
  tap: link state, MTU, addresses, neighbours, VLAN sub-interfaces. Without
  it none of that reaches VPP, and the plugin would have to redo it.
- **The plugin** programs VRF binding, nexthops, routes and the neighbours
  zebra-rs sends. Its routes go in under its own FIB source, and no other
  route comes from the control plane.

Why linux-nl is not left in charge of routes: its sources outrank the plain
API source, and it understands no encap other than MPLS. The kernel copy of
an SRv6 or VXLAN route would be mirrored without its encap *(inferred)* and
would win. Every route would also be programmed twice, once from the kernel
and once from the tee.

What keeping it costs: linux-nl mirrors addresses as soon as they appear,
while VPP refuses to move an interface into a VRF once it has addresses. So
when a port goes into a VRF the plugin has to take the addresses off the VPP
interface, bind the table and put them back *(not built yet; Phase 2)*.

Considered and not taken: unloading linux-nl, with the plugin doing on
`SetPort` everything zebra-rs does to an interface through netlink; and
keeping it unchanged, with the plugin's FIB source outranking `lcp-rt`.

**D5 — New forwarding features go into a separate C plugin** with its own
`.api`, not into the gRPC plugin. They can then be tested with VPP's own
tools, without gRPC; the gRPC plugin reaches them like any other plugin.

**D6 — The Kubernetes surface is a non-goal.**

**D7 — The plugin is carried privately, not offered upstream.** Decided
2026-12-07.

- It lives in a private branch of VPP at `src/plugins/cradle/`, built
  in-tree with the rest of VPP.
- Upstream review constraints do not apply: the C++ and dependency choices
  only have to satisfy this project.
- The `__clib_export` markers are part of the carried diff. As a stopgap,
  the build option `-DVPP_LIBVNET_HIDDEN_VISIBILITY=OFF` exports everything,
  but VPP's release notes call it temporary, so markers are the durable
  answer. The markers are small and VPP invites such additions upstream;
  sending those alone would shrink the diff without exposing the plugin.

**D8 — Target VPP master.** Decided 2026-12-07.

- Each plugin release records the master commit it was built and tested
  against, as this document does in its header.
- Rebase on a schedule, not only when something breaks, and build the plugin
  against current master in CI so a changed internal function shows up as a
  compile error within days.
- Master has the YAML config and hidden `libvnet` symbols; the plugin is
  written for both from the start.

**D9 — Listen on a path socket, not an abstract one.** Decided 2026-12-07.

- Default `<runtime-dir>/cradle.sock`, which is `/run/vpp/cradle.sock` when
  VPP runs as root (`vpp/src/vlib/unix/main.c:813-819`).
- Mode 0660. The file's group is VPP's effective group, set by
  `unix { gid … }`, which is how VPP's own sockets are controlled
  (`vpp/src/vppinfra/socket.c:659-664`). zebra-rs must run as root or in
  that group.
- grpc++ creates the socket file, so the plugin controls the mode: the
  server binds inside a directory of mode 0700 which the plugin creates next
  to the final path, the plugin sets the mode of the socket file, and then
  renames it to the final path and removes the directory. The file is never
  reachable with another mode, a stale socket of an earlier run is replaced
  atomically, and the umask of the process is not touched, which matters
  because the umask is process-wide and grpc++ binds on a thread other than
  VPP's main one. Before that the plugin tries to connect to the path and
  does not start if a live server answers. *(Implemented in Phase 1; the
  first draft of this decision said "a restrictive umask".)*
- zebra-rs needs no code change to dial it: `system cradle grpc-endpoint
  unix:/run/vpp/cradle.sock` is already supported, because a leading `/`
  selects a filesystem socket (`fib/cradle.rs:396-408`).
- A path socket is not tied to a network namespace, so zebra-rs and VPP may
  sit in different ones. Each VPP instance needs its own path; the BDD
  harness gives each one its own runtime directory.

**D10 — EVPN first.** Decided 2026-12-09 (question 1). EVPN
multihoming is the one feature which needs the forwarding plugin; a full
Internet table and L3VPN run on what VPP has. All three forward through
the plugin since Phase 5, so this orders the work which is still to come:
what EVPN needs goes first (questions 12 and 13 among it).

**D11 — VPP sits beside the eBPF engine; it does not replace it.**
Decided 2026-12-09 (question 2).

- Both are data planes of zebra-rs, programmed through the same contract.
  An operator chooses one per router: `system ebpf` for the eBPF engine,
  `system cradle` with the socket of VPP for VPP.
- The contract stays shared, which is the strongest argument for Plan B
  (D1). It keeps the parts which are there for the eBPF engine; the
  plugin answers `UNIMPLEMENTED` where they mean nothing to VPP, and
  additions to the contract stay additive, so that both servers can take
  them (§8.1).
- A feature which both can do is tested on both: the `@vpp` features
  beside those which run the eBPF engine.

**D12 — An external engine does not imply `--claim-main-bgp`.** Decided
2026-12-09 (question 5). The flag says that zebra-rs is the only BGP
speaker of the host, which only the operator knows. It stays explicit;
the book says to pass it where VPP is the data plane.

**D13 — VPP and zebra-rs restart together.** Decided 2026-12-09
(question 6). A restart of VPP under a running zebra-rs is not supported:
the taps are made anew and zebra-rs does not put the addresses back on
them. The two are run as one unit; nothing in zebra-rs is changed for it.

**D14 — A restart of zebra-rs is to be hitless end to end.** Decided
2026-12-09 (question 7). The engine already forwards across a restart of
zebra-rs (§9.4). What is left (§8.2):

- BGP, OSPF and IS-IS restart gracefully, with the neighbours as helpers,
  so that the neighbours keep their routes through the router meanwhile.
  All three have a restarter in zebra-rs; what is not done is to run them
  with VPP as the data plane and see that nothing is lost.
- The leftover sweep, and with it the end of the engine's resync, stays
  where it is for now: `--leftover-sweep-time` after the start, 120 s by
  default, and not on the convergence of the protocols. A graceful
  restart which lasts longer than that loses in the engine, at the sweep,
  what the protocol still keeps in the kernel (OSPF's leftovers, which it
  sweeps itself); the timer is raised for such a router.

What would reopen D1:

- grpc++ proves unstable in-process: exit-time crashes, heap-lock contention
  that shows in forwarding, or dependency conflicts in packaging. The exit is
  §4.3's: keep the translation in VPP, move the front out.
- Independent upgrade of the translation becomes a requirement.
- cradle's eBPF engine is retired and zebra-rs gains a data-plane trait for
  its own reasons, which removes Plan A's largest costs.

---

## 8. Changes outside the plugin

### 8.1 Proto additions (all additive and wire-compatible)

| Addition | Why VPP needs it |
|---|---|
| **Done (§9.4):** `GetCapabilities`: engine kind, version, instance, feature names | zebra-rs must know before advertising, for example, EVPN multihoming on an engine that cannot filter non-DF traffic. Before it there was no handshake at all. |
| **Done (§9.4):** resync markers, `ResyncBegin` and `ResyncEnd` | Lets the engine sweep what a reconnecting client did not re-send, so a zebra-rs restart does not interrupt forwarding (§4.4). |
| Real status codes: `UNIMPLEMENTED`, `FAILED_PRECONDITION`, `NOT_FOUND` | Everything is `INTERNAL` today and the client only logs it. |
| Blackhole and unreachable routes | They are not teed today (`handle.rs:746`). On cradle a FIB miss falls through to the kernel; on VPP a miss is a drop, and a covering less-specific route would forward instead. |
| Batch or streaming RPCs for IPv6 routes and deletes | `AddRoute4Batch` covers IPv4 adds only. zebra-rs makes up for part of it by sending a run of such calls at once: 45k routes a second against the 1M of the batch (§9.4). |
| A TTL model, and the family of the payload, for a label that is popped and sent on (`MPLS_OP_SWAP` with a nexthop without labels) | `Ilm.ttl_uniform` is set for a label of a VRF alone. The hop before the last pops without knowing the model, so the plugin pops as in pipe, and a path in the uniform model loses that hop's count. And VPP's entry for the last label says what is under it, which the plugin has to guess from the gateway (§9.5). |
| A delegated BFD session RPC (later) | The only BFD model VPP supports beyond punting. |
| A stated rule for nexthop id lifetime, or `DelNexthop` (later) | Ids are never freed and ECMP groups get a fresh id per install. |

The proto now has three copies to keep in step: cradle-rs (the original),
zebra-rs (a subset), and the VPP plugin. Pin all three to `cradle-version`.
**They are not in step:** the three RPCs of Phase 2b are in the copies of
zebra-rs and of the plugin and not yet in cradle-rs. Nothing breaks on it,
an engine without `GetCapabilities` answers `UNIMPLEMENTED` and is taken to
have no feature, but the original has to get them before its next change
to the file is copied over the other two.

### 8.2 zebra-rs changes

- **Done: a BGP route is installed with the attached next hop its next
  hop resolves to (§9.1).** The kernel, FPM and the tee all read the next
  hop of the RIB entry, so the RIB rewrites it there when the route is
  added: the gateway becomes the attached next hop, with its interface,
  and the next hop of the BGP path is kept for `show ip route`, which
  prints it as `(recursive)` — what a static route with a recursive
  gateway already did. BGP tracks its next hops and sends a route again
  when what its next hop resolves to changes, which is when the RIB
  attaches it anew; the RIB uses the resolution BGP was last told, so
  every later change of it is one BGP hears of. Left as they were:

  - *Next hops nobody tracks:* every next hop of a route in a VRF, whose
    BGP task tracks none, and a next hop set by a `table-map`. Nothing
    would bring such a route back after a reroute, or withdraw it when
    the next hop is gone. One gap *(inferred from the code, not
    tested)*: a `table-map` next hop that another path's next hop
    happens to equal is tracked for that other path, so the route
    attaches and then does not follow a reroute — no worse than the
    kernel nexthop it had before, which did not follow either.
  - *Labels.* A static route inherits the MPLS labels of the route that
    covers its gateway; a BGP route does not, as before. iBGP over an
    MPLS core that carries no BGP needs them.
  - *ECMP of the IGP.* One attached next hop is used, the first, where
    the IGP has several equal ones.
  - *Fast reroute.* The route points at the plain next hop of the IGP's
    primary path, not at the group that switches to the repair path
    *(inferred from the code, not tested)*.

  The alternative for the end state is to say in the contract that a next
  hop is recursive and let VPP's FIB resolve it, which VPP does natively
  and which follows the IGP without zebra-rs touching the route. It is the
  larger change, in the proto and in what the kernel is given, and it
  would take care of the last two points for VPP.
- **Done: zebra-rs names itself to the engine (§4.4, §9.3).** A tonic
  interceptor puts `cradle-client-instance`, the time the process started
  in nanoseconds, on every call of the client in `fib/cradle.rs`. The eBPF
  engine does not read it.
- **Put the configured addresses back on a link that comes back under its
  old name (§9.3).** When VPP restarts, linux-cp makes its taps anew.
  zebra-rs sees the engine restart and replays, but the addresses of its
  interface configuration are not applied to the new links, so nothing
  comes up until zebra-rs restarts as well. IS-IS already replays its
  deferred configuration for such a link; the RIB's interface
  configuration does not. Needed before a VPP restart under a running
  zebra-rs is of any use, with or without the plugin.
- **Decide what a zebra-rs with an external engine does with the routes
  its predecessor left in the kernel (§9.3).** Today it has to be started
  with `--claim-main-bgp`, or a BGP route that survived in the kernel
  comes back as a kernel route, wins over the BGP route and never reaches
  VPP.
- **An explicit external-engine mode — required before first use.** Never
  spawn; probe and reconnect; replay on every reconnect. Without it zebra-rs
  will try to spawn the eBPF `cradle` binary on a VPP host when VPP restarts.
  This is `system cradle enabled` without `system ebpf`: a probe-only
  supervisor loop (`cradle/supervisor.rs`, `run_external`), one `GetStats`
  per second, with the instance id of §4.4. `system ebpf enabled` stays the
  managed eBPF engine and must not be set on a VPP host.
  **The probe is opt-in since 2026-12-08: `system cradle probe`, off by
  default.** With another engine a probe missed its budget of two seconds
  while the engine was fine, and took it down. Without the leaf the
  engine is reported up once, when the tee is enabled, programmed once,
  and never declared down: a VPP which restarts under a running zebra-rs
  is not noticed, and zebra-rs is restarted after it. The configurations
  of the features which restart VPP (`@vpp_cradle`, `@vpp_vrf_cradle`,
  `@vpp_l3vpn_mpls`, `@vpp_l3vpn_srv6`) and of `bdd/vpp-lab` set the leaf.
  The EVPN and VPWS features do not restart VPP and run without it, those
  of Phase 5 among them. Question 6 of §11 is what this leaves open.
- **Done: the tee is off the RIB loop (§9.4).** Operations are queued to a
  connection task, as the FPM tee already did (`fib/fpm/client.rs`), and
  route operations are batched. The mirror is updated before the call is
  queued, so correctness does not depend on the answer.
- **Done: zebra-rs asks an engine what it is, and resyncs one that can
  (§9.4).** `GetCapabilities` when the engine comes up, then
  `ResyncBegin`, the ports, the replay, and `ResyncEnd` with the leftover
  sweep.
- **Done: the walk for an engine which came up passes the leftover
  labels by (§9.5).** A leftover of an earlier run is known to the RIB by
  its label and its gateway. Teed, it made a pop of what the kernel, and
  the engine until then, had as a swap.
- **Done: the same walk passes the local SIDs by (§9.6).** A SID is in
  the IPv6 table of the RIB for the show command. Teed as a route it led
  out of the seg6 device, which an engine has no port for, or out of the
  link of an adjacency SID. The tee re-sends the SIDs itself, from its
  own record of them.
- **Done: the LIB twin of an adjacency SID does not lend its address as
  the source of an encapsulation (§9.6).** The source is the address of
  the first local SID, and that one is `block:function`, the same on
  every node.
- **Done: a VXLAN device which was there before its configuration is
  read again when the configuration comes (§9.7).** Without it a
  restarted zebra-rs had no VNI for the device of its earlier run.
- **Done: a bridge whose VNI is not known yet has no bridge domain
  (§9.7)**, instead of the domain 0 or one which is made up: an engine
  which kept its ports over the restart keeps them where they are.
- **Say that a route has the implicit null label (§9.7, question 11).**
  The tee drops the label, and VPP needs it to send a labelled packet to
  a neighbour. The plugin guesses it for host routes meanwhile.
- **Withdraw the inclusive multicast route of an EVPN instance over MPLS
  whose bridge is deleted (§9.7).**
- **Gate features on capabilities.** The RPC exists and its answer is
  kept; nothing reads it yet but the resync.
- **Graceful restart towards the neighbours (§9.4, D14).** The router
  that restarts zebra-rs keeps forwarding; its neighbours take back the
  routes through it when their sessions drop. What the engine now keeps
  is of use only where BGP, OSPF and IS-IS restart gracefully, with the
  neighbours as helpers.
- **End the leftover sweep and the resync on convergence.** Left for
  later (D14): the RIB goes on sweeping the leftovers, and ending the
  engine's resync, `--leftover-sweep-time` after its start (120 s). The
  other way is to do it when every protocol which is configured says that
  it has converged (BGP: End-of-RIB from its peers, or the end of its
  restart; OSPF and IS-IS: the end of their graceful restart, or their
  first full SPF), with the timer as the upper bound.
- **Tee blackhole routes.**
- **Make the BFD helper endpoint follow `system cradle grpc-endpoint`.**
  Done: the cradle task publishes the endpoint at the end of each commit
  (`ConfigManager::cradle_endpoint_rx`), and the BFD driver dials it and
  reconnects when it changes. `ZEBRA_CRADLE_BFD_ENDPOINT` still overrides
  it for BFD alone.
- Cosmetic: engine-neutral names beside `system ebpf` and `show ebpf`.

### 8.3 VPP changes

All carried in the private branch (D7):

- The `cradle` plugin (§4).
- `__clib_export` markers on the functions it calls. Three in `libvnet`
  until Phase 4: `ip6_mfib_interface_enable_disable` (§9.3),
  `mpls_disp_dpo_create` (§9.5) and `sr_policy_del` (§9.6). Fifteen more
  with Phase 4 (§9.7): of the bridge domains `bd_add_del`, `bd_add_member`
  and `bd_remove_member`, of the L2 FIB `l2fib_add_entry`,
  `l2fib_del_entry`, `l2fib_table_dump` and the three flushes, of the MPLS
  tunnels create, delete, path add and the two lookups, and of the vxlan
  plugin `vnet_vxlan_add_del_tunnel`. `libvnet` is built with hidden
  visibility and the build checks that everything a plugin in the tree
  uses is exported, so a missing one fails the build and not the load.
  The functions of linux-cp and of the vxlan plugin which the plugin
  needs are looked up by name when VPP starts, so it loads without
  either.
- `linux-nl { no-route-sync }` (D4), in `lcp_nl.c` alone: linux-nl does not
  join the route groups of its notification socket, does not dump routes
  when it resynchronizes, and hands no route to its clients. Everything
  else is mirrored as before. It is a startup option only.
- One fix in VPP's SRv6, found on the way (§9.6): a uA local SID did not
  give back its adjacency when it was deleted (`sr_localsid.c`).
- Two more fixes, found in Phase 4 (§9.7): linux-nl took `RTM_DELLINK` of
  the bridge family, a port leaving a Linux bridge, for the link being
  deleted (`lcp_router.c`); and deleting an MPLS tunnel which still has
  paths stacked it on a path list which was already freed
  (`mpls_tunnel.c`).
- The forwarding plugin of §5.3.

---

## 9. Phases

| Phase | Deliverable | Where | Gate |
|---|---|---|---|
| 0 — Baseline | Stock VPP with linux-cp and linux-nl; zebra-rs unmodified, installing in the kernel. A lab recipe and a BDD harness that runs one VPP per network namespace. | lab, bdd | OSPF, IS-IS and BGP sessions come up over the taps; pings forward through VPP. |
| 1 — Plugin skeleton | Private branch off master; CMake with C++ and dependency detection; config stanza; grpc++ server on the path socket with mode and group applied; the queue, `eventfd` and process node of §4.2; `GetStats`; clean shutdown. zebra-rs external-engine mode. | vpp, zebra-rs | zebra-rs connects, probes and reconnects across VPP restarts; VPP runs under load with the server idle and busy with no forwarding impact; clean exit; the socket is not reachable by a user outside VPP's group. |
| 2 — L3 spine | `SetPort`/`DelPort` with the LCP map and VRF binding around the addresses linux-nl mirrors (D4); nexthops, groups, IPv4/IPv6 routes, neighbours; `Dump`; own FIB source; new-session flush. VPP runs with `linux-nl { no-route-sync }`. | vpp | The L3 scenarios pass; time to load 1M routes and main-loop latency during the load are measured against targets. |
| 2b — Tee throughput | The tee off the RIB loop (§8.2), `GetCapabilities`, resync markers. | zebra-rs, proto, vpp | The RIB loop no longer waits on the engine; a zebra-rs restart does not drop traffic. |
| 3 — MPLS and SRv6 L3 | ILM, label imposition, TTL modes; local SIDs; SRv6 encap through policy and steering. | vpp | L3VPN over MPLS and over SRv6 scenarios pass. |
| 4 — L2 and single-homed EVPN | Bridge domains, tunnel-per-remote lifecycle, FDB, `WatchFdb`, VNI and VTEP, symmetric IRB, VPWS. | vpp | EVPN-VXLAN, single-homed EVPN-MPLS and VPWS scenarios pass. |
| 5 — Forwarding plugin | §5.3 items 1–4. Built inside the cradle plugin, not as a plugin of its own (§9.8). | vpp | Multihoming, E-Tree and EVPN-SRv6 scenarios pass. |
| 6 — Remainder | §5.3 items 5–7, the GTP model, delegated BFD. | vpp, proto | Per feature. |

Done as of 2026-12-09: Phases 0 to 6 (§9.1 – §9.9). The Kubernetes RPCs
stay out of scope and answer `UNIMPLEMENTED`; End.B6.Encaps does too.

Phase 0 needs no product code and tells us early whether linux-cp behaves
under zebra-rs's protocol load. Phase 1 carries no routing feature on
purpose: it proves that grpc++ can live inside VPP before anything is built
on it, and it is where D1 would be reopened if it cannot.

### 9.1 What Phase 0 found

Run on 2026-12-08 against VPP master. The lab is `bdd/vpp-lab/`, whose
README has the commands and the observations in full; the regression is the
`@vpp_baseline` BDD feature.

- **The gate holds.** IS-IS, OSPFv2 and BGP come up over the linux-cp taps
  with zebra-rs unchanged; the routes it installs in the kernel are in VPP's
  FIB through linux-nl; hosts ping each other through two VPPs over IPv4 and
  IPv6, and the kernel of a router sees none of the transit packets. IS-IS
  needs `lcp osi-proto enable 0x83` and the `osi` and `ppp` plugins, and so
  VPP 26.06 or later.
- **A BGP route with a recursive next hop did not forward. Fixed in
  zebra-rs.** zebra-rs had the resolver: next-hop tracking (`rib/nht.rs`)
  follows the covering routes down to the attached next hop and its
  interface, and static routes and the VPN and SRv6 installs of BGP used
  that address. The plain unicast install did not: BGP gave the RIB the
  next hop of the path, and the RIB added only the interface it resolves
  to (`rib/nexthop/group.rs`, `resolve`). The kernel got the far next hop
  as if it were on the link: `10.0.2.0/24 via 192.168.1.2 dev e0 onlink`
  for an iBGP route whose next hop is the peer's loopback. Linux routers
  answer ARP for any address they have, on any interface, so this worked
  between two of them one hop apart. VPP answers only for an address of
  the receiving interface, the adjacency never resolved, and the route
  dropped packets; past the first hop it did not forward between Linux
  routers either. The cradle `Nexthop` has the same two fields, `gateway`
  and `oif`, so the tee handed an engine the same thing.

  The RIB now installs a BGP route of the main table with the attached
  next hop its next hop resolves to (`attach_nexthops` in
  `rib/route.rs`): `10.0.2.0/24 via 10.0.12.2 dev e0`. The lab and the
  `@vpp_baseline` feature peer between the loopbacks and forward through
  VPP; `@bgp_recursive_nexthop` is the kernel-only case, two hops away,
  with a reroute. What it leaves open is in §8.2.
- **Without linux-nl nothing done in Linux reaches VPP.** Link state,
  addresses, VLAN devices on a tap and routes all stay in the kernel; VPP
  does not even accept IP on an interface whose address was set only on the
  tap. The other direction does not need linux-nl: what is done to a VPP
  interface reaches its tap through `lcp-sync` and `lcp-auto-subint`. This
  answers the experiment of §11, question 4.
- **linux-nl is all or nothing.** It has no switch for one kind of object:
  links, addresses, neighbours and routes are mirrored together. (It has
  one for routes now, in the private branch: §9.2.)
- **A VPP that runs as root raises the hugepage count of the host** for its
  buffers and leaves it raised. `buffers { page-size default }` avoids it,
  and a lab or a BDD run needs it.

Not done in Phase 0: no load was put on linux-nl (a full table through the
kernel), and its speed was not measured.

The part of the Phase 1 gate that was left open, forwarding with the server
idle and busy, was measured the same day with VPP's packet generator: one
worker forwarding 64-byte packets through `ip4-lookup` and `ip4-rewrite`,
the gRPC threads on the main core, a debug build. Five alternating readings
of 4 s each:

| | median | range |
|---|---|---|
| plugin not loaded | 1.78 Mpps | 1.77 – 1.79 |
| server idle | 1.65 Mpps | 1.08 – 1.79 |
| server busy, 16 client threads, 13k – 38k calls/s | 1.68 Mpps | 1.01 – 1.72 |

Idle and busy do not differ by more than the readings scatter. The scatter
is the host's: it was running another test suite (load average 9 on 12
cores), the two low readings fall where the call rate dropped as well, and
the reference without the plugin was taken last, in a quieter minute. So:
no sign that a busy server costs the worker anything, and no number good to
a few percent. It wants repeating on a quiet host and a release build. One
thing the busy run did show: the longest slice of the main thread was 3.5 ms
of wall time against a budget of 0.5 ms, because the main thread shares its
core with the threads of grpc++ and is descheduled between two calls. That
is D2 working as designed, and it is the main thread's latency, not the
workers'; if it matters, the gRPC threads get a core of their own.

### 9.2 linux-nl without its routes

Run on 2026-12-08 in the lab of Phase 0 (`bdd/vpp-lab/`, whose README has
the commands), VPP master with the `no-route-sync` change of §8.3, a debug
build. Router r1, with and without the option:

| | default | `linux-nl { no-route-sync }` |
|---|---|---|
| Addresses of the taps on the VPP interfaces | yes | yes |
| Neighbour `10.0.12.2` in VPP | yes | yes |
| A VLAN device made in Linux becomes a sub-interface | yes | yes |
| IS-IS and OSPF adjacencies | up | up |
| Kernel routes of zebra-rs | installed | installed |
| The same routes in VPP's FIB | `lcp-rt-dynamic` | none |
| iBGP between the loopbacks | Established | Connect |
| Host to host through both VPPs | forwards | does not |

- **The switch does what D4 asks of it**, and nothing else changes: what
  zebra-rs does to a tap still reaches VPP.
- **With the routes gone and nobody else writing them, only what is on a
  link works.** VPP drops a packet for one of its own addresses when it has
  no route to the source (`ip4-local`, "ip4 source lookup miss"), so the
  BGP session between the loopbacks does not come up although the kernels
  of both routers have the IGP route. This is where Phase 2 starts: the IGP
  routes have to arrive through the tee before anything beyond a link
  works.
- **A resynchronization leaves routes out too.** Forced by overflowing a
  64 KB notification socket with 6,000 neighbours: by default linux-nl
  dumps links, addresses, neighbours and routes; with the option the first
  three, and all 6,000 neighbours are in VPP afterwards.

Not done: VPP's own test suite has no test for the option (the host has no
VPP test environment), and no BDD feature starts VPP with it yet; that
comes with Phase 2, whose features need the private VPP anyway. No full
table was put in the kernel to measure what the option saves.

### 9.3 What Phase 2 built and found

Built on 2026-12-08: in VPP the L3 half of the plugin (`l3.c`, with
`cradle.rst` beside it as its reference), in zebra-rs the client instance
of §8.2 and the lab and BDD support below. What follows is what the plan
did not say and the code had to decide, what was found on the way, and
the numbers.

**How the contract maps, as built**

- **Nexthops and groups are state of the plugin; routes are not.** A
  nexthop or a group is kept by its id until a route names it, and the
  route goes into VPP's FIB with the paths written out, under the source
  `cradle`. The plugin keeps no copy of a route: it remembers the id a
  route was added with, in pages indexed by the FIB entry, which is what
  `Dump` and the flush walk.
- **A nexthop lives until its client goes, a group until its last route.**
  The contract has no `DelNexthop`, zebra-rs never frees a nexthop id and
  takes a new group id for every install (§8.1, last row). Setting an id
  again changes what later routes get and leaves installed routes alone.
- **Three kinds of nexthop.** Gateway and interface: a path to that
  neighbour. Interface alone: the prefix is on the link. Gateway alone:
  a path the FIB resolves in the table of the route, which is the
  alternative §8.2 describes for BGP and costs nothing here. Labels,
  segments and tunnels are kept and answer `UNIMPLEMENTED` when a route
  uses them; `backup_id` is kept and not used.
- **The source ranks above linux-nl's and below the interfaces'.** A
  connected prefix stays what the address made it, whatever zebra-rs
  sends for it.
- **Deleting what is not there is not an error**, for a route and for a
  port: zebra-rs deletes without knowing what the engine has. Routes to
  multicast prefixes and to `fe80::/10` are answered `OK` and left to VPP,
  as linux-nl leaves them.
- **A table has the id of the Linux table**, 0 being the main table. It is
  made when a route or a port first names it and deleted by the flush.
- **`Dump` is not a snapshot.** It is read back from the FIB in parts of
  256 entries with the main loop running in between.
- **`AddRoute4Batch` answers with the first route that failed** and the
  number of those that did; the others are added.

**The VRF of a port**

`ip_table_bind` moves an interface only while it has no address, and
linux-nl owns the addresses. `SetPort` takes them off, binds both
families and puts them back, with linux-cp's copying to Linux switched
off for the duration. Two things turned out to be tied to the table an
interface is in and are not moved by the bind:

- the interface's entry in the multicast routes linux-nl accepts packets
  by, which the plugin moves;
- when IPv6 is enabled on the interface, its entry in the routes of the
  link's groups (`ff02::1`, `ff02::2`, `ff02::16`, solicited-node).
  Left behind, neighbour discovery stops in the new table, and VPP
  **aborts** when the old table is deleted with them still in it
  (`ip6_mfib_table_destroy`). The plugin takes them out and puts them
  back around the bind, which needs the one export of §8.3.

Linux drops the global IPv6 addresses of an interface that is enslaved to
a VRF. zebra-rs puts them back, linux-nl mirrors them again, and by then
the interface is in the right table. zebra-rs sends `SetPort` only for an
interface marked `ebpf enabled` (or one BFD uses), first with VRF 0 and
then again once the interface is enslaved; on VPP every routed interface
of a VRF needs that mark.

**Threads**

- **The gRPC threads must not share the main core.** Phase 1 left them
  there (§4.2 rule 5 as first written). A VPP main loop that polls never
  gives the core up, so a gRPC thread waits for the scheduler: one call at
  a time ran at 2,981 calls/s with a p99 of 3.7 ms. On the other CPUs VPP
  was started on: 10,827 calls/s, p99 159 µs. This also retires the
  explanation of the long slices under §9.1.
- **A polling main loop looks at its file descriptors once in 1024
  turns**, so the `eventfd` of §4.2 is slow to be noticed there. A
  pre-input node now looks at the queue in every turn (p50 of a call
  105 → 89 µs). It does not keep the main thread from sleeping.
- **A main loop that sleeps does not know of a process that yielded.**
  With the interfaces on workers no input node polls on the main thread,
  and every time the process stepped aside in the middle of a batch the
  loop slept until its next timer: a million routes took 4.3 s instead
  of 1.2 s. The process now tells the loop not to sleep, and to look at
  its file descriptors in that turn.
- **VPP's FIB waits for every worker to go round its loop once for each
  route it removes**, unless the workers are stopped. Removing a million
  routes of the last client took 12 s with two idle workers, and a busy
  worker takes longer to come round. The flush therefore stops the
  workers for each slice of 0.5 ms and VPP keeps them running 1 ms after
  each stop: 0.8 s, and pings through the workers lost nothing. A batched
  delete, when the contract gets one (§8.1), has to do the same.
- **The long slices are VPP's pools growing.** Slices stay within their
  0.5 ms except when a pool of the FIB is reallocated, which VPP does
  with the workers stopped: up to 28 ms while the first million routes go
  in. Not something the plugin can slice.
- **The statistics segment has to be sized for the table.** VPP keeps
  counters per route there and aborts when it is full: the default 32 MB
  ran out at about 580,000 routes. `statseg { size 1G }` for a full
  table.

**Numbers**

Release build of VPP master with the plugin, aarch64, 12 cores, tap
interfaces, 4 GB heap, a test client on the socket. The host was shared
and never quiet (load 4 – 8), so these are orders of magnitude, not
benchmarks.

| | main thread only | two workers |
|---|---|---|
| 1M IPv4 routes, `AddRoute4Batch` of 1,000, new VPP | 0.95 – 1.0 s | 1.2 – 1.4 s |
| the same again, replacing in place | 0.73 – 0.83 s | 0.93 s |
| 1M `AddRoute4`, one call at a time | 102 s (9.8k/s) | |
| 1M `DelRoute4`, one call at a time | 96 s (10.5k/s) | |
| a new client takes over 1M routes | 0.4 s | 0.8 s |
| `Dump` of 1M routes | 4.7 – 7.4 s | |
| `GetStats`, one at a time | 10.8k/s, p50 85 µs, p99 159 µs | 7.9k/s, p50 112 µs, p99 247 µs |
| `GetStats`, 16 threads | 25.8k/s | |
| an unrelated call during the first load: p50 / p99 / max | 0.3 / 13 – 16 / 17 – 21 ms | 0.4 / 15 – 20 / 25 – 28 ms |
| the same once the pools have grown | | 0.3 – 0.4 / 1 / 1 ms |
| longest slice of the main thread | 21 – 28 ms | 28 ms |
| ping through VPP during the first load | | none of 3,000 lost, 27.7 ms at most |
| ping during two takeovers and a load | | none of 5,000 lost, 1.9 ms at most |
| moving a port to a new table | | one slice of 7 ms |
| memory for 1M routes | 336 MB of heap, 38 MB of statistics | |

Against what the plan had to compare with: cradle's eBPF engine loads 1M
routes in 2.0 s through the same batch RPC (§1.2); the plugin does it in
about 1 s. The slice budget of 0.5 ms holds for calls and does not hold
while a pool grows. And zebra-rs does not batch: one route per call it
would be the 102 s line, which is what Phase 2b is for.

**With zebra-rs**

The lab of Phase 0 with `VPP_CRADLE=1` (`bdd/vpp-lab/README.md`) and two
BDD features, `@vpp_cradle` and `@vpp_vrf_cradle`, which pass with the
debug build of the private VPP (11 scenarios, 188 steps), as does
`@vpp_baseline` with the changed harness.

- Everything the baseline does works with every route in VPP from
  zebra-rs and none from linux-nl: the three protocols, iBGP between the
  loopbacks, host to host over both families. No call was refused.
- **Kill zebra-rs and VPP forwards on**; the next zebra-rs flushes and
  programs anew. Until its protocols are up again VPP has no routes: the
  interruption §4.4 leaves to the resync markers.
- **That restart needs `--claim-main-bgp`.** The killed zebra-rs leaves
  its BGP route in the kernel. The new one, not told the protocol number
  is its own, reads it back as a kernel route, which outranks the BGP
  route it learns later and is not sent to the engine: the kernel has the
  route and VPP does not (§8.2).
- **A VPP restart under a running zebra-rs does not recover.** zebra-rs
  notices and replays, but the taps are new and do not get their
  addresses back (§8.2). The same with stock VPP.
- A port follows its VRF: enslaved, it is in the table of the VRF in VPP
  with its addresses, the static routes of the VRF forward, and taken out
  it is back in the default table.

Not done, or known and left:

- VPP's own test for the plugin (`test/asf/test_cradle.py`, ten tests)
  passes against a VPP started by hand with a stand-in for the framework;
  this host has no environment for `make test`.
- The forwarding rate with a full table, and everything above on a quiet
  host and a NIC, were not measured. The workers here were idle or
  carrying pings.
- ECMP and routes that name a table were tested with the test client
  only; no feature drives them from zebra-rs.
- The first call of a new client waits for the flush, and a call that is
  being executed when VPP exits is answered `CANCELLED`, not
  `UNAVAILABLE`.

### 9.4 What Phase 2b built and found

Built on 2026-12-08: three RPCs in the contract, the resync in the plugin
(`l3.c`, `cradle.rst`), and in zebra-rs the queue between the RIB and the
engine (`fib/cradle/queue.rs`) and the resync when an engine comes up
(`cradle/inst.rs`, `rib/inst.rs`).

**The contract**

- `GetCapabilities` returns the kind of engine, its version, its instance
  and a list of feature names. Names and not bits: a name needs no
  registry, and an engine from before the call answers `UNIMPLEMENTED`,
  which a client takes for "no feature". There is one name so far,
  `resync`.
- `ResyncBegin` and `ResyncEnd`, the markers of §2.3. The end answers how
  many routes, nexthops and ports it removed.
- cradle-rs, the original of the file, does not have them yet (§8.1).

**The plugin**

- **A resync is an epoch.** Every route, nexthop, group and port of the
  plugin carries the number of the epoch it was last set in. The begin
  adds one to the epoch and touches nothing else; what has an older number
  is stale. The end removes the stale routes, in slices as the flush does
  and with the workers stopped for each slice, then the ports which were
  not set again, the groups and nexthops which were not and which no route
  uses, and the tables nothing is left in.
- **The first call which changes something decides.** Phase 2 flushed on
  any call under a new client name. Now a new client that begins with
  `ResyncBegin` keeps what is there, one that begins with anything else
  gets the flush of Phase 2, and a call which only reads decides nothing:
  zebra-rs probes an engine and asks for its capabilities before it knows
  which of the two it wants.
- **A nexthop id means something else to the next client, and that does
  no harm.** zebra-rs counts its ids from 1 after each start. A stale
  route keeps forwarding by the paths it was added with (§9.3), whatever
  its id is set to meanwhile, until it is sent again or swept.
- `GetCapabilities` is answered by the gRPC side alone. What it says does
  not change while VPP runs.

**The queue in zebra-rs**

- **The call sites did not change.** The tee has some sixty places which
  call the generated gRPC client. They now get a queue with methods of
  the same names, which take the request, answer `Ok` and return. One
  task owns a connection and sends what is queued, in order. Eleven call
  sites keep a connection of their own and wait as before, because their
  caller acts on the answer: the ports, the two watch streams and BFD.
- **What the task makes of a run of calls.** A run of IPv4 route installs
  is one `AddRoute4Batch`, of 1024 routes at most. A run of route deletes,
  or of IPv6 route installs none of which names a prefix twice, is sent
  all at once, 256 calls at most, and waited for together: the contract
  has no batch for them, and the engine may execute such a run in any
  order with the same result. Everything else is one call at a time. A
  step never reaches across a call of another kind.
- **A call which fails is logged by the task, and three things follow.** A
  nexthop the engine refused is forgotten, so the next route by it sets it
  again and does not fail on a cached id. A batch which fails is sent
  again route by route, which names the routes at fault. And when the
  engine is gone, the rest of what was taken off the queue is dropped
  with one line in the log: the mirror has it, and the replay sends it.
- **A call has 60 s.** The task must not wait for ever for an engine which
  has stopped answering.
- **The queue is closed until the engine is up.** The tee of an engine
  with a supervisor drops what it is given until the supervisor has
  reported that engine up, and the replay which follows sends it. This is
  what makes `ResyncBegin` the first change a new zebra-rs makes: its
  protocols install routes before the supervisor has probed anything. The
  report can reach the RIB before the tee is made, both come from the
  same commit, so the RIB keeps the endpoint it was told and opens a tee
  to it when one is made.
- `show ebpf` has the engine's answer to `GetCapabilities` and the
  counters of the queue: queued, sent, RPCs, routes in batches, dropped,
  failed, pending.

**When an engine comes up**

In this order, the first three in the supervisor task: `GetCapabilities`;
`ResyncBegin` if the engine has the feature; the ports; then the word to
the RIB, which replays the mirror, walks its tables, and ends the resync.

- **The end waits for the leftover sweep.** A zebra-rs which has just
  started knows no routes. Until its protocols have learned them the
  kernel forwards by the leftovers of the earlier run, which zebra-rs
  removes `--leftover-sweep-time` after its start (120 s), and the engine
  by what that run programmed. Both now go at the same moment: the RIB
  sends `ResyncEnd` when it sweeps. A resync begun after that, for an
  engine which came back, ends with the replay which answers it.
- **The ports come before the word to the RIB,** so that no end can reach
  the engine before them: it would take the interfaces of an engine which
  kept them out of their tables, for the ports to put them back.
- **A port waits for its master.** zebra-rs learns the links one at a
  time, and a VRF device made after its members comes after them. The
  supervisor took a member whose master it did not know yet for a port of
  the default table and said so to the engine. An eBPF engine it had just
  started did not care; a VPP which had kept the port in its VRF would
  have moved the interface out and back. Such a port now has no binding
  until the master is known.

**Measured**

Release build of the plugin and of zebra-rs, the host of §9.3, VPP with
two workers. The tee was driven by a test of zebra-rs which is not run by
default (`tee_rate` in `fib/cradle.rs`); "the caller" is what the RIB loop
would be.

| 1M routes through the tee | the caller is done after | VPP has them after |
|---|---|---|
| IPv4 installs, before Phase 2b | 102 s (§9.3: one call, one route) | 102 s |
| IPv4 installs | 0.42 s | 1.0 s, 979 RPCs |
| IPv4 deletes, one call at a time | 0.32 s | 140 s, 7k a second |
| IPv4 deletes, 256 at once | 0.32 s | 23 s, 43k a second |
| IPv6 installs, 256 at once | 0.52 s | 23 s, 44k a second |
| IPv6 deletes, 256 at once | 0.39 s | 24 s, 42k a second |

| Resync in the plugin, 1M routes held | |
|---|---|
| `ResyncBegin` | one call, nothing walked |
| `ResyncEnd`, everything was sent again | 10 ms |
| `ResyncEnd`, half was not: 500k routes removed | 0.42 – 0.47 s |
| ping through the workers during three resyncs and their loads | none of 6,000 lost, 2.9 ms at most |
| longest slice of the main thread, with a million IPv6 routes loaded as well | 65 ms |

**With zebra-rs**

- **Kill zebra-rs, start it again: no packet is lost.** In the lab of
  Phase 0 with the plugin, pings between the hosts at 100 a second over
  both families while zebra-rs of `r1` was killed, stayed down for 3 s and
  came back with a sweep time of 20 s: 4,800 of 4,800 arrived on each.
  The plugin counted two clients, no flush, and the routes never left its
  FIB. A prefix `r2` withdrew while `r1` had no zebra-rs stayed in VPP
  until the sweep and went with `ResyncEnd` (`the resync ended: 1 routes`).
- **That is the router which restarts. Its neighbours are another
  matter.** The same pings failed in the first run of the test, with VPP
  of `r1` forwarding all along: `r2` had its routes back to `h1` from the
  zebra-rs which was killed, and took them out when its sessions dropped,
  BGP at once, IS-IS after its hold time. The numbers above are with
  static routes for them on `r2`. What Phase 2b gives is of use where the
  protocols restart gracefully (§8.2).
- **A VPP restart under a running zebra-rs** goes through the same steps,
  now seen to work: the supervisor notices the new instance, begins a
  resync with it, the RIB replays and ends it. The replay names interfaces
  which are gone and the new taps get no addresses, so nothing forwards,
  as in §9.3 and for the same reason (§8.2, question 6).
- BDD: `@vpp_cradle`, with its restart scenario turned around (no flush,
  the stale route kept and then swept), `@vpp_vrf_cradle` with a restart
  of its own (the interfaces stay in the table of the VRF: no move), and
  `@vpp_baseline` pass with the debug build of the private VPP, 21
  scenarios and 364 steps. Against the eBPF engine, which answers
  `UNIMPLEMENTED` to `GetCapabilities` and is programmed from nothing as
  before, `@cradle_spawn` and `@bgp_evpn_srv6_p2mp` pass with the queue
  (11 scenarios, 87 steps); the other features of that engine were not
  run.

Not done, or known and left:

- **Batch RPCs for IPv6 routes and for deletes** (§8.1). A table of IPv6
  routes, or a peer which goes away with a full table, reaches VPP at 45k
  routes a second where IPv4 installs go at 1M. The RIB is free either
  way; it is VPP which forwards by the old routes for that long.
- **ECMP does not batch.** A route with several next hops is a group and
  a route, two calls of different kinds, and zebra-rs takes a new group id
  for each install (§8.1), so there is never a run. Not measured.
- **Protocols with a restart of their own.** OSPF keeps its leftovers
  past the sweep while its graceful restart lasts, and sweeps them
  itself. The engine loses them at the sweep of the RIB. Nothing was
  tested with a graceful restart.
- **What subscribers send again** when the RIB tells them the engine is
  up (an Ethernet Segment, for one) comes after the replay and is not
  between the markers. No engine with resyncs holds such state yet.
- **A `ResyncEnd` which fails is not sent again.** The engine then keeps
  its stale state until the next resync.
- **The queue has no bound.** It holds what the RIB changes while the
  engine is slow, and a mass withdrawal is the case above: a million
  deletes are queued in 0.3 s and sent in 23.
- **No feature is gated on a capability** (§8.2).
- The plugin's test has twelve cases now and passes as in §9.3, against
  a VPP started by hand.

### 9.5 What Phase 3 built and found: MPLS

Built on 2026-12-08, the MPLS half of the phase: in the plugin the labels
of a nexthop, `AddIlm`, `DelIlm` and the dump of the labels (`l3.c`,
`mpls_dpo.c`, `mpls_node.c`, `cradle.rst`), one export in `libvnet`, and
in zebra-rs one change to the RIB and the feature `@vpp_l3vpn_mpls`. The
contract did not change. The SRv6 half is §9.6.

**What zebra-rs sends**

Read off a lab of three VPP routers, two PEs and a P, with IS-IS SR-MPLS
and an L3VPN:

- A label of IS-IS is `MPLS_OP_SWAP` with a nexthop: gateway, interface
  and the outgoing label for a node SID further away; gateway and
  interface and no label for the node SID of the neighbour and for an
  adjacency SID, which is a pop at the hop before the last.
- The label of a VRF is `MPLS_OP_POP_L3` with the table, and a nexthop
  with nothing in it. One label for the VRF, whichever family.
- A route of the VPN is a route in the table of the VRF with one nexthop:
  the gateway and interface of the IGP path, and both labels, the node
  SID of the other PE and the label of its VRF. zebra-rs has resolved the
  BGP next hop before it tees; the engine needs no recursion and no label
  of another route.
- Every interface of Linux gets `net.mpls.conf.<if>.input=1` from
  zebra-rs. The contract says nothing of MPLS on a port.

**The plugin**

- **The labels of a nexthop are the label stack of a FIB path**, for a
  route of either family and for a label which is swapped.
  `mpls_pipe_ttl` is a TTL of 255 set on each label, as VPP's own default
  for pipe is 64; without it the labels are uniform.
- **A label is two entries of VPP's MPLS FIB**, one for when it is the
  last of the stack and one for when it is not, and what they are is read
  from the action and the nexthop: labels on the nexthop, a swap; a
  gateway or an interface and none, a pop with the packet sent on (a path
  with the label `pop`); nothing, the router's own label, popped and what
  is under it looked up; `POP_L3`, the entry for the last label alone,
  and the lookup in the table of the VRF. `POP_L2` is `UNIMPLEMENTED`
  until Phase 4.
- **One label for both families is a node of the plugin, with VPP's
  forwarding behind it.** An entry of VPP for the last label of a stack
  is for one payload protocol. The entry of a label which is looked up
  leads to a DPO of the plugin, whose node `cradle-mpls-pop-ip` reads the
  first four bits of the packet and hands it to VPP's disposition for
  IPv4 or for IPv6, each stacked on a lookup in the table. The header
  check and the TTL are VPP's. This is the MPLS half of §5.3 item 5, and
  it did not need the forwarding plugin: some 250 lines, one more node on the
  way of such a packet.
- **It needed one more export.** `mpls_disp_dpo_create` is not exported
  from `libvnet`, which is built with hidden visibility; the build checks
  the exports the plugins of the tree use, so this fails at build time.
  What the SRv6 half will want is not exported either:
  `sr_localsid_add_del`, `sr_steering_policy`, `sr_set_source`
  (`sr_policy_add` and the CLI functions are). It did without the three
  (§9.6).
- **MPLS is enabled on every interface linux-cp has a pair for**, from
  the first label on, with MPLS table 0, which VPP does not have until
  it is made. linux-cp then enables it on the tap and in Linux, and lets
  the labelled packets Linux sends on a tap through to the wire. Without
  that the BGP session between the loopbacks of the PEs does not come up:
  Linux sends its packets with the label of the other PE's node SID.
  That includes the interface to a customer, as it does in Linux under
  zebra-rs.
- **A label is in a resync as a route is.** It has an epoch, a label
  which is sent again is changed where it is, with the entry kept unless
  it becomes of another kind, and `ResyncEnd` removes those which were
  not sent, counted with the routes. A label counts as a route of its
  nexthop, so the nexthop stays while a label uses it.

**With zebra-rs**

- **An L3VPN over three VPP routers forwards.** A packet of the VPN
  leaves the PE under two labels, the P pops the first, the other PE pops
  the label of the VRF into its table. Seen in the traces of the three:
  `mpls-label` imposition, `mpls-lookup` and `mpls-output` on the P,
  `mpls-lookup`, `cradle-mpls-pop-ip`, `ip4-mpls-label-disposition-pipe`
  and `lookup-ip4-dst` on the PE. The kernels of the PEs forwarded
  nothing.
- **The IPv6 routes of the VPN do not go through the P, and that is
  zebra-rs, not VPP.** zebra-rs originates a VPNv6 route with an IPv6
  next hop of its own only, it has no IPv4-mapped one (6VPE), and IS-IS
  has no node SID for an IPv6 prefix over MPLS. So an IPv6 route of the
  VPN needs a next hop that is reached without a label: in the lab a
  link between the two PEs, with a VPNv6 session on it. A packet goes
  over it under the label of the VRF alone, an IPv6 route with a label
  over an IPv6 neighbour. Both families arrive under the same label,
  24000, and both are forwarded.
- **A zebra-rs which is killed and starts again finds its labels where
  it left them**, with both PEs killed at once: VPP flushes nothing, and
  the pings are answered again once the new runs have their sessions.
  What is lost on the way was not measured: the feature pings after the
  restart alone. In the SRv6 lab a ping between the kill and the restart
  failed, for a reason which is BGP's and holds here as well (§9.6). The
  labels of IS-IS are the same labels again. The label of
  the VRF is not: 24000 is a leftover, which the new run hands out to
  nobody, so the VRF gets 24001, and 24000 stays in the kernel and in VPP
  for the two minutes to the leftover sweep and leaves both then, by
  `DelIlm`.
- **Found and fixed in zebra-rs: the leftover labels were teed.** The
  RIB knows of a leftover its label and its gateway, from the kernel's
  dump. The walk which re-sends the RIB to an engine that came up sent
  that: for the node SID of the other PE a nexthop with a gateway and no
  label, which the plugin, rightly, makes a pop of. VPP had the swap of
  the earlier run until then, and had it again seconds later from IS-IS.
  The walk passes a leftover by now (`cradle_rib_walk`). An engine which
  kept its state has the earlier run's label whole, and loses it with the
  kernel at the sweep; one which starts empty leaves the label to the
  kernel.
- **The TTL model is a property of what zebra-rs programs, when it
  programs it.** `mpls ttl propagate uniform` is read when a nexthop or a
  label is sent; one which is there keeps its model, on any engine. A
  zebra-rs which starts with it sends its nexthops and the label of the
  VRF uniform, and the plugin changes them where they are.
- **A ping does not see the model here**, 62 either way. With pipe the
  two PEs count and the P does not. With uniform the P should count too,
  but it pops its label at the hop before the last, and the contract has
  no model for such a label (§8.1): the plugin pops as in pipe, and the
  count of the P is not handed to the label under it. Popping as in
  uniform without knowing is the worse mistake: it would write the 255
  of a pipe label into the packet.
- BDD: `@vpp_l3vpn_mpls`, three VPP routers and two hosts, 7 scenarios
  and 157 steps: the labels of IS-IS in VPP, the routes of the VPN under
  their labels, pings of both families with the traces, a restart of
  both PEs by SIGKILL into the uniform model, and a VRF taken out of BGP.
  With it `@vpp_cradle`, `@vpp_vrf_cradle` and `@vpp_baseline` pass
  against the debug build of the private VPP: 28 scenarios and 521 steps
  in the four.

Not done, or known and left:

- **The payload under a label that is popped and sent on is taken to be
  of the family of the gateway.** IPv6 over an IPv4 next hop under such a
  label (6PE with penultimate hop popping) would be dropped by VPP's
  check of the IPv4 header. The node which tells the families apart for
  a lookup could do it here too. zebra-rs does not send such a path
  today.
- **A label has one nexthop.** zebra-rs tees the first member of an ECMP
  label, and the contract has no group for one.
- **Two members of a group with the same gateway and interface and
  different labels** are one path in VPP's FIB. The first is used.
- **MPLS per port.** Enabled everywhere, as in Linux; a port flag in the
  contract would let the engine refuse labels from a customer.
- **Not specific to VPP, seen in the lab:** `delete router bgp vrf`
  takes the label of the VRF away and leaves the routes the VRF had
  imported, in the kernel and so in VPP.
- **No measurement.** The numbers of §9.3 and §9.4 are for IP routes;
  labelled forwarding and the cost of the extra node were not measured,
  and the release build of the private VPP is older than the fork's
  master.
- The plugin's test has fourteen cases, with the labels of a nexthop,
  each kind of incoming label and its change in place, and labels in a
  resync and in a flush. It forwards no packet: that is the feature
  above.

### 9.6 What Phase 3 built and found: SRv6

Built on 2026-12-08, the SRv6 half of the phase, which ends it: in the
plugin `AddLocalSid`, `DelLocalSid`, `SetSrv6EncapSource`, the segments of
a nexthop and the dump of both (`srv6.c`, `srv6_node.c`, some 1,300 lines,
and what `l3.c` asks of them), in `libvnet` one export and one fix, and in
zebra-rs two fixes and the feature `@vpp_l3vpn_srv6`. The contract did not
change.

**What zebra-rs sends**

Read off a lab of three VPP routers, two PEs and a P, with IS-IS SRv6 in
micro-SIDs, the block `fcbb:bbbb::/32` and node N at `fcbb:bbbb:N::/48`,
and an L3VPN of both families:

- **Four local SIDs for a PE**, none with a flavor: uN,
  `fcbb:bbbb:N::/48` with a block of 32 bits, the node; uA,
  `fcbb:bbbb:N:e000::/128`, with the neighbour, its interface and the id
  of a nexthop, the adjacency as an address of its own; the LIB twin of
  that uA, `fcbb:bbbb:e000::/48`, block and function without the node,
  for a packet whose uN is shifted out already; and End.DT46,
  `fcbb:bbbb:N:40::/128` with the table of the VRF, one SID for both
  families.
- `SetSrv6EncapSource`, once, with the address of the first local SID it
  installs.
- A route of the VPN is a route in the table of the VRF with one nexthop:
  the gateway and interface of the IGP path, and one segment, the End.DT46
  SID of the other PE, as H.Encaps. The IPv4 and the IPv6 routes share
  the nexthop.
- The VPNv4 and the VPNv6 routes come over one session between IPv6
  loopbacks, with the address of the locator as next hop. The core needs
  IPv6 alone for both families, where over MPLS the IPv6 routes needed a
  link of their own (§9.5).
- The locators of the other routers are plain IPv6 routes of IS-IS.

**The plugin**

- **A local SID is a local SID of VPP's SRv6**, made by the function
  behind `sr localsid` (`sr_cli_localsid`), which `libvnet` exports where
  it does not export `sr_localsid_add_del`. End, End.X, End.T, End.DT4,
  End.DT6, End.DX4 and End.DX6 are VPP's of the name, PSP is VPP's
  `end psp`. uN is VPP's uN which shifts while a micro-SID follows and
  goes on with the SRH when none does. A uA of 128 bits is an End.X,
  nothing can follow in such an address; its LIB twin is VPP's uA, which
  shifts by the length less the block. The adjacency is the neighbour and
  the interface of the call, by the pair of linux-cp, or the gateway of
  the nexthop it names. A table a SID looks up in is made first if it is
  not there. Everything else is `UNIMPLEMENTED`: the L2 behaviours until
  Phases 4 and 5, a uN with a table of its own, and the flavors USP and
  USD, which VPP's End does not do: it drops where they would pop.
- **End.DT46 is a behaviour of the plugin, registered with VPP's SRv6**
  (`sr_localsid_register_function`). So the SID is in `show sr localsids`
  with its counters like any other, and can be made by hand:
  `sr localsid address … behavior cradle.dt46 <table>`. Its node,
  `cradle-srv6-end-dt46`, goes over the extension headers to what is
  carried, drops a packet whose SRH has segments left, and hands IPv4 to
  `ip4-lookup` and IPv6 to `ip6-lookup` in the tables of the VRF. This is
  the SRv6 half of §5.3 item 5, some 200 lines and again without the
  forwarding plugin. The keyword is not `end.dt46`: VPP's CLI tries its
  own behaviours first and does not look for the end of the word, so
  `end.dt46 55` is read as `end.dt4 6`.
- **A nexthop with segments is an SR policy, and a route through it is a
  recursive path.** VPP's steering was the plan (§5.2): an entry for each
  prefix, under the SR source. Instead the policy has an address of its
  own, the binding SID VPP wants of it anyway: `srv6-bsid-prefix` of the
  plugin's stanza, by default `fd63:7261:646c:6500::/64`, with the id of
  the nexthop in the last 32 bits. The plugin keeps two IPv6 tables of
  its own which no interface is in, one for the IPv4 routes and one for
  the IPv6 routes, and in each that address leads to what the policy does
  to a packet of that family. A route through the nexthop is a path
  through the address in the table of its family, under the plugin's own
  source as every route of the client is. So there is one policy for a
  nexthop and nothing for a prefix, segments which change change one
  policy and every route follows, and a group may have such a member
  beside plain ones. It is the "segments as a FIB path" of §5.3 item 7 as
  far as stock VPP goes, and `sr_steering_policy`, which is not exported,
  is not needed.
- **Such a route is exempt from the loose check of the source**, as the
  routes of VPP's own steering are. A route through a DPO has no
  interface to check a source against, and `ip4-local` dropped the ping
  of a host to the address of the far PE in the VRF, whose answer came
  back from behind such a route.
- **The source of the encapsulation is given to each policy.**
  `sr_policy_add` takes one; `SetSrv6EncapSource` with another address
  makes the policies anew, with the workers stopped. VPP's own
  `set sr encaps source` is left alone, and `sr_set_source`, not
  exported, is not needed either. A flush forgets the source.
- **What VPP decides and the nexthop does not.** With one segment VPP
  sends no SRH, the outer IPv6 header alone, and that is what the VPN of
  the lab is carried in. The gateway and the interface of the nexthop are
  not used: VPP sends the packet by its own route to the first segment in
  the default table, which in the lab is the same way (§5.2). H.Insert is
  taken for an IPv6 route and is `INVALID_ARGUMENT` for an IPv4 one. A
  label through a nexthop with segments is `UNIMPLEMENTED`. Sixteen
  segments at most.
- **A policy VPP refuses leaves a nexthop which refuses its routes.** The
  one case seen is a binding address which is taken:
  `FAILED_PRECONDITION`, the nexthop is kept with its segments and
  without a policy, `show cradle` counts it, and a route through it is
  refused until the nexthop is set again and taken.
- **One export and one fix in `libvnet`.** `sr_policy_del` was not
  exported where `sr_policy_add` is. And a uA local SID kept its
  adjacency locked for good when it was deleted: the delete in
  `sr_cli_localsid` gives the adjacency back for End.X and the DX
  behaviours and had not been told of uA.
- **A SID is in a resync as a route is.** It has an epoch; one which is
  set again as it is stays in VPP untouched, with its counters; one which
  changed is taken out and made again; `ResyncEnd` removes those which
  were not sent, counted with the routes. A policy goes with its nexthop.
  A table a SID looks up in is in use.
- Every call into VPP's SRv6 is made with the workers stopped.

**With zebra-rs**

- **An L3VPN of both families over three VPP routers forwards.** The
  hosts ping each other over IPv4 and IPv6, with a TTL of 62, and each
  the address of the far PE in the VRF. The PE counts the packets in
  `sr-pl-rewrite-encaps`, the P forwards an IPv6 packet from
  `fcbb:bbbb:1:…` by its IS-IS route to the locator of the other PE, and
  that PE's trace has `cradle-srv6-end-dt46: table 1, the packet is IPv4`
  and `… is IPv6`, then the rewrite to the host. The kernels of the PEs
  forwarded no IPv4 packet. Their count of forwarded IPv6 packets stood
  at 1 after the start, 2 on the P, and did not grow with the pings; what
  the one or two were was not found out, and the feature does not assert
  it.
- **The micro-SIDs were run by hand**, with the plugin's test client in
  the lab, as zebra-rs sends one segment and no carrier: a route through
  `fcbb:bbbb:2:3:40::` is shifted by the uN of the P to
  `fcbb:bbbb:3:40::`; through `fcbb:bbbb:2:e001:3:40::` by the uN and
  then by the LIB twin of the uA, out of its adjacency; and two segments,
  `fcbb:bbbb:2::` and `fcbb:bbbb:3:40::`, travel in an SRH which the P
  steps through and the End.DT46 node passes over at the end.
- **Found and fixed in zebra-rs: the walk for an engine which came up
  sent the local SIDs as routes.** A SID is in the IPv6 table of the RIB.
  The walk sent it as a route out of the device the seg6local routes of
  Linux hang on, which the engine has no port for, and the uA out of its
  link: four calls for a PE, to be refused or, worse, taken. The walk
  passes them by now (`cradle_rib_walk`); the tee sends the SIDs from its
  own record.
- **Found and fixed in zebra-rs: the source of the encapsulation was
  `fcbb:bbbb:e000::`**, the LIB twin of the uA when that was the first
  SID installed: an address every node of the domain has and none is
  reached by. The twin is no candidate now
  (`is_encap_source_candidate`). The source is still whichever other SID
  comes first, `fcbb:bbbb:1::` in one run and `fcbb:bbbb:1:e000::` in
  another, both in the locator of the node.
- **A zebra-rs which is killed and starts again finds its SIDs and its
  segments where it left them**, with both PEs killed at once. After the
  kill the PE which went first has its SIDs and its routes with their
  segments, the other its SIDs. The new run sets each SID again and VPP
  keeps the one it has:
  `SIDs: 4, 8 set, 0 deleted`, no flush, no call refused, and the pings
  are answered once BGP is up again.
- **It is not hitless, and that is BGP.** A ping between the kill and the
  restart failed. The PE whose zebra-rs was killed second had outlived
  the first by an instant: the kernel of the first closed the BGP
  session of the dead process, and the second took the two routes it had
  from it out of its kernel and out of VPP, as a BGP speaker without
  graceful restart does. This is what §9.4 found for the neighbours of a
  router which restarts, and it is why the feature looks at what VPP
  holds between the kill and the start and does not ping. What the
  engine keeps is of use to the VPN where BGP restarts gracefully (§8.2,
  question 7).
- **The resync of the new run ended with nothing to remove**, two
  minutes on, at the leftover sweep: `0 routes, 0 nexthops and 0 ports`.
  zebra-rs keeps the ids of the nexthop objects it finds in the kernel,
  so the nexthop with the segments has its id again, the policy of the
  earlier run is the policy of the new one, and it was never taken out
  of VPP. The pings were answered after the sweep as before it.
- **A VRF taken out of BGP takes its SID out of VPP**, by `DelLocalSid`,
  and the other PE loses the routes of both families. The uN stays.
- BDD: `@vpp_l3vpn_srv6`, three VPP routers and two hosts, 7 scenarios
  and 170 steps: the SIDs of IS-IS and of the VRF in VPP, the routes of
  the VPN through their segments, pings of both families with the
  traces, a restart of both PEs by SIGKILL, and a VRF taken out of BGP.
  It passed three times in a row. With it `@vpp_cradle`,
  `@vpp_l3vpn_mpls`, `@vpp_vrf_cradle` and `@vpp_baseline` pass against
  the debug build of the private VPP: 35 scenarios and 694 steps in the
  five.
- **A needle of `@vpp_vrf_cradle` was a race, found in that run.** It
  wanted two tables of the plugin, the VRF's and the default one, and
  the plugin has the default one only when zebra-rs named a port before
  it knew of the VRF. Both orders happen. The feature no longer counts
  the tables.

Not done, or known and left:

- **USP and USD are refused**, so a locator configured with one of them
  gets no SID in VPP. Dropping the flavor without saying so would pass
  the call and drop the packets the flavor is for. zebra-rs sends none
  in the lab. TI-LFA repairs which end on a node SID want USD (§5.3
  item 6).
- **A uN with a table of its own**, and End.DX2 and the other L2
  behaviours.
- **VPP's uA shifts always.** At the end of a carrier it should go on
  with the next segment of the SRH, as VPP's uN does; it shifts in
  zeroes and sends that out of the adjacency. The 128-bit uA is not
  touched by it, being an End.X here.
- **End.X, End.DX4 and End.DX6 were not run:** no SID of them was made.
  They are made as the uA of 128 bits is, which zebra-rs made in the lab
  and which no packet went through. A SID with an adjacency needs an
  interface with a pair of linux-cp, and the plugin's own test has none.
- **The binding addresses are addresses of the default table.** VPP puts
  them there itself, so a packet which is sent to one gets the segments.
  The prefix has to be one nothing routes towards the router; the
  default is a ULA made up for it.
- **The encapsulation cannot be pinned to the gateway of the nexthop**
  (§5.2). With TI-LFA, where the segments are a way around what the
  route to the first segment would take, this is the thing to solve.
- **A nexthop whose segments are taken away** leaves the routes through
  it without a path until they are sent again. zebra-rs was not seen to
  do it.
- **A SID which changes and cannot be made again is gone**; the old one
  is taken out first.
- **The source of the encapsulation is not configured in zebra-rs.** It
  is the first SID installed, and so not the same in every run. A change
  of it makes every policy of the router anew.
- **Found in VPP, not fixed:** `sr localsid … behavior end.dt4 <table>`,
  and so End.T and End.DT6, with a table which is not there makes a SID
  with no table at all, and `show sr localsids` then stops VPP on an
  assertion in a debug build. The plugin makes the table first and is
  not exposed to it; an operator at the CLI is.
- **No measurement**, as for MPLS: neither the forwarding rate through a
  policy nor the cost of the End.DT46 node.
- The plugin's test has sixteen cases, two of them new, for the SIDs and
  for the segments, and the resync and the flush with both. It forwards
  no packet.

### 9.7 What Phase 4 built and found: L2 and single-homed EVPN

Built on 2026-12-08: in the plugin the bridged part of the contract
(`l2.c`, `irb.c`, `xc.c`, some 3,700 lines with their headers, and what
`l3.c` asks of them), in VPP fifteen exports and two fixes, and in
zebra-rs two fixes and five features. The contract did not change.

**What zebra-rs sends**

Read off labs of two and three VPP routers:

- **A bridged port is one which is in a Linux bridge.** `SetPort` without
  `l3` and with the bridge domain, `SetL2Domain` with the ports, and
  `WatchFdb`. The id of the bridge domain is 16 bits: the EVI
  configured for the bridge, else the VNI of the VXLAN device in it if
  that fits, else the lowest free id. With a VXLAN device, `SetVni` and
  `SetVtepSource`. The Linux bridge forwards nothing; it is how zebra-rs
  is told.
- **From the routes of BGP:** `AddReplSlot` for the inclusive multicast
  route of another PE, `AddFdbRemote` for a MAC route, with the VTEP, or
  with the PE and its label. No `esi`, no nexthop.
- **Symmetric IRB:** `SetVni` with `l3`, the table of the VRF and the
  router MAC, and for a route of the other PE one nexthop with
  `vxlan_vtep`, `vxlan_vni` and `vxlan_rmac`, next to the gateway and the
  interface towards the VTEP.
- **EVPN over MPLS:** `AddIlm` with `MPLS_OP_POP_L2`, the bridge domain
  in `vrf_table_id` and a nexthop with nothing in it. The label of the
  instance was 24000 on every PE in every run, so a label does not tell
  the PEs apart. A PE whose session goes is taken out with `DelReplSlot`
  without a label and `DelFdbRemote`.
- **VPWS:** one `AddXconnect` for a service once the route of the other
  end is there, with the VTEP, its VNI and this PE's VNI, after
  `SetVtepSource`; or with the PE, its label and this PE's label, and
  then no `AddIlm` for that label. A service of one VLAN of a port has
  `vid`, and the EVI as `dx2v_table`. Each service has a VNI or a label
  of its own.

**The plugin**

- **A bridge domain is a bridge domain of VPP with the same id, a port
  an interface of it.** VPP learns, forwards and floods. Nothing of that
  is the plugin's.
- **A remote is a tunnel of VPP, one for each bridge domain it is named
  in:** a VXLAN tunnel to a VTEP, an L2-only MPLS tunnel to a PE with its
  label. The tunnel is in split horizon group 1, nothing is learned on
  it, and it is flooded to only while a slot names it. That last is the
  flood class of the interface, `VNET_FLOOD_CLASS_NO_FLOOD`, which a
  plugin can set: §5.3 item 2 needs no forwarding code.
- **An address behind a remote is an L2 FIB entry which is not aged and
  not static.** VPP moves it to a port when it learns the address there,
  the plugin sees that as any learned address, and zebra-rs advertises
  the move. `AddFdbLocal` is such an entry at a port.
- **`WatchFdb` is served from the L2 FIB itself**, which a plugin can
  read (§5.2): none of the limits of VPP's event channel apply. While a
  client watches, the table is dumped four times a second and compared
  with what was found before. That is a walk of the whole table on the
  main thread, and the interval stretches so that it takes a twentieth
  of the time at most.
- **The client sends the calls in any order**, so what it set is kept as
  it said it, and a VXLAN tunnel is made when the VNI of the bridge
  domain and the address of this VTEP are both there, and made again when
  either changes.
- **Symmetric IRB is composed as §5.1 said:** for the L3 VNI a bridge
  domain of the plugin's own, with ids from 16777215 down, and a loopback
  as its BVI, with the router MAC and in the table of the VRF; for each
  router at a VTEP a tunnel, an L2 FIB entry for its MAC and a neighbour
  of the BVI, VTEP address to router MAC, without a host route; the route
  is a path through the BVI to the address of the VTEP. The gateway of
  the nexthop is not used.
- **A label which pops into a bridge domain is an `INTERFACE_RX` path**
  to an interface of the bridge domain, as Appendix A had it, but the
  interface is a loopback, one for a bridge domain and all its labels,
  and not the tunnel of a PE: the label is this router's and says nothing
  of the PE the frame came from. The loopback is in the group of the
  tunnels, and frames are bridged from it before any PE is known.
- **A cross-connect is VPP's `l2 xconnect`**, the port to a tunnel and
  the tunnel to the port, to a VXLAN or an L2-only MPLS tunnel. Where the
  two ends have different VNIs there are two tunnels. One VLAN of a port
  is a sub-interface which the plugin makes. `dx2v_table`, a gap in
  Appendix A, is not needed while each service has its own VNI or label.
- **Everything is in the resync and in the flush:** an address, a slot,
  a VNI, the address of the VTEP, an L3 VNI and a cross-connect each have
  the epoch of §9.4. A tunnel whose remote is named again is not touched.

**Found**

- **linux-nl deleted the pair of a port which left a Linux bridge.** The
  kernel says that with `RTM_DELLINK` of the family `AF_BRIDGE`, and
  `lcp_router_link_del` took it for the link being deleted: the tap and
  its pair went, and with them the interface zebra-rs was configuring.
  Fixed in the branch, eight lines in `lcp_router.c`.
- **A router with linux-cp needs `arp_announce=2`.** Linux asks for a
  neighbour with the source address of the packet which waits. For a
  session between loopbacks that is the loopback, VPP at the other end
  answers only a sender in the subnet of the link, and the session never
  comes up. The harness sets it. Nothing of this is the plugin's: it
  holds for stock VPP with linux-cp as well.
- **A restarted zebra-rs never learned the VNI of its own VXLAN device.**
  The device of the earlier run is in the kernel dump before the
  configuration is read, the kernel has no VNI for it, and nothing says
  more of a device which does not change. Nothing was told of the VNI,
  neither to BGP nor to the engine, and the port was moved to a bridge
  domain zebra-rs made up. Fixed: the link is read again when its
  configuration arrives, and a bridge whose VNI is not known yet has no
  domain until it is.
- **VPP takes a VXLAN packet only from a VTEP it has a tunnel to**, with
  that VNI. Until then the packet is an IP packet to this router and goes
  to Linux, whose VXLAN device has no addresses. This holds for an L3 VNI
  too: a router no route leads to is not listened to.
- **An address was advertised five seconds after VPP learned it**, the
  default advertisement interval of iBGP. The labs set it to one second.
- **`WatchFdb` has no mark between what was learned before the call and
  what is learned from then on.** zebra-rs does not need one today.
- **A restarted zebra-rs gives the id of a nexthop to another nexthop
  before it says the old one again.** The nexthop into the L3 VNI was a
  plain one for a moment, its tunnel had no user and went, and came back.
  A tunnel of an L3 VNI is now kept through an open resync and taken away
  at its end.
- **VPP sends nothing which is labelled by a route without a label, and
  zebra-rs gives the route to a neighbour without one.** The implicit
  null label which the neighbour advertised is dropped before the tee,
  and the contract has no way to say it. A PE which was the neighbour was
  not reached: the tunnel stacked on a drop. The plugin now takes a route
  of the default table to one address, by a gateway on an interface and
  without labels, to have the implicit null label; IP forwarding is as it
  was. This is a guess about what the client means, see question 11.
- **Two bugs of VPP's MPLS tunnels**, both of which the plugin met.
  Deleting an L2 tunnel which still has its paths stacked the tunnel on a
  path list which was freed a line earlier, as its interface went down:
  an assertion in a debug build, and what the CLI `mpls tunnel del` does
  too. It also left the label stacks of the paths allocated. Fixed in the
  branch. And an L2 tunnel without a path stops VPP at `show mpls
  tunnel` and at the API dump: not fixed, and the reason why the
  interface for popped labels is a loopback.
- **VPP sends a frame out of an interface only if that interface is
  itself bridged or cross-connected.** A tunnel which a port is
  connected to and which nothing comes back through dropped every frame
  (`L2 Output interface not valid`). The tunnel is connected to the port
  both ways, and where nothing is to come in at it, its input is turned
  off.
- **linux-cp with `lcp-auto-subint` makes a Linux device for a
  sub-interface of VPP, and makes the sub-interface again when Linux
  tells of that device late.** A sub-interface the plugin made and
  deleted came back, down and without a pair, and the next cross-connect
  of that VLAN used it and forwarded nothing. The plugin now tells
  linux-cp that Linux is being followed while it makes and deletes such
  a sub-interface, so that linux-cp makes no device for it: Linux gets
  nothing of what is on a wire anyway.
- **VPP deletes the other end of a cross-connect from it when an
  interface is deleted**, but not a second tunnel which leads to it. A
  cross-connect therefore goes with the interface of its port.
- **Deleting the Linux bridge withdraws the MAC routes of an EVPN
  instance over MPLS and leaves its inclusive multicast route.** Seen in
  zebra-rs, not looked into.
- **The three PEs of the MPLS lab need a full mesh of sessions:** a PE in
  the middle does not reflect.
- BDD, five features against the debug build of the private VPP:
  `@vpp_evpn_vxlan`, two PEs, 7 scenarios and 137 steps: the bridge
  domain and its tunnel, what VPP learns advertised and withdrawn, a
  port which leaves its bridge, a restart; `@vpp_evpn_vxlan_irb`, 5 and
  87: two VRFs routed through an L3 VNI, a restart; `@vpp_evpn_mpls`,
  three PEs in a line, 6 and 146: the neighbour under one label and the
  PE behind it under two, a PE withdrawn and back, a restart;
  `@vpp_vpws_vxlan`, 6 and 115, and `@vpp_vpws_mpls`, with a router
  which is no PE in between, 6 and 138: a port and VLAN 30 of it as two
  wires, an end withdrawn and back, a restart. In each restart VPP kept
  its tunnels and nothing was flushed. All ten `@vpp` features pass in
  one run: 65 scenarios and 1,317 steps.

Not done, or known and left:

- **Everything with more than one PE at a site:** Ethernet segments, the
  designated forwarder, aliasing, the ESI label. A call which names a
  segment is refused. Phase 5, built since (§9.8).
- **E-Tree and EVPN over SRv6**, refused likewise, and built since (§9.8).
- **A PE which is reached by a route to a prefix and not to its
  address**, when that route has no label: the implicit null label is
  taken to be on host routes only.
- **A label under the label of an instance**, such as a flow label or an
  ESI label: the entry is for the last label alone. The ESI label and
  the label of the leaves are read since Phase 5 (§9.8); a flow label is
  not.
- **Unicast and BUM labels which differ.** zebra-rs advertises one label
  for an instance. Two would be two tunnels to one PE, of which one is
  not flooded to, and the plugin makes a tunnel for each label already.
- **A bridge domain id above 65535, and so a VNI above it as an id**,
  was not run: zebra-rs has 16 bits for the id.
- **The MAC of a host may be in the Linux bridge.** A frame which comes
  before the port is bridged in VPP goes up the tap, and the bridge of
  Linux learns it. Nothing reads that entry; it ages out.
- **`WatchFdb` costs a walk of the L2 FIB** every quarter of a second,
  in one piece on the main thread. With many addresses that wants to be
  done in slices, or from VPP's own scan.
- **A VLAN of a port which is in a bridge domain, and QinQ**, were not
  run. The first is allowed, the second refused.
- **A sub-interface which is there already is used as it is**, up or
  down, and left when the cross-connect goes.
- **No measurement:** neither the rate through a tunnel nor the time to
  program many addresses.
- The plugin's test has 25 cases, nine of them new: bridge domains and
  their remotes over VXLAN and over MPLS, the L3 VNI, the refusals, and a
  resync of each. It has no port, so it makes no cross-connect and
  forwards no packet.

### 9.8 What Phase 5 built and found: multihoming, E-Tree and EVPN over SRv6

Built on 2026-12-08: in the plugin the Ethernet segments, E-Tree and
EVPN over SRv6 (`relay.c`, `relay_node.c`, `es.c`, `etree.c`, and what
`l2.c`, `srv6.c`, `srv6_node.c`, `mpls_dpo.c`, `mpls_node.c` and `xc.c`
took of them, some 5,500 lines), in VPP nothing outside the plugin, no
export and no fix, and in zebra-rs no code: eight features. The contract
did not change.

**Where it is**

§5.3 and the table of §9 call this a forwarding plugin. It is part of the
cradle plugin. What its nodes read on the workers is what the calls write
on the main thread, with the workers stopped; as two plugins that would be
an interface between them with nothing on either side but the other.

**What zebra-rs sends**

Read off labs of two and three VPP routers, with `ethernet-segment` and
`etree leaf-interface` under `router bgp afi-safi evpn`:

- **A segment over VXLAN:** `SetEthernetSegment` with the port,
  `SetEsRole` on the PE which is not the designated forwarder,
  `SetEsPeers` with the address of the other PE; on a PE which is not of
  the segment, `SetEsNhg` with the VTEPs of the segment and
  `AddFdbRemote` with the `esi` for an address behind it.
- **Over MPLS** a PE takes a label for the segment and advertises it:
  `SetEthernetSegment` has it as `esi_label`, and `AddReplSlot` with
  `esi` and `esi_label` is the slot to the other PE of the segment with
  that PE's label. The members of `SetEsNhg` are PEs with their labels.
- **Over SRv6** as over VXLAN: the peers are the addresses the packets of
  the other PE come from (`vtep-source`), and the members of `SetEsNhg`
  are End.DT2U SIDs.
- **E-Tree:** `SetEtreeRole` for a leaf port, `AddFdbRemote` with
  `etree_leaf` for an address of a leaf of another PE. Over VXLAN a PE
  marks its inclusive multicast route if its ports in the VNI are all
  leaves, and the other PE gets `SetEtreeRemote`; a PE with a leaf and a
  root says nothing. Over MPLS a PE with a leaf takes a second label,
  `SetEtreeLeafLabel`, and the other PE a second slot, `AddReplSlot` with
  `etree_leaf_label`. Over SRv6 the same with `SetEtreeLeafArg`, an
  End.DT2M SID which is a prefix with `arg_bits`, and a slot with
  `etree_leaf_sid`, the SID with the argument in it.
- **EVPN over SRv6:** two SIDs of the locator for a VNI, `AddLocalSid`
  with End.DT2M and, when the first address is advertised, End.DT2U, with
  the bridge domain as `vrf_table_id`; `AddReplSlot` with the End.DT2M SID
  of the other PE and `AddFdbRemote` with its End.DT2U SID. The bridge
  needs a VXLAN device for its VNI; nothing is sent with VXLAN.
- **VPWS over SRv6:** one `AddXconnect` with the SID of the other PE as
  `remote_sid` and this PE's as `local_sid`, and no `AddLocalSid` for it.
  A service of one VLAN has `vid` and End.DX2V, and a SID of its own.

**The plugin**

- **A relay is an interface of the plugin which stands for another
  one.** A bridge domain of VPP floods to its flood list and forwards by
  its L2 FIB, and nothing at an interface tells the two kinds of frame
  apart. A relay is in the flood list in the place of an interface,
  which is taken out of the list and stays in the bridge domain, or it
  is what an address is behind. What it is sent it drops or sends on:
  to an interface, to one of several by the flow, or to a SID. That is
  items 1, 3 and 4 of §5.3 in one node, and item 1 is not the output
  feature the table expected: a feature on the output of a port sees a
  frame and not whether it was flooded.
- **Where a frame is from is what the interface it came in at says:** a
  port, a port of a segment, a leaf port, another router and which one.
  The plugin keeps that for each interface it puts in a bridge domain,
  and the rules of a relay read it.
- **The port of a segment** is taken out of the flood list. The relay in
  its place sends on nothing of the segment itself, nothing a router of
  the segment sent over, and on a PE which is not the designated
  forwarder nothing any router sent over. A single-active port which
  does not forward is a blocked port of VPP.
- **The routers of a segment** are the members of a relay in the L2 FIB,
  for VXLAN, MPLS and SRv6 alike. A router which is withdrawn is taken
  out of the relay, for all the addresses at once.
- **A label beneath the label of an instance** is read by a node of the
  plugin in front of the bridge domain: the frame comes in at an
  interface the bridge domain has for that second label, which says the
  segment, or that a leaf sent it.
- **A leaf port has an output feature** which drops what a leaf sent, an
  address of a leaf of another PE is behind a relay which sends on what
  no leaf sent, and the slots to a PE have relays before them which
  give the frames of the leaves to one slot and the rest to the other.
- **A SID of another PE is a relay which encapsulates:** an IPv6 header
  to the SID, protocol 143, a flow label from the frame, and a lookup.
  No SR policy and no routing header.
- **End.DT2U and End.DT2M are one behaviour of the plugin**, registered
  with VPP's SRv6 as End.DT46 is. The frame comes in at one relay of the
  bridge domain, and the node writes where it is from into the buffer:
  the router by the source address of the packet, a leaf by the argument
  of the SID. Local bias over SRv6 is that source address.
- **A wire to a SID** is the port connected to a relay which is of no
  bridge domain, and End.DX2 the same behaviour with that relay as where
  the frame comes in. The SID is made and removed with the cross-connect.
- **A call which failed is in the log of VPP**, with what was wrong.

**Found**

- **A restarted zebra-rs takes other SIDs.** The functions of a locator
  are given out again from the first, and the first goes to a SID for
  bridge domain 0: the VXLAN device of the run before is there before
  its configuration, with no VNI. The plugin refuses that one, the one
  call which fails in a restart. The SIDs of the VNI are the next two,
  so the other PE is told new ones, and forwarding is back when BGP has
  said them. The old ones are in VPP until the resync ends. Question 13.
- **A restarted zebra-rs says an L3 VNI once or twice.** It says the VNI
  when it reads the VXLAN device and again when it replays what it holds
  to the engine, if it has read the device by then. The feature of
  Phase 4 asserted two `SetVni` in all and failed two runs of three on
  this host; it now asserts that the VNI is said again. The engine takes
  either.
- **Which router gives a segment a frame of a port of the other** is
  not what the contract says of `SetEsRole`, over VXLAN and SRv6.
  Question 12.
- **Two PEs with leaves and roots over VXLAN do not keep their leaves
  apart** for the flooded frames: zebra-rs marks only a PE with leaves
  alone. The feature asserts that as it is. Over MPLS and SRv6 they do.
- **A frame which a PE floods because it does not know the address yet
  can reach the device twice:** from the PE of the segment which knows
  the address, and from the designated forwarder, which floods. It ends
  when the address is advertised. Seen as duplicates of the first ping.
- **Where a frame over SRv6 is from is in the part of the buffer which
  VPP keeps for features and nothing uses** (`vnet_buffer2`, `unused`).
  A later VPP which uses it will say so at build time or not at all.
- **A relay costs a pass through one more node** for each frame which is
  flooded to it or is for an address behind it. Not measured.
- BDD, eight features against the debug build of the private VPP, each
  with zebra-rs on every PE: `@vpp_evpn_mh_vxlan`, three PEs, 7 scenarios
  and 177 steps; `@vpp_evpn_mh_mpls`, 6 and 156; `@vpp_evpn_mh_srv6`, 6
  and 148: what the device sends does not come back, one copy of what is
  flooded, a flow to it by one of the two PEs, the other PE taking over,
  and over VXLAN single-active. `@vpp_evpn_etree_vxlan`, two PEs, 10 and
  167; `@vpp_evpn_etree_mpls`, 7 and 143; `@vpp_evpn_etree_srv6`, 6 and
  121: leaves and roots on both PEs, counted in the hosts.
  `@vpp_evpn_srv6`, 6 and 118: bridging over SRv6, an address forgotten
  and learned, a restart. `@vpp_vpws_srv6`, 6 and 122: a port and VLAN
  30 of it as two wires, an end withdrawn and back, a restart.
  All eighteen `@vpp` features are 119 scenarios and 2,469 steps. In one
  run of them all seventeen passed and `@vpp_evpn_vxlan_irb` failed, on
  the count of the next point.

Not done, or known and left:

- **A segment whose PEs are on different engines** was not run
  (question 12).
- **Single-active redundancy over MPLS and SRv6**, and a segment
  together with E-Tree, were run in the plugin's test alone, or not at
  all.
- **VPWS with a segment** (`bgp_evpn_vpws_multihoming` on the eBPF
  engine) was not run.
- **The size of a frame over SRv6** is not looked at (question 14).
- **End.DT2U and End.DT2M are told apart by nothing:** a frame to the
  End.DT2U SID whose address the bridge domain does not know is flooded
  to the ports.
- **An argument of a SID is at most 32 bits**, and is read where the
  locator and the function end.
- **A flow label beneath the label of an instance** is not read.
- **A nexthop to reach a remote by** (`AddFdbRemote` with one) is
  refused, as before.
- **No measurement:** neither the rate through a relay nor the time to
  move the addresses of a segment.
- The plugin's test has 33 cases, eight of them new: the segments, their
  routers and their labels, the leaves, the bridge domain over SRv6, and
  a resync of each. It has no port and forwards no packet.

### 9.9 What Phase 6 built and found: the remainder

Built on 2026-12-08 and 2026-12-09, a part at a time: fast reroute, the
rest of the SRv6 endpoints, End.Replicate, End.M, GTP-U and BFD. Each part
has its own account below. The contract did not change in any of them.

#### Fast reroute

In the plugin some 350 lines of `l3.c`; in VPP nothing outside the
plugin; in zebra-rs two changes to where a router gets the label of its
own node SID, and two features. The contract did not change.

**What zebra-rs sends**

Read off a ring of four VPP routers with `fast-reroute: ti-lfa` under
IS-IS, once with SR-MPLS and once with SRv6:

- **A repair is a nexthop, and the nexthop of the route names it.**
  `SetNexthop` for the repair first: the neighbour the repair leaves by,
  with the labels of the repair, or with its segments and `encap_mode` 2
  (H.Insert). Then `SetNexthop` for the primary with `backup_id`, and the
  routes with that id. A primary with labels of its own keeps them; the
  repair has the whole stack.
- **Only a primary with a gateway has a backup.** A route through
  segments has none.
- **The labels are sent without one.** `AddIlm` is teed with the first
  nexthop and no backup: a packet which is label-switched through this
  router is not protected by what the tee sends.
- **TI-LFA of zebra-rs protects against the node, not the link.** A
  route whose next router is where it ends has no repair, and a ring of
  equal metrics has none either: the lab has one link of metric 100.
- **A repair ends on node SIDs**, also when the node is the neighbour
  the repair leaves by: its SID is in the stack, and the neighbour has to
  hold its own label.

**The plugin**

- **VPP has the two as paths of two preferences, and not in the route.**
  Of the paths of an entry those of the best preference which are
  resolved forward, and a path to a neighbour on an interface which is
  down is not resolved. That is a backup as §5.2 expected. Two paths of
  one entry are told apart by neighbour and interface, though, not by
  preference, and their labels hang on that: the primary and a repair by
  the same neighbour would share a label stack. And a switch in each
  route is a switch for each route.
- **So a nexthop with a backup has an entry of its own**, `fd00::<id>`
  in one of two IPv6 tables of the plugin, with the path of the nexthop
  at preference 0 and the path of the backup at 1; a route through the
  nexthop has one path, through that address. VPP changes the one entry
  when the interface goes down and every route follows: this is the
  "synthetic per-nexthop prefix" of §5.2, and it does what was inferred
  there.
- **A repair of segments is a path too.** A nexthop with segments is an
  SR policy with an address (§9.6), and the backup path goes through
  that address. §5.2 said that an SRv6 repair cannot be a backup at all;
  it can, because the route to a policy is already a recursive path.
- **The entry is made when the first route of a family names the
  nexthop**, and is made anew when the nexthop or its backup is set
  again. A nexthop without an interface, or whose backup is not there,
  is used without one, and the plugin counts those routes.
- **A label with such a nexthop** gets the path of the backup next to
  its own, at preference 1: a label has one nexthop. zebra-rs does not
  send that today.

**zebra-rs**

- **A router whose loopback is not a loopback of Linux had no label for
  its own node SID.** IS-IS made that label for an address on an
  interface with the loopback flag. The `loop0` of VPP is a tap in
  Linux. A host prefix on any interface now gets it (`isis/rib.rs`), and
  the RIB takes a nexthop which is an address of the link it names as
  this router (`rib/route.rs`). Without it the repairs of the neighbours
  were dropped by the router they were sent to.

**What it found**

- **VPP takes the repair by itself.** The feature kills zebra-rs on both
  ends, stops the VPP in the middle of the short way, and the hosts
  reach each other the long way round, with `[16003][15001][16004]` on
  the packets over MPLS and an inserted routing header over SRv6. No
  time was measured: the lab has no traffic to lose.
- **A memif which is set down does not take its peer down.** The peer
  sees the link go when the VPP at the other end stops. The features
  stop it.
- **A host of Linux drops a packet with a routing header**, also one
  with no segment left, unless `seg6_enabled` is set. A repair which is
  inserted and ends in an End.X SID reaches the host with the header.
  The feature sets the sysctl. With the flavor PSP on the locators the
  last SID of the repair would take the header off; that was not run.
- BDD: `@vpp_tilfa_mpls`, 6 scenarios and 137 steps, and
  `@vpp_tilfa_srv6`, 6 and 131.

Not done, or known and left:

- **Labels which are switched have no backup** from zebra-rs (above).
- **A nexthop which is set again as one which can have no entry** keeps
  the routes which are there on the old entry's address until they are
  sent again.
- **One more object of the FIB** on the way of each packet through a
  nexthop with a backup. Not measured.
- **How long the switch takes**, and that it does not depend on the
  number of routes, was read from the FIB and not measured.

#### SRv6 endpoints: USP, USD, a uN with a table, REPLACE-C-SID

In the plugin a behaviour and a node, some 700 lines of `srv6.c` and
`srv6_node.c`; nothing in VPP outside it, nothing in zebra-rs but a
feature. The contract did not change.

**What zebra-rs sends**

Read off a line of four VPP routers whose locators have `flavor` and,
two of them, `behavior: replace`:

- **The flavors are on the End SID and on the uN**, `AddLocalSid` with
  `flavors`. The End.X and uA SIDs of the same locator have PSP alone.
- **A locator with a VRF** makes its uN a uN with `vrf_table_id`.
- **REPLACE-C-SID:** End.Replace for the locator and End.X.Replace for
  each neighbour, as prefixes of block, node and function, with
  `lb_bits`, `ln_bits`, `fun_bits` and `arg_bits`.

**The plugin**

- **VPP drops a packet which comes to an End or a uN with no segment
  left.** That is what USP and USD are about, so those SIDs cannot be
  VPP's. They are SIDs of a behaviour of the plugin, registered with
  VPP's SRv6 as End.DT46 is (§9.6), whose node does End, End.T and uN
  and, with no segment left, takes the packet out and looks it up (USD)
  or hands it to this router, without the routing header with USP.
- **A uN with a table** is the same node: the segment behind the last
  micro-SID is looked up in the table.
- **REPLACE-C-SID** as well, after RFC 9800 and after what the eBPF
  engine does: the next C-SID out of the container, the next container,
  or a whole address behind a container which ended early; PSP where the
  last C-SID of the last container is written; End.X by an adjacency.
- **A SID stays one of VPP's own wherever VPP does all that is asked.**
  The counters of `show sr localsids` are kept for both kinds.
- **USP and USD at a SID with an adjacency are refused.** The eBPF
  engine leaves them out there; zebra-rs does not send them.

**What it found**

- **A host of Linux is enough to send the packets.** A route with `encap
  seg6` names the segments, and a container of C-SIDs is one of them,
  written as an address; `encap.red` leaves the first segment out of the
  routing header, which is what a container needs. So the feature sends
  pings through an End SID with USD, a uN with USD, and from C-SID to
  C-SID over two routers, one of them by its End.X SID.
- **The first packet from a tap is traced without the nodes between the
  tap and the SID.** The feature asserts on what the node of the plugin
  says.
- **The plugin's test sends packets now**, for this node: written byte
  for byte, sent by VPP's packet generator, and read from the trace.
- BDD: `@vpp_srv6_endpoint`, 6 scenarios and 150 steps.

Not done, or known and left:

- **USP and USD of End.X**, as above.
- **A packet for this router at a SID** goes to VPP's own stack, which
  answers an echo request; nothing sends it to Linux.
- **A C-SID is 16 or 32 bits**, the block ends at a byte, and the place
  in the container is the last two or three bits of the address.
- **No measurement.**

#### End.Replicate and replication segments

In the plugin a node, `cradle-srv6-replicate`, in `srv6.c` and
`srv6_node.c`; nothing in VPP outside it; in zebra-rs a
feature. The contract did not change.

**What zebra-rs sends**

From `segment-routing replication-segment` (RFC 9524): `AddLocalSid` with
End.Replicate for the SID, and `SetReplSeg` with the hop limit threshold
and the branches, each a SID and the nexthop of the configuration, 0
without one. Every branch is remote (`local` false); a branch of this
router is a follow-up of zebra-rs.

**The plugin**

- **The SID is a behaviour of the plugin**, as End.DT46 is (§9.6), and
  the segment is kept by its SID apart from it: either can come first,
  and a packet to a SID without a segment is dropped.
- **A copy is the packet with the SID of the branch as its destination**,
  and nothing else changed, the routing header neither. It goes to the
  nexthop of the branch, which has to be an IPv6 neighbour on an
  interface and nothing more, or is looked up in the default table: a
  branch of this router, the SID of a bridge domain, is found that way.
- **The hop limit is taken down once**, as the copies leave. A packet
  under the threshold, or whose hop limit would not last, is not copied.
  A copy which comes back to a segment here is copied again, four passes
  at most, so that segments which name each other end.

**What it found**

- **A ping to the SID is answered twice.** h1 sends it with `encap seg6`
  to the SID of r1, whose branches are uN SIDs of r2 and r3; the hop
  behind r3 is in the packet, so both copies reach h2, and h1 sees
  `DUP!`. A threshold of 65 stops it, and the trace says why.
- **`ping -c 1` cannot show it**: ping stops at the first answer.
- BDD: `@vpp_srv6_replicate`, 6 scenarios and 94 steps.

Not done, or known and left:

- **A branch of this router from zebra-rs**, above. The plugin takes one.
- **The cost of a copy** was not measured.

#### End.M and egress protection

In the plugin End.M in the node of the endpoints above, and a node for
the mirror routes, `cradle-srv6-mirror`, in `srv6.c` and `srv6_node.c`;
nothing in VPP outside it; in zebra-rs a feature. The
contract did not change.

**What zebra-rs sends**

From `egress-protection protect` of IS-IS with `via-vrf` and `dataplane
srv6` (RFC 9563): `AddLocalSid` with End.M for the mirror SID, whose
`vrf_table_id` is a context, `0x4D000000`, and `AddMirrorRoute` for the
locator of the router which is protected, in that context, with End.DT46
and the table of the VRF. The mirror SID has to be in the protector's own
locator. No BGP is needed.

**The plugin**

- **A context is a table of the plugin**, one which no interface is in,
  made with the first SID or route which names it and removed with the
  last. The context is a number of the client, not a table of VPP.
- **End.M takes the packet out**, which is still one to a SID of the
  router which is gone, and looks it up in that table. What it finds is
  a mirror route, an object of the FIB which hands the packet to the node
  of the mirror routes; anything else finds nothing and is dropped.
- **The mirror route does what the router which is gone did**: it takes
  out the packet of the VRF, End.DT4, End.DT6 or End.DT46, and looks it
  up in the VRF here.

**What it found**

- **The table of a context cannot be found by `show ip6 fib table`**: it
  has no id of VPP. `show ip6 fib summary` names it.
- **h1 sends the packet the router before would**: a packet to the
  mirror SID with a packet to a SID of the protected locator in it, as a
  nested `encap seg6`, reaches the host in the VRF of the protector. A
  packet to a SID which is not protected goes to `ip6-drop`, and so does
  everything once the protection is deleted.
- BDD: `@vpp_srv6_mirror`, 5 scenarios and 75 steps.

Not done, or known and left:

- **The router before does not switch to the protector by itself here**:
  zebra-rs's side of that, the repair path to the mirror SID, was not
  run; the feature sends what it would.

#### GTP-U

In the plugin `gtp.c` and `gtp_node.c`, some 1,400 lines, two nodes
which put a packet in a tunnel and take one out; nothing in VPP outside
it, and VPP's gtpu plugin is not used; in zebra-rs a feature and a test
script. The contract did not change.

**What zebra-rs sends**

From a BGP VRF with `afi-safi mup dataplane gtp`, the Session-Transformed
routes of a session which `pfcp-inject` sets up on its controller:

- **Type 1, the downlink**: `SetNexthop` with `gtp_dst` the gNB,
  `gtp_src` the address the session names and `gtp_teid` the TEID of
  the gNB, the gateway and interface the gNB is resolved to, and the
  route of the UE in the VRF through it.
- **Type 2, the uplink**: `AddGtpPdr` with the N3 address and TEID of
  this UPF, the table to look the packets up in, and `match_vrf`, the
  table of the ports they come in at.

**The plugin**

- **§5.2 was right that VPP's GTP-U does not fit**: a tunnel of VPP is
  an interface with both ends and one TEID, and the contract has two
  pieces that know nothing of each other. Both are nodes of the plugin.
- **A nexthop with a tunnel is reached as one with segments is** (§9.6),
  through its address in two tables of the plugin, by an object of the
  FIB which puts on the outer header, UDP 2152 and GTP-U. Then to the
  gateway of the nexthop, or the other end is looked up.
- **A PDR is keyed as the contract says**, on the local destination, the
  TEID and the table of the port. The plugin takes UDP 2152 while it has
  one; what is for no PDR, an echo request and an end marker go on to
  Linux as before. That puts the PDR's address on an interface of VPP:
  VPP gives UDP only what is for itself.

**What it found**

- **zebra-rs's controller needs an IPv6 address** (`controller-address`
  is IPv6) on an interface; the feature puts one on a loopback of VPP.
- **A host with no GTP-U is enough for the gNB**: a script of the
  feature sends a ping of the UE in a G-PDU and reads what comes back.
  The ping goes up, out of the tunnel, to d1 in VRF mobile, and the
  answer comes down in the tunnel of the UE, TEID and all. A TEID which
  nobody set goes to Linux and gets nothing.
- BDD: `@vpp_gtp`, 4 scenarios and 46 steps.

Not done, or known and left:

- **Only the session of one UE, one gNB and IPv4** were run by zebra-rs;
  the plugin's test and runs by hand covered IPv6 outside and inside and
  an extension header.
- **The QoS flow, sequence numbers and end markers** are not sent; a
  G-PDU with them is taken.

#### BFD

In the plugin `bfd.c` and `bfd_node.c`, some 1,300 lines, a process
which sends the Echo packets and three nodes; nothing in VPP outside it,
and VPP's BFD is not used; in zebra-rs a step of the harness and a
feature. The contract did not change.

**What zebra-rs sends**

From IS-IS with `bfd { enabled, echo-mode both, detect-offload true }`,
by a driver of its own, `bfd/reflector.rs`: `WatchBfd` first, then for
each session which is up `ArmBfdEcho` with the discriminator, both
addresses, the interval and multiplier and the interface, and
`ArmBfdDetect` with the detection time of the control packets. When an
event comes it takes the session down, disarms it, and arms again when
it is up.

**The plugin**

- **§5.3 called this a mismatch; it is not one in-process.** The plugin
  sends the Echo packets from a process of the main thread and takes
  those which come back with a feature of `ip4-unicast` and
  `ip6-unicast` on the interface, before VPP drops a packet from its own
  address. It watches the control packets on UDP 3784 and lets them go
  on to Linux, where zebra-rs takes them. Neither needs a session of
  VPP, and port 3785 is not taken: the Echo of the other end is
  forwarded as any packet.
- **The calls decide nothing about the client**: zebra-rs makes them
  from its BFD driver, on a connection of its own. The sessions of
  another client go when a new one takes the plugin over.
- **A watch begins with the sessions which are down**, not those which
  have come back since.

**What it found**

- **zebra-rs did not arm anything at first**, for three reasons:
  - Its BFD driver dialled `$ZEBRA_CRADLE_BFD_ENDPOINT`, or
    `unix:cradle/grpc`, and not `system cradle grpc-endpoint`. The
    feature started zebra-rs with the variable, by a step of its own;
    the driver follows the leaf now (question 15), and the feature
    starts zebra-rs as any other.
  - It takes the engine to be there when `WatchBfd` returns, that is
    when the headers of the reply come. The plugin sent none until the
    first event; it sends them at once now, for `WatchFdb` as well.
  - A new watch was kept until there was something to say; it is
    answered at once.
- **A classifier of VPP plays the link which loses packets**: an input
  ACL which drops UDP 3785 at r2 stops the Echo, r1's session goes
  down and comes back up when the ACL goes; one which drops 3784 at r1
  does the same for the control packets.
- **zebra-rs shows `Detection runs in: kernel/XDP`** for VPP as well.
- BDD: `@vpp_bfd`, 5 scenarios and 70 steps.

Not done, or known and left:

- **The interval is a millisecond at the least**, and the process runs
  on the main thread among the calls: the 50 ms of the feature was
  kept, nothing faster was measured.
- **IPv6** was not run by zebra-rs: the feature's IS-IS is IPv4. The
  plugin's test covers the control packets of both families; IPv6 Echo
  was not run end to end.
- **`system cradle grpc-endpoint` is not read by the BFD driver**
  (question 15).

---

## 10. Risks

- **grpc++ inside the forwarding process.** Crashes, exit-time destructor
  races and thread interactions are the main unknown. Mitigation: the rules
  of §4.2, Phase 1 as a dedicated gate, and the exit described in §4.3.
- **Heap contention.** gRPC and protobuf allocate from VPP's locked main heap
  by default. Mitigation: measure in Phase 1; the interception can be turned
  off.
- **Main-thread time.** A long replay must not delay punted control traffic
  or timers. Mitigation: slicing, measured in Phase 2 (§9.3): it holds,
  except while VPP grows a pool of the FIB, which stops the main thread
  and the workers for up to 28 ms during the first load of a full table.
- **Memory that runs out aborts VPP.** The statistics segment did at
  580,000 routes with its default size (§9.3); the main heap would too.
  Both have to be sized for the table in `startup.conf`, and nothing warns
  beforehand.
- **Internal API churn on master.** The plugin calls internal functions with
  no stability promise, and master changes them without notice. Mitigation:
  D8 — pin a commit per release, rebase on a schedule, build against master
  in CI — and keep the list of functions called small and explicit.
- **Dependencies and packaging.** grpc++ 1.51 from the distro today; other
  distributions differ, and the private VPP packages gain these runtime
  dependencies. A vendored gRPC built against BoringSSL would clash with
  VPP's OpenSSL.
- **Socket permissions.** The socket programs the FIB. D9 puts it on a path
  with mode 0660 and VPP's group, but grpc++ creates the file, so the mode
  depends on the plugin's create-then-rename step (D9). Phase 1 tests it.
- **linux-cp is marked experimental** and its startup options do not work
  with the YAML config. Mitigation: create pairs from the plugin; Phase 0
  exists to find problems early. `no-route-sync` (D4) is such a startup
  option, as the plugin's own stanza is: VPP has to be started from a
  `startup.conf`.
- **The private change to linux-nl** has to follow VPP master. It is in one
  file and leaves the body of the synchronization macro alone, to keep
  that cheap.
- **FIB source priorities.** SR steering and `lcp-rt` share priority 0x10;
  which wins on the same prefix is untested. Mitigation: D4 — with
  `no-route-sync` linux-nl installs no route. As built there is no
  steering entry either (§9.6): the SR source has the binding addresses
  of the policies alone.
- **The synchronous tee** makes full-table convergence slow until Phase 2b.
- **Tunnel-interface scale** for large EVPN fabrics is unmeasured.
- **Licensing.** Carried privately (D7), so upstream licensing does not
  arise. VPP is Apache-2.0 and `cradle.proto` comes from an
  AGPL-3.0-or-later repository; if VPP binaries that include the plugin are
  ever distributed to others, the licence of the plugin and its vendored
  proto governs that distribution. A point to confirm at that time, not
  legal advice.
- **BDD weight.** One VPP process per namespace is far heavier than attaching
  eBPF to a veth, and most existing features assert on eBPF counter names.
  Only the ping-based, zebra-driven subset ports directly.

---

## 11. Open questions

Settled on 2026-12-07 and recorded in §7: carried privately (D7), target
master (D8), path socket (D9). Settled on 2026-12-08: linux-nl stays, with
its route mirroring off (D4, question 4 below). Settled on 2026-12-09:
questions 1, 2, 5, 6 and 7 (D10 – D14).

Still open:

1. **Which feature comes first** — a full Internet table, L3VPN, or EVPN?
   Settled 2026-12-09, D10: EVPN.
2. **Is VPP meant to sit beside the eBPF engine or replace it?** Settled
   2026-12-09, D11: beside it, with the contract shared.
3. **Is punt-based BFD with slow timers acceptable at first**, leaving
   delegated sessions for Phase 6? Overtaken: Echo and the detection
   time are in VPP (§9.9). A delegated session, VPP sending the control
   packets as well, would still need an RPC; nothing asks for one yet.
4. **linux-nl end state:** settled, D4. Kept, with a switch that turns its
   route mirroring off (§8.3, §9.2).
5. **Should an external engine imply `--claim-main-bgp`?** Settled
   2026-12-09, D12: no. The flag stays explicit.
6. **Is a VPP restart under a running zebra-rs a case to support?**
   Settled 2026-12-09, D13: no. VPP and zebra-rs restart together.
7. **How much of a hitless restart is wanted?** Settled 2026-12-09, D14:
   end to end, by graceful restart in BGP, OSPF and IS-IS with the
   neighbours helping. The leftover sweep and the end of the resync stay
   at 120 s for now, not on convergence (§8.2).
8. **When does cradle-rs take the three RPCs of Phase 2b?** Its copy of
   the proto is the original (§8.1). The eBPF engine can answer
   `GetCapabilities` without doing more; a resync there is its own piece
   of work.
9. **Is a SID with USP or USD refused, or made without the flavor?**
   Settled by doing them (§9.9): End, End.T and uN with either flavor are
   a behaviour of the plugin. USP and USD of a SID with an adjacency are
   refused, and zebra-rs does not send them.
10. **Where does the source of an SRv6 encapsulation come from?** zebra-rs
    sends the first local SID it installs (§9.6). A configured address,
    the loopback, would be the same in every run.
11. **Who says that a route has the implicit null label?** VPP sends a
    labelled packet only by a route with a label, and zebra-rs gives the
    route to a neighbour without one. The plugin takes every host route
    of the default table with a gateway and no label to have it (§9.7),
    which is a guess, and misses a PE behind a shorter prefix. The other
    way is a flag on the nexthop in the contract, set where the neighbour
    advertised the label.
12. **Which router gives a segment the frame a port of the other one
    sent?** Where the routers cannot name the segment of a frame, over
    VXLAN and over SRv6, the plugin has the router which is not the
    designated forwarder give its own ports' flooded frames to the
    segment itself (RFC 8365 §8.3.1, local bias), and the designated
    forwarder drop what a router of the segment sent over (§9.8). The
    contract says of `SetEsRole` that such a router withholds the
    flooded frames from the segment. Both ends of a segment have to do
    the same, so a segment with one PE on VPP and one on the eBPF
    engine has to be looked at before it is run.
13. **Should the SIDs of a service outlive zebra-rs?** A restarted
    zebra-rs takes other SIDs than before for a VNI and for a wire
    (§9.8). Forwarding comes back when BGP has said the new ones; the
    old ones are in the engine until the resync ends. Labels are given
    out anew in the same way, and came out the same in every run.
14. **Does a frame over SRv6 need its size looked at?** The plugin puts
    40 bytes in front of a frame and looks the packet up. A frame which
    then does not fit a link on the way is dropped by VPP as any IPv6
    packet which is too long is, and no host is told.
15. **Should the BFD driver of zebra-rs read `system cradle
    grpc-endpoint`?** Settled: it does. The cradle task publishes the
    endpoint at the end of each commit, and the driver dials it on a
    connection of its own and reconnects when it changes.
    `$ZEBRA_CRADLE_BFD_ENDPOINT`, when set, overrides it for BFD alone.
    `vpp_bfd` starts zebra-rs without the variable.
16. **Must the address of a PDR be one of VPP?** The plugin sees a G-PDU
    only when it is to an address of an interface of VPP, as VPP gives
    UDP nothing else (§9.9). A UPF whose N3 address is on a loopback of
    Linux alone would need the packets punted the other way.
17. **Should a branch of a replication segment be this router?** The
    plugin takes `local` branches; zebra-rs sends every branch as
    remote (§9.9).

---

## Appendix A — RPC mapping

Verdicts for stock VPP: **direct** (one call, same meaning), **compose**
(several calls or state held by the translation layer), **gap** (needs §5.3).

The middle column names binary-API messages because they are VPP's
documented vocabulary. Under Plan B the plugin calls the C functions behind
them.

| RPCs | VPP mapping | Stock VPP |
|---|---|---|
| `SetPort` (L3), `DelPort` | LCP pair lookup; `sw_interface_set_flags`, `sw_interface_set_table`, `sw_interface_add_del_address` | compose |
| `SetPort` (L2), `SetL2Domain` | `bridge_domain_add_del_v2`, `sw_interface_set_l2_bridge`; VLAN sub-interface plus tag rewrite; member list diffed | compose. **Built** (§9.7): the port as it is, no VLAN of it; the member list only keeps the bridge domain. |
| `SetNexthop`, `SetNexthopGroup` | No VPP object; held by the layer and inlined as path sets | compose |
| `AddRoute4/6`, `DelRoute4/6`, `AddRoute4Batch` | `ip_route_add_del_v2` under the layer's own FIB source | direct |
| `SetNeighbor4/6` | `ip_neighbor_add_del` | direct |
| `AddIlm`/`DelIlm`: swap, pop-to-IP, pop | `mpls_route_add_del` (EOS and non-EOS entries), `sw_interface_set_mpls_enable` | direct; one label for both families is a node of the plugin (§9.5). **Built.** |
| `AddIlm`: pop-to-L2 | `INTERFACE_RX` path into an interface of the bridge domain | compose. **Built** (§9.7): into a loopback, one for the labels of a bridge domain, and not into the tunnel of a PE. With an ESI label or the label of the leaves beneath it, into an interface for that label (§9.8). |
| `Nexthop.labels`, `mpls_pipe_ttl`, `Ilm.ttl_uniform` | `fib_path.label_stack` with `is_uniform` | direct. **Built** (§9.5). |
| `Nexthop.segs`, `encap_mode` | `sr_policy_add_v2` per nexthop; a route is a recursive path through the binding SID in a table of the plugin, not `sr_steering_add_del` per prefix | compose. **Built** (§9.6). |
| `Nexthop.backup_id` | Path preference; recursion through a synthetic nexthop prefix | compose. **Built** (§9.9), for repairs of labels and of segments alike. |
| `Nexthop.gtp_*`, `AddGtpPdr`/`DelGtpPdr` | `gtpu_add_del_tunnel_v2` per (peer, TEID) | compose, decap key differs. **Built** (§9.9) as nodes of the plugin, without the gtpu plugin, keyed as the contract says. |
| `Nexthop.vxlan_*`, `SetVni` (L3) | L3VNI bridge domain, BVI, tunnel, `l2fib_add_del`, static neighbour | compose. **Built** (§9.7). |
| `AddLocalSid`: End, End.X, End.T, DT4, DT6, DX2/4/6, uN, uA | `sr_localsid_add_del_v2` | direct. **Built** (§9.6); DX2 is not set by this call, it comes with `AddXconnect` (§9.8). |
| `AddLocalSid`: DT46 | A behaviour of the plugin, registered with VPP's SRv6 | **Built** (§9.6). |
| `AddLocalSid`: DT2U, DT2M | A behaviour of the plugin, registered with VPP's SRv6, with the argument of a leaf | gap in stock VPP. **Built** (§9.8). |
| `AddLocalSid`: End.Replicate, End.M, REPLACE-C-SID; USP/USD; a uN with a table | Behaviours of the plugin, registered with VPP's SRv6 | gap in stock VPP. **Built** (§9.9); USP/USD of End.X are not. |
| `SetSrv6EncapSource` | The source of each policy; a change makes the policies anew | compose. **Built** (§9.6). |
| `SetVni`, `SetVtepSource`, `AddFdbRemote` (VTEP), `AddReplSlot` (VTEP) | `vxlan_add_del_tunnel_v3` per (VTEP, VNI), bridged with a split-horizon group; `l2fib_add_del` | compose. **Built** (§9.7). |
| `AddFdbRemote`, `AddReplSlot` (PE + label) | `mpls_tunnel_add_del` (L2-only) per (PE, label), bridged | compose. **Built** (§9.7); differing unicast and BUM labels would be two tunnels, not run. |
| `AddFdbRemote`, `AddReplSlot` (SID) | An interface of the plugin in the bridge domain which puts the frame in an IPv6 packet to the SID | gap in stock VPP. **Built** (§9.8). |
| `AddFdbLocal`, `DelFdbRemote`, `FlushFdb` | `l2fib_add_del`, `l2fib_flush_int`, `l2fib_flush_bd` | direct. **Built** (§9.7). |
| `WatchFdb` | `want_l2_macs_events2` plus `l2_fib_table_dump`, or direct L2 FIB access in-process; served from the layer's own table | compose with caveats. **Built** (§9.7) by reading the L2 FIB in-process. |
| `SetEthernetSegment`, `SetEsRole`, `SetEsPeers`, ESI label | The port out of the flood list and an interface of the plugin in its place, which drops by where a frame is from; a single-active standby port is a blocked port of VPP | gap in stock VPP. **Built** (§9.8), over VXLAN, MPLS and SRv6. |
| `SetEsNhg` | An interface of the plugin in the L2 FIB with the tunnels of the routers as its members, one for a flow | gap in stock VPP. **Built** (§9.8), for the three alike: not as one MPLS tunnel with several paths. |
| `SetEtreeRole` | An output feature on the leaf port, and where its frames are from | **Built** (§9.8). Not a split-horizon group: a leaf port has to get what a root of another router sent, which comes in in the group of the tunnels. |
| `SetEtreeLeafLabel`, `SetEtreeLeafArg`, `SetEtreeRemote`, `SetEtreeRootOnly`, `FdbRemote.etree_leaf` | The interfaces of the plugin as gates of the slots and before an address of a leaf | gap in stock VPP. **Built** (§9.8). |
| `AddXconnect`, `DelXconnect` | `sw_interface_set_l2_xconnect` with a VXLAN or MPLS tunnel, or End.DX2 plus L2 steering | compose. **Built** (§9.7) for VXLAN and MPLS; a VLAN of a port is a sub-interface, and `dx2v_table` is not needed while each service has its own VNI or label. **Built** for SRv6 (§9.8): the port connected to an interface of the plugin which encapsulates, and End.DX2 as a behaviour of the plugin, not VPP's. |
| `SetReplSeg`, `DelReplSeg` | — (the "spray" policy replicates at the head end only) | gap. **Built** (§9.9): a node of the plugin which copies to the branches. |
| `AddMirrorRoute`, `DelMirrorRoute` | — | gap. **Built** (§9.9): a table of the plugin for each context, whose routes are objects of the plugin. |
| `ArmBfdEcho`, `ArmBfdDetect`, `WatchBfd` | — as specified; whole sessions via `bfd_udp_add` and `want_bfd_events` need a new RPC | mismatch. **Built as specified** (§9.9), in the plugin without VPP's BFD. |
| `GetStats`, `Dump`, `GetFibSummary` | Stats segment; `ip_route_v2_dump`, `mpls_route_dump`, `l2_fib_table_dump`, `sr_localsids_dump`; nexthops from the layer's own state | compose |
| Services, CNI, policy, L7, masquerade (16 RPCs) | Out of scope | `UNIMPLEMENTED` |

## Appendix B — external sources

- vpp-api-transport on docs.rs: https://docs.rs/crate/vpp-api-transport/latest
- ayourtch/vpp-api: https://github.com/ayourtch/vpp-api
- rshearman/vpp-plugin-rs: https://github.com/rshearman/vpp-plugin-rs
- vpp-plugin on docs.rs: https://docs.rs/crate/vpp-plugin/latest
- Rust VPP API bindings (LFX mentorship write-up): https://dev.to/felixfaisal/rust-vpp-api-bindings-lfx-mentorship-project-2g8p
- ligato/vpp-agent: https://github.com/ligato/vpp-agent

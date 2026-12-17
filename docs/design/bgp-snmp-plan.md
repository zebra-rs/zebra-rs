# SNMP monitoring for BGP

**Status — initial implementation, validation in progress.** The first release lets an operator discover IPv4
neighbors, detect a down or flapping session and inspect message counts
with an existing SNMP manager. It also supports opt-in SNMP traps for
session establishment and backward state transitions. It implements a
read-only subset of the
[BGP4-MIB in RFC 4273](https://www.rfc-editor.org/rfc/rfc4273.html).
The optional BGP4-V2-MIB-ZEBRA adds dual-stack polling, full-width ASNs
and traps. See the [configuration examples](../../book/src/ch-02-52-bgp-snmp.md#dual-stack-polling).

## Deployment

Run zebra-rs as an [AgentX subagent](https://www.rfc-editor.org/rfc/rfc2741.html)
of a local master such as Net-SNMP `snmpd`. The master handles SNMPv3
authentication, encryption, access control and the network listener.
Zebra-rs connects over a Unix socket and registers the BGP subtree
`1.3.6.1.2.1.15` and optional FRR and enterprise subtrees in the default
context and explicitly configured VRF contexts. Restrict socket access to the
master and authorized subagents. Document a read-only SNMPv3 view with
authentication and privacy enabled. Reject AgentX TestSet with
`notWritable` even if the master allows writes.

The socket leaf in `zebra-rs/yang/zebra-bgp-snmp.yang` enables polling.
Set it to the master's absolute socket path and commit. Remove that
leaf and commit to stop the subagent. Traps require separate switches
as described in section 3.

```text
set router bgp snmp agentx socket /var/agentx/master
```

Use `show bgp snmp` to check registration after committing.
With no configuration, start no worker or sampling timer. On enable, open
an AgentX session and register after the first snapshot. On socket change,
disable or BGP shutdown, cancel retries, unregister and close the session
with a bounded timeout. A missing master or conflicting registration must
leave routing operational. Report the socket, registration state, last
error, snapshot age and exported peer count in `show bgp snmp`. Retry
with capped exponential backoff and jitter. Connection errors appear in
status so an absent master does not flood the log.

## Commercial implementations and interoperability

This comparison uses vendor documentation. Confirm the exact platform
and release with a walk and a trap capture before migrating a monitoring
system. Polling support alone does not identify the trap format.

| Platform | Documented behavior |
| --- | --- |
| Cisco IOS XR, ASR 9000 | The [MIB guide, tables 3-8 and 3-9](https://www.cisco.com/c/dam/en/us/td/docs/routers/asr9000/mib/guide/asr9k-mibs.pdf#page=62) lists RFC 1657 peer polling, with gaps including administrative status, retry interval and configured hold and keepalive timers. The [command reference](https://www.cisco.com/c/en/us/td/docs/iosxr/asr9000/general-administration/command/b-general-administration-command-ios-xr-asr9000/m_yr_snmp.html#wp3308653506) documents `snmp-server traps bgp updown` for transitions into and out of Established. |
| Cisco IOS XR, Cisco 8000 | The [SNMP command reference](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/system-management/b-system-management/m-snmp-server-commands.html) documents `snmp-server traps bgp` from release 7.0.12, disabled by default. It specifies the legacy .15.7 branch with last error and state as payload. |
| Juniper Junos OS | The [standards reference](https://www.juniper.net/documentation/us/en/software/junos/standards/topics/concept/network-management.html) limits its RFC 4273 entry to three enterprise prefix counters (received, accepted and rejected). Verify standard peer columns separately. The [SNMPv2 trap table](https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/snmp-traps-supported-by-junos-os.html) lists .15.7.1 and .15.7.2. [Forwarding requires configuration](https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/snmp-traps.html). |
| Junos OS event selection and IPv6 | [BGP snmp-options](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/snmp-options-edit-protocols-bgp.html) defaults to all downward transitions and offers `backward-traps-only-from-established`. Juniper documents [separate enterprise IPv6 traps](https://apps.juniper.net/feature-explorer/feature/2658) from Junos 10.0. |

For mixed networks, support one selectable trap format per BGP instance
and an independent filter for backward transitions. Keep the standard
polling tree unchanged. Vendor enterprise OIDs remain outside the plan.

### IPv6 and four-octet ASNs

[RFC 4273](https://www.rfc-editor.org/rfc/rfc4273.html#section-4) indexes
peers by IPv4 address and caps both AS objects at 65535. The IETF
[BGP4-V2-MIB draft](https://datatracker.ietf.org/doc/draft-ietf-idr-bgp4-mibv2/)
expired. Cisco and Juniper define separate enterprise tables. Both use
`InetAutonomousSystemNumber` for local and remote ASNs, an `Unsigned32`
defined in [RFC 4001](https://www.rfc-editor.org/rfc/rfc4001.html).

| Vendor | Peer identity in the MIB | Documented notifications |
| --- | --- | --- |
| Cisco | [CISCO-BGP4-MIB](https://github.com/cisco/cisco-mibs/blob/main/v2/CISCO-BGP4-MIB.my) indexes `cbgpPeer2Table` by address type and remote address. `cbgpPeer3Table` adds a leading VRF ID. | [IOS XR on ASR 9000](https://www.cisco.com/c/en/us/td/docs/iosxr/asr9000/general-administration/command/b-general-administration-command-ios-xr-asr9000/m_yr_snmp.html) documents `snmp-server traps cbgp2 updown` for IPv4 and IPv6 sessions. |
| Juniper | [BGP4-V2-MIB-JUNIPER](https://github.com/librenms/librenms/blob/master/mibs/juniper/junos/BGP4-V2-MIB-JUNIPER) indexes `jnxBgpM2PeerTable` by routing instance and both typed endpoint addresses. | [Junos 10.0](https://apps.juniper.net/feature-explorer/feature/2658) introduced `jnxBgpM2Established` and `jnxBgpM2BackwardTransition` for IPv6 peers. |

The MIBs describe the schema. Check table availability on the target
release independently of trap support. For Junos walk comparisons, check
[`emit-inet-address-length-in-oid`](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/snmp-options-edit-protocols-bgp.html)
before comparing numeric instance suffixes.

### FRRouting interoperability

[IANA lists FRRouting under PEN 50145](https://www.iana.org/assignments/enterprise-numbers/?page=502).
FRR's [BGP4V2-MIB header](https://github.com/FRRouting/frr/blob/2b58bf5a13e0a75eaba4a8f186e4efc374dc3e2c/bgpd/bgp_snmp_bgp4v2.h#L13)
and [AgentX implementation](https://github.com/FRRouting/frr/blob/2b58bf5a13e0a75eaba4a8f186e4efc374dc3e2c/bgpd/bgp_snmp_bgp4v2.c#L966)
use the experimental subtree `1.3.6.1.3.5.1` for polling and traps.
The [FRR walk fixtures](https://github.com/FRRouting/frr/blob/2b58bf5a13e0a75eaba4a8f186e4efc374dc3e2c/tests/topotests/bgp_snmp_bgp4v2mib/test_bgp_snmp_bgp4v2mib.py#L165)
show the address encoding on the wire.

| Property | FRR peer profile | ZEBRA enterprise extension |
| --- | --- | --- |
| Enable | `bgp4v2 true` | `enterprise-number <PEN>` |
| Peer index | 1, type, address octets | Type, length, address octets |
| State and remote ASN columns | 13 and 10 | 3 and 6 |
| Address scope | Address-keyed peers | Also resolved link-local interface peers |
| Peer families | Separate enterprise table required | `bgpM2PeerAfTable` |
| Trap selection | `format bgp4v2` | `format bgp-m2` |

The profiles register independently. Both use AgentX contexts to separate
VRFs. The FRR index uses instance 1 within each context. Its instance
column returns the default VRF value 0. FRR-compatible notifications use
state and both ports, plus the received notification code, subcode and
shutdown text on a backward transition. The peer profile omits raw error
data, error timestamps and NLRI tables. See the
[operator manual](../../book/src/ch-02-52-bgp-snmp.md#frr-peer-profile).

#### Collector validation

- Checked all 11 columns used for discovery and local-AS fallback by
  [LibreNMS's VyOS driver](https://github.com/librenms/librenms/blob/31873231aaf39964e3cf8e42d4a32b25726e9ea9/LibreNMS/OS/Vyos.php)
  against its BGP4V2-MIB. Ran the [address parser](https://github.com/librenms/librenms/blob/31873231aaf39964e3cf8e42d4a32b25726e9ea9/LibreNMS/Util/Bgp.php)
  on IPv4 and IPv6 walk results. Device identification and automatic
  driver selection in a full LibreNMS installation remain untested.
- Zabbix server 7.0.32 polled a private Net-SNMP master over SNMPv3
  authPriv. Its history contained IPv4 state 6, IPv6 remote ASN
  4200000001 and both columns from a combined walk. This used explicit
  SNMP items.
- To repeat the column checks, place LibreNMS's
  [VyOS BGP4V2-MIB](https://github.com/librenms/librenms/blob/31873231aaf39964e3cf8e42d4a32b25726e9ea9/mibs/vyos/BGP4V2-MIB),
  BGP4V2-TC-MIB and their standard imports in one directory. Run the
  following from the repository root.

```sh
MIBDIRS=/path/to/mibs TEST_FRR_NMS="$PWD/tests/bgp-snmp/frr-nms.sh" \
  bash tests/bgp-snmp/net-snmp.sh
```

## Object contract

All suffixes below are relative to `1.3.6.1.2.1.15`. A peer instance ends
in the four octets of its remote IPv4 address. For example, the state of
192.0.2.9 is `1.3.6.1.2.1.15.3.1.2.192.0.2.9`.

| Suffix | Object | Value and source |
| --- | --- | --- |
| .1.0 | bgpVersion | OCTET STRING containing 0x10 for BGP-4 |
| .2.0 | bgpLocalAs | Integer32 from the global Bgp.asn |
| .4.0 | bgpIdentifier | IpAddress from the effective Bgp.router_id |
| .3.1.1 | bgpPeerIdentifier | Peer.remote_id in OpenConfirm or Established, otherwise 0.0.0.0 |
| .3.1.2 | bgpPeerState | Map Idle, Connect, Active, OpenSent, OpenConfirm and Established explicitly to 1 through 6 |
| .3.1.3 | bgpPeerAdminStatus | Effective administrative shutdown gives stop(1), otherwise start(2). Read-only |
| .3.1.4 | bgpPeerNegotiatedVersion | OPEN version in OpenConfirm or Established, otherwise zero |
| .3.1.5–6 | bgpPeerLocalAddr, bgpPeerLocalPort | Local TCP endpoint, zeroed when disconnected |
| .3.1.7 | bgpPeerRemoteAddr | IpAddress matching the index |
| .3.1.8 | bgpPeerRemotePort | Remote TCP port, zero when disconnected |
| .3.1.9 | bgpPeerRemoteAs | Two-octet AS field received in the OPEN. Omit until known |
| .3.1.10–13 | bgpPeerInUpdates, OutUpdates, InTotalMessages, OutTotalMessages | Counter32 values per connection, in that order |
| .3.1.14 | bgpPeerLastError | Two octets for error code and subcode, initially zero |
| .3.1.15 | bgpPeerFsmEstablishedTransitions | Counter32 of entries into Established over the peer's lifetime |
| .3.1.16 | bgpPeerFsmEstablishedTime | Gauge32 seconds since entering or leaving Established, zero before first establishment |
| .3.1.17 | bgpPeerConnectRetryInterval | Effective connect retry interval |
| .3.1.18–19 | bgpPeerHoldTime, bgpPeerKeepAlive | Negotiated seconds, zero until the OPEN exchange |
| .3.1.20–21 | bgpPeerHoldTimeConfigured, bgpPeerKeepAliveConfigured | Local hold time and one third of that time |
| .3.1.22 | bgpPeerMinASOriginationInterval | Configured positive originate interval, absent when unset or zero |
| .3.1.23 | bgpPeerMinRouteAdvertisementInterval | Neighbor override or global iBGP/eBGP value, absent for zero |
| .3.1.24 | bgpPeerInUpdateElapsedTime | Gauge32 seconds from the last incoming UPDATE, initially zero |

Include static IPv4 peers even when idle or shut down. Include a dynamic
peer while its entry exists in the instance's `PeerMap`. Exclude
listen ranges, interface keys and IPv6 transports. Separate SNMP
contexts distinguish overlapping addresses. An IPv4 session carrying
multiple address families still has one row.

RFC 4273 limits both AS objects to 0–65535. For a larger local ASN,
return `noSuchInstance` for .2.0 and keep the rest of the subtree usable.
Preserve the remote OPEN field, including AS_TRANS when received, separately
from the resolved four-octet ASN. Document this limitation for pollers.
Never truncate an ASN.

### VRF polling

`router bgp snmp agentx vrf <name>` opts a VRF into polling in a
context of the same name. Each VRF task owns its own sample channel
and AgentX session. Registration and unregistration carry the context.
A missing or mismatched context on a read yields `unsupportedContext`.
Default-instance traps stay separate. Configure exact context access
on the master as shown in the [manual](../../book/src/ch-02-52-bgp-snmp.md#poll-a-vrf).

## Implementation and validation

The BGP task copies default-instance IPv4 peer rows on its existing
one-second maintenance tick. The TCP reader counts framed messages and
the writer counts successful writes, independently of CLI counter clears.
These per-connection counters and transition history run even while the
subagent is disabled so enabling monitoring preserves existing history.

The worker in `zebra-rs/src/agentx/` builds an ordered index lazily, once
per requested snapshot. It accepts both AgentX byte orders and uses
binary octets throughout. The evaluated `agentx` 0.1.1 crate models octet
strings as UTF-8 strings, which cannot represent every peer address.
The worker limits frames to 64 KiB and requests to 1,024 ranges.
It allows one outstanding notification and 256 queued events per session.

Run `cargo test -p zebra-rs` for the daemon tests. Run
[`tests/bgp-snmp/net-snmp.sh`](../../tests/bgp-snmp/net-snmp.sh) from the
repository root with Net-SNMP clients, `snmpd`, `snmptrapd`, Python 3 and
OpenSSL on PATH. It uses temporary credentials, a private AgentX socket
and loopback UDP ports. The fixture uses synthetic peer state and real
SNMPv3 authPriv polling and trap delivery.

Run `make -C bdd PROFILE=debug bgp_snmp` for the
[live feature](../../bdd/tests/features/bgp_snmp.feature). It uses two
network namespaces and the worktree's staged binaries. The test checks
TCP endpoints and timers against the CLI, message counts, both trap
formats, a master restart while BGP stays up, administrative shutdown,
reconnection, peer deletion and removal of the subagent. The default
instance initiates the session. VRF blue has a second, idle peer with
the same address. The test compares their transition counts before
and after the master restart and removes just the VRF registration.
The full BDD suite includes this feature when its Net-SNMP tools are
available.

In an earlier topology, the default peer accepted inbound connections.
With the same remote address configured in blue, the connection reached
the VRF peer and the default peer stayed in Active. The test now uses
an outbound connection from the default table. Inbound dispatch for
overlapping addresses remains a separate BGP investigation.

Run `tests/bgp-snmp/net-snmp.sh --scale` for a separate diagnostic.
With 4,096 synthetic peers in an unoptimized build on this arm64 host,
two runs took 1.9–2.1 ms to sample and 147–152 ms to index 98,307
objects. The first local SNMPv3 bulk walk of the state column took
310–474 ms and subsequent walks took 159–161 ms. These measurements
include the client and master on the same host. Production convergence, CPU and
memory under sustained polling still need measurement.

### 1. Build and test the BGP data model

- Add a transport-independent snapshot in `zebra-rs/src/bgp/snmp/`.
  Read `Bgp.asn`, `router_id` and `peers` in `bgp/inst.rs`. Use
  `bgp/show.rs` as a cross-check. Avoid CLI parsing and RIB queries.
- In `bgp/peer.rs`, record transitions in `peer::fsm` once per state
  change. Retain the last exit time across retries. Use monotonic time
  and saturate elapsed seconds at the Gauge32 maximum. Capture the OPEN
  AS and NOTIFICATION code pair before session cleanup. Clear connection
  fields on a new connection and lifetime fields on peer removal.
- Audit `Peer.counter`, `count_clear` and outbound accounting for the
  default, peer-task and group egress paths. Verify one count per BGP
  message per recipient, including packed UPDATEs and End-of-RIB.
  Fill gaps at send/receive boundaries independently of BMP enablement.
  Keep connection totals separate from manually cleared CLI counters
  where needed. Export the low 32 bits of counters.
- Gate this phase on deterministic tests for all six states, a flap
  followed by failed reconnects, peer recreation, counter wrap, four-octet
  ASNs and dynamic peer removal.

### 2. Serve snapshots through AgentX

- Evaluate Rust AgentX libraries with a small Net-SNMP interoperability
  test before selecting a dependency. Check licensing, asynchronous I/O,
  request bounds, registration, Ping, Close, Notify and bulk reads. Keep protocol
  code outside BGP so other protocols can reuse it.
- While enabled, sample committed state at most once per second in the
  BGP event loop. Publish immutable rows through a Tokio watch channel.
  The worker builds the ordered index and handles all socket I/O. A slow
  master can only miss intermediate samples. It cannot queue work per
  request on the routing task. Fail reads with `genErr` if the snapshot
  is over five seconds old and expose the condition in status.
- Pin one snapshot per request. GET distinguishes unknown objects
  (`noSuchObject`) from absent instances (`noSuchInstance`). GETNEXT
  and GETBULK compare numeric OIDs in column order, honor inclusive
  starts and exclusive range ends, skip missing cells and return
  `endOfMibView` at exhaustion. Bound frame size and response work.
  Separate requests in a walk can see different samples.
- Test an empty table, partial indexes, .9 versus .10 address ordering,
  the transition from the last peer column to .4.0, sparse AS values,
  malformed frames, stale data and concurrent peer deletion.

### 3. Send BGP traps

Add two boolean leaves under the AgentX configuration, both defaulting
to false. Operators can enable either event independently of the other
and keep polling enabled with both off.

```text
set router bgp snmp agentx traps established true
set router bgp snmp agentx traps backward-transition true
```

Configure trap destinations, SNMPv3 credentials and notification filters
on the master. Permit the notification OIDs and the peer objects in its
notification view. Default to the current [RFC 4273 notifications](https://www.rfc-editor.org/rfc/rfc4273.html#section-4)
with the following OIDs.

| Notification | snmpTrapOID.0 value | Trigger |
| --- | --- | --- |
| bgpEstablishedNotification | 1.3.6.1.2.1.15.0.1 | Enter Established from any other state |
| bgpBackwardTransNotification | 1.3.6.1.2.1.15.0.2 | Move to a lower numbered MIB state, including OpenConfirm(5) to Idle(1) |

For collectors that match the legacy OIDs, offer these optional settings.

```text
set router bgp snmp agentx traps format rfc1657
set router bgp snmp agentx traps backward-traps-only-from-established true
```

The format defaults to `rfc4273`. In [RFC 1657 mode](https://www.rfc-editor.org/rfc/rfc1657.html),
send `bgpEstablished` (1.3.6.1.2.1.15.7.1) or `bgpBackwardTransition`
(1.3.6.1.2.1.15.7.2). Send only the selected format to avoid duplicate
alarms. The filter defaults to false. When enabled, suppress backward
events unless the previous state was Established. It leaves establishment
events and polling counters unchanged.

Capture each transition directly in `peer::fsm` using the same state
mapping and peer eligibility rules as polling. A flap can occur entirely
between samples. Audit early returns, especially the direct max-prefix
teardown path, so each actual transition is recorded once. Copy the
address, last error and new state before cleanup or dynamic peer removal.
Do not emit events for unchanged states, initial snapshots or AgentX
reconnection.

Send an [AgentX Notify PDU](https://www.rfc-editor.org/rfc/rfc2741.html#section-6.2.10)
with `snmpTrapOID.0` first and let the master supply `sysUpTime.0`. Append
all three varbinds below in RFC 4273 mode. In RFC 1657 mode append
only items 2 and 3. Each object instance carries the remote IPv4 index.

1. `bgpPeerRemoteAddr` (.3.1.7), as IpAddress.
2. `bgpPeerLastError` (.3.1.14), as two octets, zero when no error occurred.
3. `bgpPeerState` (.3.1.2), as the new INTEGER state.

Use a bounded FIFO and nonblocking enqueue from BGP. Drop new events
when full or disconnected. Discard pending events on disconnect or
disable. Bound outstanding Notify requests and continue serving reads
during flaps. Count timeouts and rejected requests without replaying
events. Expose queue depth, drops, failures and master acknowledgments
in `show bgp snmp`. An acknowledgment confirms master acceptance only.
Operators can poll after a lost trap to recover current state.

### 4. Wire configuration and prove interoperability

For manual validation, configure two IPv4 peers and a VRF reusing one
address. Use a configured SNMPv3 client profile so credentials stay out of
the command line.

```sh
snmpget -v3 -On localhost .1.3.6.1.2.1.15.4.0
snmpwalk -v3 -On localhost .1.3.6.1.2.1.15.3.1.2
snmpbulkwalk -v3 -On localhost .1.3.6.1.2.1.15
```

Release when the fixture demonstrates all of the following.

- Stable GETNEXT and GETBULK walks agree on instance order and types.
  Each context supplies only its own rows. State matches the BGP CLI
  within two sampling intervals. A flap increments transitions once.
- Packet counts agree with a controlled traffic trace in each egress
  mode. A failed SET leaves the peer and configuration unchanged.
- Capture SNMPv3 traps with a local `snmptrapd`. Verify both OIDs,
  varbind order, types, index and error bytes. Exercise establishment,
  a reset, a backward transition before establishment and a fast flap
  between samples. Expect exactly one trap per enabled qualifying event
  under normal conditions. Check each switch separately, both off,
  unchanged states and excluded peers.
- Repeat with RFC 1657 selected. Check the legacy OIDs, two indexed
  payload objects and absence of duplicate RFC 4273 traps. For each
  format, enable the filter and verify that Active to Idle is silent
  while Established to Idle still produces one backward trap.
- Saturate the queue and stop the master mid-flap. Verify bounded memory,
  visible drops, continued FSM progress and no replay on reconnect.
- Restarting the master restores polling without resetting BGP. Disabling
  the feature removes registration. A failed commit preserves the previous
  configuration.
- Compare convergence time, event-loop latency, CPU and memory with
  monitoring disabled, enabled and under repeated bulk walks at the same
  peer count. Record the peer count and results. If sampling delays BGP
  timers, switch to incremental row updates before release.

## Dual-stack extension

The existing IPv4 objects and trap formats stay unchanged. Until a project
PEN is confirmed, `enterprise-number` enables a separate registration at
`enterprises.<PEN>.1` using an operator-delegated subtree. Generate the
[SMIv2 module](../../zebra-rs/mibs/BGP4-V2-MIB-ZEBRA.txt.in) with the same PEN. Use the `bgpM2` prefix for objects and notifications. The fully
qualified peer table name is `BGP4-V2-MIB-ZEBRA::bgpM2PeerTable`.
Collectors should use `bgpM2PeerTable` for **all** peers when enabled
and fall back to RFC 4273 on older agents to avoid counting IPv4 twice.

1. **Peer identity.** Reuse the AgentX context for each VRF. Within a
   context, index address-keyed peers by remote `InetAddressType` and
   `InetAddress`. This matches `PeerKey::Addr` and keeps the row stable
   when the local source changes. Use a non-IMPLIED variable-length
   address per [SMIv2 section 7.7](https://www.rfc-editor.org/rfc/rfc2578.html#section-7.7).
   The suffix for 192.0.2.9 is `.1.4.192.0.2.9`. IPv6 uses `.2.16`
   followed by 16 octets. Keep the BGP identifier four bytes. For
   interface neighbors, require a resolved link-local address and use
   `ipv6z(4)` with a four-byte zone index after the address. The zone
   is the interface index in network byte order.
2. **ASNs.** Export the instance ASN, effective local ASN sent to each
   peer and remote ASN resolved from the validated OPEN, including the
   four-octet capability. Capture session values when processing OPEN.
   Leave unknown session values absent. Keep the raw two-octet remote
   field for RFC 4273. For example, a peer advertising AS_TRANS (23456)
   and AS 4200000001 in its capability yields 23456 in the old table
   and 4200000001 in the new one.
3. **Polling.** Each context has independent AgentX sessions for the two
   roots. Both sample the same peer map on the same tick. The extension
   covers state, endpoints, identifiers and ASNs. An IPv4 session carrying IPv6 unicast still
   has one peer row.
4. **Notifications.** Add an opt-in dual-stack trap format for the
   default instance. Use the polling index on state, last error and
   available ASN varbinds. Capture these before session cleanup. Apply
   the existing backward-transition filter and send one format per event.

Validate the MIB with `snmptranslate` and test GET, GETNEXT, GETBULK and
trap decoding against Net-SNMP. Cover IPv4 and IPv6 with small and large
ASNs, local AS overrides, duplicate addresses in two VRFs, and identical
link-local addresses on two interfaces. Compare legacy walks and trap
payloads with the extension disabled and verify independent access to
both subtrees when enabled.

### Prefix counts by negotiated family

`bgpM2PeerAfTable` at `bgpM2.4` appends AFI and SAFI to the remote
endpoint index. Columns 3 and 4 expose received and advertised prefix
counts as Gauge32. Emit only negotiated families of established peers.
Exclude families without separate counts, including MUP, whose store
combines IPv4 and IPv6. See the [polling examples](../../book/src/ch-02-52-bgp-snmp.md#prefix-counts-by-address-family).

The CLI and SNMP share [prefix count collection](../../zebra-rs/src/bgp/prefix_counts.rs).
The BGP task captures local Adj-RIB sizes and dispatches count requests
for IPv4 unicast. Each shard contributes once to the received total.
For advertised prefixes, query each update group once and subtract
prefixes sourced solely by the member. In peer-task mode, query each
peer's egress task. VRFs use their own local tables.

The SNMP worker permits one pending round per session, with a shared
750 ms deadline inside the one-second sampling interval. A missing
shard suppresses the received total. A missing egress reply suppresses
only the corresponding advertised values. Join replies by peer ident
against the original sample so a replacement peer cannot inherit counts.
No route attributes or prefix lists cross the channel.

## Follow-up work

1. Check the [IANA registry](https://www.iana.org/assignments/enterprise-numbers/)
   for an existing assignment to the intended assignee. For a new
   assignment, agree on an authorized assignee, public contact and
   maintained email, then submit the [PEN application](https://www.iana.org/assignments/enterprise-numbers/assignment/apply/)
   and confirm by email. Record the allocated number and delegate branch
   1 for BGP before publishing a fixed enterprise MIB. Preserve existing
   operator deployments. FRR compatibility requires no PEN.
2. Scope path attribute tables separately. Measure walk cost and define
   consistency across RIB shards before exposing route data. Writable
   peer controls remain outside this monitoring plan.

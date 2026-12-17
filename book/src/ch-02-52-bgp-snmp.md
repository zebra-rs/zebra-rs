# Monitoring BGP with SNMP

Use SNMP to check which BGP neighbors are up, how often they reconnect
and how many messages they exchange. Enable traps to hear about state
changes between polls. For a stream of individual routes, see
[BGP Monitoring Protocol](ch-02-50-bgp-bmp.md).

zebra-rs registers a read-only subset of the BGP4-MIB
(`1.3.6.1.2.1.15`) with a local AgentX master such as Net-SNMP's
`snmpd`. The master listens for SNMP requests, checks access and sends
traps to the configured receivers. zebra-rs connects to the master over
a Unix socket. Polling and traps are disabled by default.

By default, BGP4-MIB covers **IPv4 neighbors in the default routing instance**.
Each remote IPv4 address identifies one row, even when the session
carries several address families. A configured neighbor remains visible
while down. A dynamic neighbor appears while its peer entry exists.
Each [enabled VRF](#poll-a-vrf) has its own table. For IPv6, interface
neighbors and four-octet ASNs, enable the [dual-stack extension](#dual-stack-polling).
Managers that already poll FRRouting can use the [FRR peer profile](#frr-peer-profile)
for IPv4 and IPv6 without configuring an enterprise number.

## Enable polling

The example uses local AS 65000, router ID 192.0.2.1 and a neighbor at
192.0.2.9 in AS 65001. The SNMP manager runs on the router for this
example. A remote manager needs access to an address on which the master
listens.

### Configure the AgentX master

On the router, add the following to `snmpd.conf`. This example assumes an
existing SNMPv3 user named `monitor` with authentication and encryption
(`authPriv`). The `rouser` line grants that user read access to the BGP
subtree. If the master already has a listener or an access rule for this
user, adapt the existing configuration.

```text
agentAddress udp:127.0.0.1:161
master agentx
agentXSocket /var/agentx/master
rouser monitor priv .1.3.6.1.2.1.15
```

Restart `snmpd`. Check that the zebra-rs service account can traverse the
socket directory and connect to the socket. Restrict access to trusted
subagents. See the [Net-SNMP configuration manual](https://www.net-snmp.org/docs/man/snmpd.conf.html)
for user creation and socket permissions.

### Configure zebra-rs

In configuration mode, enter the following commands. On a router that
already runs BGP, keep the existing AS, router ID and neighbors and add
only the `snmp agentx socket` line. Use the same absolute path as the
master.

```text
set router bgp global as 65000
set router bgp global router-id 192.0.2.1
set router bgp neighbor 192.0.2.9 remote-as 65001
set router bgp snmp agentx socket /var/agentx/master
commit
```

## Verify polling

Run `show bgp snmp` in operational mode. For example, a connected
subagent with one IPv4 neighbor might report the following.

```text
> show bgp snmp
enabled: true
socket: "/var/agentx/master"
registered: true
error: null
peers: 1
age_ms: 240
queued: 0
dropped: 0
failed: 0
acknowledged: 0
configured_contexts: []
```

`registered` describes the AgentX session. A BGP neighbor can be down
while registration is healthy. Compare the SNMP state with
`show bgp ipv4 summary`. The subagent samples peers once a second.

Run these commands in a shell with the SNMPv3 authentication and privacy
settings for `monitor` in the Net-SNMP client profile. The first query
reads the router ID, the second reads one peer's state and the last
walks the peer table. Numeric OIDs work without a local MIB file.

```sh
snmpget -v3 -l authPriv -u monitor -On 127.0.0.1 .1.3.6.1.2.1.15.4.0
snmpget -v3 -l authPriv -u monitor -On 127.0.0.1 .1.3.6.1.2.1.15.3.1.2.192.0.2.9
snmpbulkwalk -v3 -l authPriv -u monitor -On 127.0.0.1 .1.3.6.1.2.1.15.3
```

For an established session the second query returns
`INTEGER: 6`. The state values are Idle (1), Connect (2), Active (3),
OpenSent (4), OpenConfirm (5) and Established (6).

## Poll a VRF

A VRF can use the same peer address as the default table. Select the
routing instance with the SNMPv3 context name. For an existing BGP VRF
called `blue`, enable its AgentX registration in configuration mode.

```text
set router bgp snmp agentx vrf blue
commit
```

The VRF uses the same master socket. Repeat the command for each VRF
that the manager may poll. The context name is the VRF name.
`show bgp snmp` lists the configured names in `configured_contexts`.
The registration status and peer count there refer to the default
instance. Verify a VRF by querying its router ID and peer table.

On the master, grant the manager read access to each intended context.
For example, replace the earlier `rouser` rule with these Net-SNMP
access rules and restart the master. This grants `monitor` read access
to the BGP subtree in exactly two contexts, the default and `blue`.

```text
group bgpReaders usm monitor
view bgpOnly included .1.3.6.1.2.1.15
access bgpReaders "" usm priv exact bgpOnly none none
access bgpReaders blue usm priv exact bgpOnly none none
```

Use `-n blue` on the client. The OIDs stay the same.

```sh
snmpget -v3 -l authPriv -u monitor -n blue -On 127.0.0.1 .1.3.6.1.2.1.15.4.0
snmpbulkwalk -v3 -l authPriv -u monitor -n blue -On 127.0.0.1 .1.3.6.1.2.1.15.3
```

To stop polling this VRF, enter `delete router bgp snmp agentx vrf blue`
and commit. Polling the default table continues. Named contexts support
polling only. The traps below cover default-instance peers.

## FRR peer profile

Enable the experimental `BGP4V2-MIB` peer tables under
`.1.3.6.1.3.5.1` when your manager expects FRRouting's numeric OIDs.
This profile is disabled by default. It can run alongside BGP4-MIB and
`BGP4-V2-MIB-ZEBRA`. Use one peer table for discovery to avoid duplicates.

Use the `bgpOnly` access rules from [Poll a VRF](#poll-a-vrf) and omit
the `blue` access line if unused. Add this line to the master and restart it.

```text
view bgpOnly included .1.3.6.1.3.5.1
```

On zebra-rs, use the socket path configured on the master.

```text
set router bgp snmp agentx socket /var/agentx/master
set router bgp snmp agentx bgp4v2 true
commit
```

Check `bgp4v2` in `show bgp snmp` for registration errors. Another
subagent serving the same subtree in that context can prevent registration.
Walk the peer state and four-octet remote AS columns.

```sh
snmpbulkwalk -v3 -l authPriv -u monitor -On 127.0.0.1 .1.3.6.1.3.5.1.1.2.1.13
snmpbulkwalk -v3 -l authPriv -u monitor -On 127.0.0.1 .1.3.6.1.3.5.1.1.2.1.10
```

The index starts with instance 1 and address type 1 (IPv4) or 2 (IPv6),
followed directly by the address octets. For 192.0.2.9 the suffix is
`.1.1.192.0.2.9`. For 2001:db8::1 it is
`.1.2.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1`. Use `-n blue` to select the
VRF. The instance column reports 0 within each context.

| Suffix under `.1.3.6.1.3.5.1` | Available fields |
| --- | --- |
| `.1.2.1.<column>.<index>` | Peer columns 1–14, including ports, addresses, identifiers, ASNs, administrative status, state and optional description |
| `.1.3.1.<column>.<index>` | Received code, subcode and shutdown text (1, 2, 4), sent equivalents (6, 7, 9) |
| `.1.4.1.<column>.<index>` | Seconds since the last Established boundary (1) and last incoming UPDATE (2) |

When a session is down, the peer address is still available. AS columns
fall back to peer settings when the current OPEN values are unknown.
The error fields describe the latest notification on the connection.
This profile omits raw error data, error timestamps and per-route NLRI.
Use `bgpM2` for scoped interface neighbors and per-family prefix counts.

### Monitoring tools

For LibreNMS, the [VyOS BGP4V2-MIB](https://github.com/librenms/librenms/blob/master/mibs/vyos/BGP4V2-MIB)
uses these OIDs. Verify the selected device driver supports that MIB.
Loading the MIB alone does not select a driver.

For Zabbix, configure an SNMPv3 interface and use the following SNMP agent
item to collect both columns as text. Match state and ASN using the entire
index, including the instance and address type.

```text
walk[1.3.6.1.3.5.1.1.2.1.13,1.3.6.1.3.5.1.1.2.1.10]
```

To monitor just the state of 192.0.2.9 as an unsigned numeric item, use
`get[1.3.6.1.3.5.1.1.2.1.13.1.1.192.0.2.9]`. Established is 6.

To disable this profile, switch any `bgp4v2` traps to another format,
enter `delete router bgp snmp agentx bgp4v2` and commit.

## Dual-stack polling

Enable `BGP4-V2-MIB-ZEBRA` to poll IPv4 and IPv6 sessions in one table.
The extension uses `.1.3.6.1.4.1.<PEN>.1`. Reserve branch 1 under a
private enterprise number (PEN) your organization controls. Replace
**32473** everywhere below with that number. [32473 is reserved for
documentation](https://www.rfc-editor.org/rfc/rfc9371.html).

From the repository root, generate the MIB file for the monitoring
system. Install it alongside SNMPv2-SMI, SNMPv2-CONF and INET-ADDRESS-MIB.

```sh
sed 's/@PEN@/32473/' zebra-rs/mibs/BGP4-V2-MIB-ZEBRA.txt.in > BGP4-V2-MIB-ZEBRA.txt
snmptranslate -M +. -m +BGP4-V2-MIB-ZEBRA -On BGP4-V2-MIB-ZEBRA::bgpM2PeerTable
```

Use the `bgpOnly` access rules from [Poll a VRF](#poll-a-vrf), omitting
the `blue` access line if unused. Add this line to the master and restart it.

```text
view bgpOnly included .1.3.6.1.4.1.32473.1
```

With the AgentX socket configured, enable the second registration.

```text
set router bgp snmp agentx enterprise-number 32473
commit
```

Check `bgp_m2` in `show bgp snmp` for its registration status, peer count
and trap statistics. The original IPv4 registration remains independent.
Use the same context names for both tables. Walk the state and remote AS
columns to discover peers and match each established peer to its ASN.

```sh
snmpbulkwalk -v3 -l authPriv -u monitor -On 127.0.0.1 .1.3.6.1.4.1.32473.1.2.1.3
snmpbulkwalk -v3 -l authPriv -u monitor -On 127.0.0.1 .1.3.6.1.4.1.32473.1.2.1.6
```

The index contains the remote address type, length and address octets.
IPv4 uses `.1.4`, IPv6 uses `.2.16` and resolved link-local interface peers
use `.4.20` followed by 16 address octets and a four-octet interface index
in network byte order. Unresolved interface peers have no row. A session
carrying several address families has one row. Count IPv4 peers only once.

| Suffix under the enterprise branch | Object |
| --- | --- |
| `.1.0` | `bgpM2LocalAs` for the routing instance |
| `.2.1.3.<index>` | `bgpM2PeerState` using the BGP4-MIB state numbers |
| `.2.1.4.<index>` | `bgpM2PeerLastError` |
| `.2.1.5.<index>` | `bgpM2PeerLocalAs` including the session's local AS override |
| `.2.1.6.<index>` | `bgpM2PeerRemoteAs` including the four-octet AS capability |
| `.2.1.7.<index>` | `bgpM2PeerIdentifier` (four octets for either transport) |
| `.2.1.8.<index>`, `.2.1.9.<index>` | Local address type and address |
| `.2.1.10.<index>` | `bgpM2PeerAdminStatus` |

Session ASNs, the identifier and local endpoint are absent until known
for the current connection. To remove the extension, switch any `bgp-m2`
traps back to `rfc4273`, delete `router bgp snmp agentx enterprise-number`
and commit.

### Prefix counts by address family

With dual-stack polling enabled, walk `bgpM2PeerAfTable` for the number
of prefixes currently received from and advertised to each peer. No
additional configuration is required. The counts are gauges and can
decrease when routes are withdrawn.

| Suffix under `.1.3.6.1.4.1.<PEN>.1` | Object | Source |
| --- | --- | --- |
| `.4.1.3.<index>.<afi>.<safi>` | `bgpM2PeerAfPrefixesReceived` | Adj-RIB-In |
| `.4.1.4.<index>.<afi>.<safi>` | `bgpM2PeerAfPrefixesAdvertised` | Adj-RIB-Out |

Append the negotiated AFI and SAFI to the peer index. For example, the
IPv4 neighbor 192.0.2.9 has index `.1.4.192.0.2.9`. Its IPv4 unicast
row ends in `.1.1` and its IPv6 unicast row ends in `.2.1`, even when
both families use the same TCP connection.

```sh
# Walk all negotiated families, then read both IPv4 unicast counts.
snmpbulkwalk -v3 -l authPriv -u monitor -On 127.0.0.1 .1.3.6.1.4.1.32473.1.4
snmpget -v3 -l authPriv -u monitor -On 127.0.0.1 \
  .1.3.6.1.4.1.32473.1.4.1.3.1.4.192.0.2.9.1.1 \
  .1.3.6.1.4.1.32473.1.4.1.4.1.4.192.0.2.9.1.1
```

Use `-n blue` for a VRF named `blue`. Compare the results with the
received and sent prefix columns in `show bgp summary` after the next
sampling interval. Received prefixes can include routes rejected by
inbound policy.

Rows exist only for established sessions and negotiated families with
separate counts. These include IPv4 and IPv6 unicast, labeled unicast,
MPLS VPN and FlowSpec, plus EVPN and BGP-LS. A zero means the corresponding
table is empty. An unavailable count is omitted for that sample. When
a session goes down its family rows disappear, while the peer table
continues to show the configured neighbor.

## Enable traps

First configure a receiver on the master. For example, this
`snmpd.conf` entry sends SNMPv3 traps to 192.0.2.50 on UDP port 162.
Replace both placeholders with credentials for the notification user,
protect the file and restart the master. Configure the receiver with
the same user, keys and the sending master's SNMP engine ID. For
Net-SNMP receivers see [snmptrapd.conf](https://www.net-snmp.org/docs/man/snmptrapd.conf.html).

```text
trapsess -v 3 -u bgptraps -l authPriv -a SHA -A AUTH_PASSPHRASE -x AES -X PRIV_PASSPHRASE udp:192.0.2.50:162
```

To receive one notification when a session comes up and another when
it leaves Established, add these lines to the zebra-rs configuration.

```text
set router bgp snmp agentx traps established true
set router bgp snmp agentx traps backward-transition true
set router bgp snmp agentx traps backward-traps-only-from-established true
commit
```

The two event switches are independent. The third line filters backward
transitions. Omit it on a new configuration, or set it to `false`, to
report **every move to a lower numbered state**, including a failed
connection attempt from Active to Idle. The filter has no effect on
establishment notifications.

| Format | Entering Established | Backward transition |
| --- | --- | --- |
| `rfc4273` (default) | `1.3.6.1.2.1.15.0.1` | `1.3.6.1.2.1.15.0.2` |
| `rfc1657` (legacy) | `1.3.6.1.2.1.15.7.1` | `1.3.6.1.2.1.15.7.2` |
| `bgp-m2` (dual-stack) | `1.3.6.1.4.1.<PEN>.1.0.1` | `1.3.6.1.4.1.<PEN>.1.0.2` |
| `bgp4v2` (FRR) | `1.3.6.1.3.5.1.0.1` | `1.3.6.1.3.5.1.0.2` |

For FRR-compatible notifications, enable the event switches above and
select the same peer profile for polling and traps.

```text
set router bgp snmp agentx bgp4v2 true
set router bgp snmp agentx traps format bgp4v2
commit
```

Both notifications include state and local and remote TCP ports. A backward
transition adds the received error code, subcode and shutdown text.
The format requires `bgp4v2 true`. Only the default instance sends traps.

For the enterprise format, enable dual-stack polling and the event
switches above, then select the extension format.

```text
set router bgp snmp agentx traps format bgp-m2
commit
```

`bgpM2Established` and `bgpM2BackwardTransition` include the indexed
state and last error followed by the session ASNs when available.
Without an enterprise number this format sends no traps.

If the receiver matches the legacy `bgpEstablished` and
`bgpBackwardTransition` OIDs, select the legacy format.

```text
set router bgp snmp agentx traps format rfc1657
commit
```

Only one format is sent per event. RFC 4273 supplies the remote address,
last error and new state. RFC 1657 supplies the last error and new state.
Both formats include the peer address in the index of each peer object.
The format setting leaves polling unchanged.

## Polling reference

Append each suffix to `1.3.6.1.2.1.15`. For a peer column, replace
`<peer>` with the remote IPv4 address, such as `192.0.2.9`.

| Suffix | Object | Interpretation |
| --- | --- | --- |
| `.1.0` | `bgpVersion` | Hexadecimal 10 indicates BGP-4 support |
| `.2.0` | `bgpLocalAs` | Global AS when it fits in 16 bits |
| `.4.0` | `bgpIdentifier` | Effective router ID |
| `.3.1.1.<peer>` | `bgpPeerIdentifier` | Remote router ID in OpenConfirm or Established, otherwise 0.0.0.0 |
| `.3.1.2.<peer>` | `bgpPeerState` | Current BGP state |
| `.3.1.3.<peer>` | `bgpPeerAdminStatus` | Administratively stopped (1) or started (2) |
| `.3.1.4.<peer>` | `bgpPeerNegotiatedVersion` | BGP version in OpenConfirm or Established, otherwise zero |
| `.3.1.5.<peer>` | `bgpPeerLocalAddr` | Local IPv4 address of the TCP connection |
| `.3.1.6.<peer>` | `bgpPeerLocalPort` | Local TCP port |
| `.3.1.7.<peer>` | `bgpPeerRemoteAddr` | Remote IPv4 address |
| `.3.1.8.<peer>` | `bgpPeerRemotePort` | Remote TCP port |
| `.3.1.9.<peer>` | `bgpPeerRemoteAs` | Two-octet AS from the peer's OPEN, once known |
| `.3.1.10.<peer>` | `bgpPeerInUpdates` | UPDATEs received |
| `.3.1.11.<peer>` | `bgpPeerOutUpdates` | UPDATEs sent |
| `.3.1.12.<peer>` | `bgpPeerInTotalMessages` | All BGP messages received |
| `.3.1.13.<peer>` | `bgpPeerOutTotalMessages` | All BGP messages sent |
| `.3.1.14.<peer>` | `bgpPeerLastError` | Error code and subcode, initially two zero octets |
| `.3.1.15.<peer>` | `bgpPeerFsmEstablishedTransitions` | Times this peer entered Established |
| `.3.1.16.<peer>` | `bgpPeerFsmEstablishedTime` | Seconds since entering or leaving Established, zero before first establishment |
| `.3.1.17.<peer>` | `bgpPeerConnectRetryInterval` | Connect retry interval in seconds |
| `.3.1.18.<peer>` | `bgpPeerHoldTime` | Negotiated hold time in seconds |
| `.3.1.19.<peer>` | `bgpPeerKeepAlive` | Negotiated keepalive interval in seconds |
| `.3.1.20.<peer>` | `bgpPeerHoldTimeConfigured` | Local hold time in seconds |
| `.3.1.21.<peer>` | `bgpPeerKeepAliveConfigured` | One third of the local hold time, in whole seconds |
| `.3.1.22.<peer>` | `bgpPeerMinASOriginationInterval` | Configured positive AS origination interval in seconds |
| `.3.1.23.<peer>` | `bgpPeerMinRouteAdvertisementInterval` | Positive neighbor advertisement interval or the [BGP timer](ch-02-03-bgp-timers.md) for this peer type |
| `.3.1.24.<peer>` | `bgpPeerInUpdateElapsedTime` | Seconds since the last incoming UPDATE, zero before the first UPDATE |

The TCP ports identify the actual connection. For an incoming connection
the local port is usually 179 and the remote port is ephemeral. With no
connection, the local address is 0.0.0.0 and both ports are zero.

For example, if the local hold time is 90 seconds and the peer offers
60, columns 18 and 19 return 60 and 20. Columns 20 and 21 still return
90 and 30. After shutdown, the negotiated values return to zero.
Columns 22 and 23 accept only positive intervals in RFC 4273. A zero
interval or an unset AS origination interval yields `noSuchInstance`.

Message counters are 32-bit values for the current TCP connection.
They wrap and start over on a new connection. Clearing CLI counters
leaves these values intact. The transition count survives reconnects
until the peer is removed or the BGP instance restarts.

A local ASN above 65535 yields `noSuchInstance` for `bgpLocalAs`.
A remote peer with a four-octet ASN may report AS_TRANS (23456).
Use `bgpM2PeerRemoteAs` or `show bgp neighbor` to check the negotiated ASN.

## Troubleshooting

- **Registration fails.** Check `error` and `socket` in `show bgp snmp`.
  Verify that the master is running, socket permissions allow access and
  no other subagent owns the BGP subtree. zebra-rs retries automatically.
- **Polling returns an error.** Check the user's read view and `age_ms`.
  Samples older than five seconds cause a `genErr` response.
- **Traps are missing.** Check the event switches, format and receiver
  filters. `queued` counts events waiting for the master. `dropped`
  counts events lost while disconnected or when the 256-event queue
  fills. `failed` counts failed notification requests. `acknowledged`
  confirms acceptance by the local master. Check the receiver separately
  for delivery. After a disconnect, poll the current state because
  queued events are discarded.

## Disable monitoring

To keep polling and turn off both traps, set `established` and
`backward-transition` to `false` and commit. To stop polling and traps
together, remove the socket setting.

```text
delete router bgp snmp agentx socket
commit
```

Removing the socket stops all VRF registrations as well. Trap settings
and VRF selections take effect again if you restore the socket.

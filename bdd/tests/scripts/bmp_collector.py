#!/usr/bin/env python3
"""A BMP monitoring station for the BDD features (RFC 7854).

usage: bmp_collector.py <listen-address> <port> <log-file>

Listens, accepts every connection, reads the BMP messages a router sends and
writes one line per message to <log-file>: space-separated key=value words,
so that a feature can match a message with `should eventually contain`.
Connections are numbered from 1 in the order they were accepted.

  conn=1 type=initiation sys_name=z1 sys_descr=zebra-rs_26.12.2_(0a1b2c3)
  conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2
      time=set local=192.168.50.1 local_port=179 remote_port=40123
      sent_as=65001 sent_id=1.1.1.1 sent_hold=180 sent_caps=1,2,65
      rcvd_as=65002 rcvd_id=2.2.2.2 rcvd_hold=180 rcvd_caps=1,2,65
  conn=1 type=peer_down peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2
      time=set reason=3 notification=6/2
  conn=1 type=peer_down peer=192.168.50.2 ... reason=2 fsm_event=2
  conn=1 type=peer_up peer=0.0.0.0 peer_type=3 as=65001 bgp_id=1.1.1.1
      time=set local=0.0.0.0 local_port=0 remote_port=0 sent_as=65001 ...
      sent_caps=1,5,65 sent_mp=1/1,2/1 ... tlv_3=global
  conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 as=65001
      bgp_id=1.1.1.1 time=zero announce=10.2.1.0/24 as_path=65002
      next_hop=192.168.50.2
  conn=1 type=route_monitoring peer=0.0.0.0 ... time=set withdraw=10.2.1.0/24
  conn=1 type=route_monitoring peer=0.0.0.0 ... time=zero eor=ipv4
  conn=1 type=route_monitoring peer=192.168.50.2 peer_type=0 as=65002
      bgp_id=2.2.2.2 time=zero view=pre announce=10.2.1.0/24 as_path=65002
      next_hop=192.168.50.2
  conn=1 type=route_monitoring peer=192.168.50.2 ... time=set view=post
      withdraw=10.2.1.0/24
  conn=1 type=route_monitoring peer=192.168.50.4 ... time=zero view=pre
      announce=10.3.1.0/24 path_id=1 as_path=65003 next_hop=192.168.50.4
  conn=1 type=statistics_report peer=192.168.50.2 peer_type=0 as=65002
      bgp_id=2.2.2.2 time=set stats=7 cluster_list_loops=0 as_path_loops=1
      originator_id_loops=0 adj_rib_in=2 adj_rib_in_1/1=2 tw_updates=0
      tw_prefixes=0
  conn=1 type=statistics_report peer=0.0.0.0 peer_type=3 ... stats=2
      loc_rib=3 loc_rib_1/1=3
  conn=1 type=peer_down peer=0.0.0.0 peer_type=3 ... reason=6 tlv_3=global
  conn=1 type=termination reason=4
  conn=1 type=closed

(Each message is one line; the examples are wrapped.) A space inside a value
is written as an underscore. `sent_as` / `rcvd_as` is the AS of the OPEN: the
4-octet AS capability when there is one, the My Autonomous System field when
not; `sent_mp` / `rcvd_mp` are the AFI/SAFI pairs of its Multiprotocol
capabilities, and `sent_add_path` / `rcvd_add_path` the AFI/SAFI/mode
triples of its ADD-PATH capability (mode 1 receive, 2 send, 3 both), when
it has one. `time=zero` says the per-peer header carries no timestamp.

Route Monitoring (RFC 7854 §4.6): the UPDATE is read with 4-octet AS
numbers. `view` names the RIB of a neighbor the route is of: `pre` for its
Adj-RIB-In as received, `post` for what inbound policy left of it (the L
flag of the per-peer header), `out` for its Adj-RIB-Out as outbound policy
left it (the O flag with the L flag, RFC 8671 §4) and `out-pre` for the
Adj-RIB-Out before policy (the O flag alone); a Loc-RIB (peer type 3, RFC
9069) has none. The UPDATEs of `out` are read with path identifiers where
the router offered to send them and the neighbor to receive them: the
other direction of the capability than for `pre` and `post`.
`announce` / `withdraw` list the prefixes, comma-separated; `as_path` is
the path with `_` between the AS numbers, or `empty`; `eor` names the
family an End-of-RIB closes.

Labeled unicast (SAFI 4, RFC 8277): a message about a labeled route has
`family=label-v4` or `family=label-v6` before its `announce` / `withdraw`,
and `label` after an `announce` lists the label of each prefix:

  conn=1 type=route_monitoring peer=192.168.50.2 ... time=zero view=pre
      family=label-v4 announce=10.2.1.0/24 label=3 as_path=65002
      next_hop=192.168.50.2
  conn=1 type=route_monitoring peer=192.168.50.2 ... time=set view=pre
      family=label-v4 withdraw=10.2.1.0/24
  conn=1 type=route_monitoring peer=192.168.50.2 ... view=pre eor=label-v4

The label field of a withdrawn route names no label: it is 0x800000 (RFC
8277 §2.4) and is not written. Another value is, as `withdraw_label=<hex>`.
An UPDATE with routes of two families is one the station does not read.

VPN (SAFI 128, RFC 4364, RFC 4659): a message about a VPN route has
`family=vpnv4` or `family=vpnv6`, and each prefix is written behind its
route distinguisher, `[<rd>]<prefix>`, with its `label` as a labeled route
has it:

  conn=1 type=route_monitoring peer=192.168.50.2 ... time=zero view=pre
      family=vpnv4 announce=[65001:21]10.2.1.0/24 label=16 as_path=empty
      next_hop=192.168.50.2
  conn=1 type=route_monitoring peer=192.168.50.2 ... time=set view=pre
      family=vpnv4 withdraw=[65001:21]10.2.1.0/24

A distinguisher is written as the router shows it: `<as>:<number>` (type
0), `<address>:<number>` (type 1), `<high>.<low>:<number>` (type 2). The
next hop of a VPN route has a distinguisher of its own in front, which is
zero (RFC 4364 §4.3.2): the station writes the address, and does not read
a message in which that distinguisher is anything else.

EVPN (AFI 25, SAFI 70, RFC 7432): a message about an EVPN route has
`family=evpn`, and each route is written behind its route distinguisher
as `show bgp evpn` writes its key, `[<rd>]<key>`:

  [1]:[<esi>]:[<tag>]                          Ethernet Auto-Discovery
  [2]:[<tag>]:[48]:[<mac>]                     MAC/IP, with no IP address
  [2]:[<tag>]:[48]:[<mac>]:[<bits>]:[<ip>]     MAC/IP
  [3]:[<tag>]:[<bits>]:[<router>]              Inclusive Multicast
  [4]:[<esi>]:[<bits>]:[<router>]              Ethernet Segment
  [5]:[<tag>]:[<length>]:[<prefix>]            IP Prefix
  [6]:[<tag>]:[<bits>]:[<source>]:[<bits>]:[<group>]:[<bits>]:[<router>]
                                               Selective Multicast

(`[0]:[*]` is the source of a route for every source.) A route of another
type is `[<type>]:<hex>`, behind the first eight octets of it as its
distinguisher. What an announced route says beside its key follows the
list of routes, each word a list in the order of the routes with `none`
where a route has no such field: `label` (types 1, 2 and 5: the three
octets as one number, which is the VNI where the overlay is VXLAN, and 16
times the label where it is MPLS),
`label2` (type 2, when it has one), `esi` (types 2 and 5, when it is not
zero), `gw` (type 5, when it is not the unspecified address) and `flags`
(type 6, when not zero):

  conn=1 type=route_monitoring peer=192.168.50.2 ... time=zero view=pre
      family=evpn announce=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02]
      label=10 as_path=empty next_hop=192.168.50.2
  conn=1 type=route_monitoring peer=192.168.50.2 ... time=set view=pre
      family=evpn withdraw=[192.168.50.2:10][2]:[0]:[48]:[aa:bb:cc:dd:ee:02]

A withdrawn route is named by its key, and the label field of one that
has it is zero: another value is written, as `withdraw_label=<hex>`.

MUP (SAFI 85, draft-ietf-bess-mup-safi): the router configures its two
address families under the one name `mup`; to a station they are two,
and a message about a MUP route has `family=ipv4-mup` (AFI 1) or
`family=ipv6-mup` (AFI 2), which are also the names of their End-of-RIBs.
Each route is written as `show bgp mup` writes its key, the route type
and the distinguisher first:

  [ISD][<rd>][<prefix>]                 Interwork Segment Discovery
  [DSD][<rd>][<address>]                Direct Segment Discovery
  [ST1][<rd>][ue=<prefix>]              Type 1 Session Transformed
  [ST2][<rd>][ep=<address>][teid=<n>]   Type 2 Session Transformed

A Type 2 route whose endpoint length does not take in the whole TEID has
`[len=<bits>]` at the end; a route of another type is `[<type>][0:0][<hex>]`,
and one of another architecture than 3GPP-5G has `[arch=<n>]` in front.
What an announced Type 1 route says beside its key — the tunnel of its
session — follows the list of routes, as for EVPN: `teid`, `qfi`,
`endpoint`, and `source` when it has a source address:

  conn=1 type=route_monitoring peer=192.168.50.2 ... time=set view=pre
      family=ipv4-mup announce=[ST1][65001:100][ue=192.0.2.5/32] teid=256
      qfi=9 endpoint=10.0.0.1 as_path=empty next_hop=2001:db8::2
  conn=1 type=route_monitoring peer=192.168.50.2 ... time=set view=pre
      family=ipv4-mup withdraw=[ST1][65001:100][ue=192.0.2.5/32]

A withdrawn Type 1 route is named by its key, with zero where its tunnel
was said: anything else there is written, as
`withdraw_tunnel=<teid>/<qfi>/<endpoint>/<source>`.

Flow Specification (SAFI 133, RFC 8955, RFC 8956): a message about a flow
specification has `family=flowspec-ipv4` or `family=flowspec-ipv6`. Each
is written as its components, in the order it has them, each in brackets
under the name `show bgp flowspec` gives it:

  [dst:10.27.1.0/24][proto:=6][dport:=80|=443]

A prefix is written as one; an IPv6 one that has an offset (RFC 8956 §3.1)
as `<pattern in hex>/<length>/off<offset>`. The operators of a numeric
component are `<`, `>` and `=` in front of the value, those of a bitmask
one (`tcp-flags`, `fragment`) `!` and `=` in front of the value in hex,
and the terms are joined by `&` or `|`. A flow specification has no next
hop: `next_hop=none`, and an MP_REACH_NLRI whose next hop has a length
is a message that cannot be read. So is one whose components are not in
the order of their types, or of a type the RFCs do not have.

BGP Link-State (AFI 16388, SAFI 71, RFC 9552): a message about an object
of a topology has `family=link-state`. Each object is written as its NLRI
says it, in brackets: what it is, the protocol it is from, the identifier
of its topology when that is not zero, then its descriptors:

  [node][isis-l2][0000.0000.0001]
  [link][isis-l2][0000.0000.0001][0000.0000.0002][if4=10.0.0.1;nbr4=10.0.0.2]
  [prefix4][isis-l2][0000.0000.0001][10.1.0.0/24]

A node is its descriptors joined by `;`: `as=<n>`, `ls-id=<n>`,
`area=<n>` and its IGP Router-ID — an IS-IS system id as it is written,
with the pseudonode number behind it when it has one, an OSPF one dotted.
A link has its two nodes and then what tells it from the other links
between them: `id=<local>/<remote>`, `if4=`, `nbr4=`, `if6=`, `nbr6=`,
`mt=`. A prefix has its node and then `mt=`, `ospf-type=` and the prefix.
A TLV the station has no name for is `<type>=<hex>`. What is known of an
announced object — its BGP-LS Attribute (§5.3) — follows the list of
objects: `ls_attr` has each TLV of it as `<type>:<value in hex>`, or is
`none`:

  conn=1 type=route_monitoring peer=0.0.0.0 peer_type=3 ... time=set
      family=link-state announce=[node][isis-l2][0000.0000.0001]
      ls_attr=1026:6c7331 as_path=empty next_hop=0.0.0.0

Path identifiers: the UPDATEs of a neighbor are read as that session's
OPENs say, the two the Peer Up carried. A family has path identifiers
(RFC 7911) when the neighbor's OPEN offers to send them and the router's
to receive them; `path_id` then lists the identifier of each prefix of the
list before it. A router that writes them when it should not, or the
other way round, shows as garbled prefixes or as `type=error`.

The table: besides the log the station keeps, per connection and per peer,
the routes it was told and not told to forget, as a station does: an
announcement adds or replaces, a withdraw removes, a Peer Down or a new
Peer Up of the peer empties. After every change it writes them all to
<log-file>.rib, a summary line per table and a line per route:

  conn=1 table=loc_rib routes=2 eor=ipv4 prefixes=10.1.1.0/24,10.2.1.0/24
  conn=1 table=loc_rib route=10.1.1.0/24 as_path=empty next_hop=0.0.0.0
  conn=1 table=loc_rib route=10.2.1.0/24 as_path=65002 next_hop=192.168.50.2
  conn=1 table=192.168.50.4/pre routes=1 eor=ipv4 prefixes=10.3.1.0/24#1
  conn=1 table=192.168.50.4/pre route=10.3.1.0/24 path_id=1 as_path=65003
      next_hop=192.168.50.4

`table` is `loc_rib` for peer type 3; a neighbor has two, its address with
`/pre` and with `/post`, and a Peer Up or Peer Down of it empties both. The
neighbor of a VRF is its address, `@`, and the peer distinguisher in hex
(`10.1.0.2@0000fde800000001/pre`): two VRFs may each have a neighbor at
one address, and each has tables of its own. So has the Loc-RIB of a VRF
(`loc_rib@0000fde800000001`), next to the default instance's. A
path with an identifier is a route of its own, written `prefix#id` in the
summary. The labeled routes of a RIB are a table of their own, the name
of the RIB with `/label` after it (`192.168.50.2/pre/label`,
`loc_rib/label`), in which each route has its `label`: the same prefix
may be a unicast and a labeled route, and they are two. So are its VPN
routes, in the table with `/vpn` after the name of the RIB
(`192.168.50.2/pre/vpn`, `loc_rib/vpn`), sorted by distinguisher and then
by prefix: the same prefix under two distinguishers is two routes. Its
EVPN routes are in the table with `/evpn` after the name of the RIB
(`192.168.50.2/pre/evpn`, `loc_rib/evpn`), sorted by distinguisher, then
by route type, then by the octets of the key; each route has there what
it says beside its key, as its announcement had it. Its MUP routes, of
both address families, are in the table with `/mup` after the name of
the RIB (`192.168.50.2/pre/mup`, `loc_rib/mup`), sorted the same way —
by distinguisher, then by route type as it is numbered (ISD, DSD, ST1,
ST2), then by address family, then by the octets of the key — and a
table both families were closed in has `eor=ipv4-mup,ipv6-mup`. Its flow
specifications, of both address families, are in the table with
`/flowspec` after the name of the RIB, sorted by address family and then
by the octets of their components; its Link-State objects in the one with
`/link-state`, nodes first, then links, then prefixes, each kind by its
octets, and each object with its `ls_attr`. The
tables of a connection that closed stay in the file.
`prefixes` is sorted, so one `should eventually contain` on the summary line
says what the table holds, no more and no less.

Statistics Reports (RFC 7854 §4.8): `stats` is how many statistics the
report carries, and each follows in the order it was sent, by the name in
STATS below. A statistic kept per address family has the family after its
name: `adj_rib_in_1/1` is the IPv4 unicast Adj-RIB-In. One the station has
no name for is `stat_<type>=<hex>`; one whose length is not its type's
ends the connection as a message that cannot be read.

The last report of each peer, per connection, is in <log-file>.stats, a
line per peer, sorted:

  conn=1 report=192.168.50.2 cluster_list_loops=0 as_path_loops=1
      originator_id_loops=0 adj_rib_in=2 adj_rib_in_1/1=2 tw_updates=0
      tw_prefixes=0 reports=4
  conn=1 report=loc_rib loc_rib=3 loc_rib_1/1=3 reports=4

`report` names the peer as `table` does, without the RIB. `reports` counts
the reports of that peer since its Peer Up. A Peer Up or
a Peer Down of the peer takes its line away: what the file says of a peer
is of the session that is up. A report is a state, not a change, so the
log holds every value a counter went through and this file only the last:
match it to say what a report says now.

A message the station cannot read ends the connection with
`conn=N type=error what=...`.

Trigger file: touching <log-file>.close makes the station close every open
connection, as a station that restarts does. The file is consumed when it
fires, so touching it again fires again.

The station lives as long as its log: it exits once <log-file> is removed,
which is how a feature's Teardown stops it, or is another file, which is a
later run's station having started. A station left over from an earlier run
would otherwise take the trigger file that was meant for this one.

Standard library only. The station sends nothing: BMP is one way.
"""

import ipaddress
import os
import socket
import struct
import sys
import threading
import time

COMMON_HEADER = 6
PER_PEER_HEADER = 42
BGP_HEADER = 19

TYPES = {
    0: "route_monitoring",
    1: "statistics_report",
    2: "peer_down",
    3: "peer_up",
    4: "initiation",
    5: "termination",
    6: "route_mirroring",
}


# Statistics by type: the name, and whether it is kept per address family
# (RFC 7854 §4.8; 14 to 17 are RFC 8671's, of the Adj-RIBs-Out).
STATS = {
    0: ("rejected", False),
    1: ("dup_prefixes", False),
    2: ("dup_withdraws", False),
    3: ("cluster_list_loops", False),
    4: ("as_path_loops", False),
    5: ("originator_id_loops", False),
    6: ("confed_loops", False),
    7: ("adj_rib_in", False),
    8: ("loc_rib", False),
    9: ("adj_rib_in", True),
    10: ("loc_rib", True),
    11: ("tw_updates", False),
    12: ("tw_prefixes", False),
    13: ("dup_updates", False),
    14: ("adj_rib_out_pre", False),
    15: ("adj_rib_out_post", False),
    16: ("adj_rib_out_pre", True),
    17: ("adj_rib_out_post", True),
}
# The length of a statistic's value: a 32-bit counter, a 64-bit gauge, or
# a gauge behind an AFI and a SAFI.
STAT_GAUGES = {7, 8, 14, 15}


class Malformed(Exception):
    pass


def need(data, n, what):
    if len(data) < n:
        raise Malformed(f"short_{what}")


def word(value):
    return str(value).replace(" ", "_").replace("\n", "_")


def tlvs(data, what):
    out = []
    while data:
        need(data, 4, what)
        typ, length = struct.unpack("!HH", data[:4])
        need(data, 4 + length, what)
        out.append((typ, data[4 : 4 + length]))
        data = data[4 + length :]
    return out


def view_of(flags):
    """The RIB of a neighbor the flags of a per-peer header name: the L
    flag (0x40) and the O flag (0x10, RFC 8671 §4)."""
    if flags & 0x10:
        return "out" if flags & 0x40 else "out-pre"
    return "post" if flags & 0x40 else "pre"


def per_peer(data, view=False):
    """The words of a per-peer header: (fields, flags, rest). With `view`
    the L and the O flag of a neighbor are told as `view=…` (view_of)."""
    need(data, PER_PEER_HEADER, "per_peer_header")
    peer_type, flags = data[0], data[1]
    distinguisher = data[2:10]
    if flags & 0x80 and peer_type != 3:
        address = ipaddress.IPv6Address(data[10:26])
    else:
        address = ipaddress.IPv4Address(data[22:26])
    asn, bgp_id, sec, usec = struct.unpack("!I4sII", data[26:42])
    fields = [
        f"peer={address}",
        f"peer_type={peer_type}",
        f"as={asn}",
        f"bgp_id={ipaddress.IPv4Address(bgp_id)}",
        "time=set" if sec or usec else "time=zero",
    ]
    if any(distinguisher):
        fields.append(f"rd={distinguisher.hex()}")
    shown = 0x7F
    if view and peer_type != 3:
        shown = 0x2F
        fields.append(f"view={view_of(flags)}")
    if flags & shown:
        fields.append(f"flags=0x{flags & shown:02x}")
    return fields, flags, data[PER_PEER_HEADER:]


def bgp_pdu(data, what):
    """One BGP message off the front of `data`: (message, rest)."""
    need(data, BGP_HEADER, what)
    if data[:16] != b"\xff" * 16:
        raise Malformed(f"marker_of_{what}")
    (length,) = struct.unpack("!H", data[16:18])
    if length < BGP_HEADER:
        raise Malformed(f"length_of_{what}")
    need(data, length, what)
    return data[:length], data[length:]


def open_fields(pdu, prefix):
    """What an OPEN says: (fields, add_path). The fields are its AS,
    identifier, hold time, capability codes and the families of its
    Multiprotocol capabilities; `add_path` maps a family of its ADD-PATH
    capability (RFC 7911) to the mode."""
    if pdu[18] != 1:
        raise Malformed(f"{prefix}_open_is_type_{pdu[18]}")
    body = pdu[BGP_HEADER:]
    need(body, 10, f"{prefix}_open")
    _version, my_as, hold, bgp_id, opt_len = struct.unpack("!BHH4sB", body[:10])
    params = body[10 : 10 + opt_len]
    asn = my_as
    caps = set()
    families = set()
    add_path = {}
    while len(params) >= 2:
        ptype, plen = params[0], params[1]
        value = params[2 : 2 + plen]
        params = params[2 + plen :]
        if ptype != 2:
            continue
        while len(value) >= 2:
            code, clen = value[0], value[1]
            cval = value[2 : 2 + clen]
            value = value[2 + clen :]
            caps.add(code)
            if code == 65 and clen == 4:
                (asn,) = struct.unpack("!I", cval)
            if code == 1 and clen == 4:
                afi, _reserved, safi = struct.unpack("!HBB", cval)
                families.add((afi, safi))
            if code == 69:
                while len(cval) >= 4:
                    afi, safi, mode = struct.unpack("!HBB", cval[:4])
                    add_path[(afi, safi)] = mode
                    cval = cval[4:]
    fields = [
        f"{prefix}_as={asn}",
        f"{prefix}_id={ipaddress.IPv4Address(bgp_id)}",
        f"{prefix}_hold={hold}",
        f"{prefix}_caps={','.join(str(c) for c in sorted(caps))}",
    ]
    if families:
        fields.append(f"{prefix}_mp={','.join(f'{a}/{s}' for a, s in sorted(families))}")
    if add_path:
        text = ",".join(f"{a}/{s}/{m}" for (a, s), m in sorted(add_path.items()))
        fields.append(f"{prefix}_add_path={text}")
    return fields, add_path


def rd_text(rd):
    """A route distinguisher (RFC 4364 §4.2) as the router shows it."""
    (kind,) = struct.unpack("!H", rd[:2])
    if kind == 0:
        asn, number = struct.unpack("!HI", rd[2:])
        return f"{asn}:{number}"
    if kind == 1:
        (number,) = struct.unpack("!H", rd[6:])
        return f"{ipaddress.IPv4Address(rd[2:6])}:{number}"
    if kind == 2:
        high, low, number = struct.unpack("!HHH", rd[2:])
        return f"{high}.{low}:{number}"
    return rd.hex()


class VpnPrefix:
    """A prefix under a route distinguisher: what tells a VPN route from
    the others of its family (RFC 4364 §4.3.4). Written `[<rd>]<prefix>`;
    it stands where the prefix of a route of another family does."""

    def __init__(self, rd, network):
        self.rd, self.network = bytes(rd), network

    def __eq__(self, other):
        return isinstance(other, VpnPrefix) and (self.rd, self.network) == (
            other.rd,
            other.network,
        )

    def __hash__(self):
        return hash((self.rd, self.network))

    def __str__(self):
        return f"[{rd_text(self.rd)}]{self.network}"


def nlri(data, version, what, add_path=False, labeled=False, vpn=False):
    """The routes of an NLRI field, each (prefix, path identifier), and
    the three octets of the label field of each when the routes are
    `labeled` (RFC 8277 §2.2): length in bits, which counts the label,
    then the label and the octets of the prefix; with `add_path` four
    octets of path identifier come first (RFC 7911 §3), without it the
    identifier is None. The routes of a `vpn` family are labeled, and
    have eight octets of route distinguisher between the label and the
    prefix, which the length counts too (RFC 4364 §4.3.4): the prefix
    of each is a VpnPrefix."""
    size = 4 if version == 4 else 16
    out, labels = [], []
    while data:
        path_id = None
        if add_path:
            need(data, 4, what)
            (path_id,) = struct.unpack("!I", data[:4])
            data = data[4:]
        need(data, 1, what)
        bits, data = data[0], data[1:]
        if labeled or vpn:
            if bits < 24:
                raise Malformed(f"labeled_length_of_{what}")
            need(data, 3, what)
            labels.append(data[:3])
            bits, data = bits - 24, data[3:]
        rd = None
        if vpn:
            if bits < 64:
                raise Malformed(f"vpn_length_of_{what}")
            need(data, 8, what)
            rd, bits, data = data[:8], bits - 64, data[8:]
        octets = (bits + 7) // 8
        if bits > size * 8:
            raise Malformed(f"prefix_length_of_{what}")
        need(data, octets, what)
        raw = data[:octets] + bytes(size - octets)
        prefix = ipaddress.ip_network((raw, bits), strict=False)
        out.append((VpnPrefix(rd, prefix) if vpn else prefix, path_id))
        data = data[octets:]
    return out, labels


class EvpnKey:
    """What tells an EVPN route from the others (RFC 7432 §7): its route
    distinguisher, its route type, and the fields of that type that are
    its key (`octets`). Written `[<rd>]<key>`, the key as the router
    shows it; it stands where the prefix of a route of another family
    does."""

    def __init__(self, rd, kind, octets, text):
        self.rd, self.kind, self.octets, self.text = bytes(rd), kind, bytes(octets), text

    def __eq__(self, other):
        return isinstance(other, EvpnKey) and self.order() == other.order()

    def __hash__(self):
        return hash(self.order())

    def __str__(self):
        return f"[{rd_text(self.rd)}]{self.text}"

    def order(self):
        return (self.rd, self.kind, self.octets)


def evpn_address(data, what):
    """An address behind its length in bits, which is 0 for none, 32 or
    128: the octets of both, the address or None, and what follows."""
    need(data, 1, what)
    bits = data[0]
    if bits not in (0, 32, 128):
        raise Malformed(f"address_of_{bits}_bits_in_{what}")
    end = 1 + bits // 8
    need(data, end, what)
    address = ipaddress.ip_address(data[1:end]) if bits else None
    return data[:end], address, data[end:]


def evpn_label(octets):
    """The three octets of a label field as one number."""
    return int.from_bytes(octets, "big")


def evpn_route(kind, value, what):
    """One EVPN route (RFC 7432 §7, RFC 9136 §3.1, RFC 9251 §9.1): its
    EvpnKey, and what it says beside the key, by name."""
    # The least a route of each type is: what is in front of its first
    # field of no fixed length, or all of it.
    need(value, {1: 25, 2: 33, 3: 13, 4: 19, 5: 34, 6: 13}.get(kind, 8), what)
    rd, rest = value[:8], value[8:]
    extra = {}
    hexes = lambda octets: ":".join(f"{o:02x}" for o in octets)
    if kind == 1:  # Ethernet Auto-Discovery
        if len(value) != 25:
            raise Malformed(f"evpn_type_1_of_{len(value)}_octets")
        esi, tag = rest[:10], rest[10:14]
        extra["label"] = evpn_label(rest[14:17])
        text = f"[1]:[{hexes(esi)}]:[{int.from_bytes(tag, 'big')}]"
        return EvpnKey(rd, kind, esi + tag, text), extra
    if kind == 2:  # MAC/IP Advertisement
        esi, tag, mac_bits, mac = rest[:10], rest[10:14], rest[14], rest[15:21]
        if mac_bits != 48:
            raise Malformed(f"mac_address_of_{mac_bits}_bits")
        raw, address, rest = evpn_address(rest[21:], what)
        if len(rest) not in (3, 6):
            raise Malformed(f"evpn_type_2_with_{len(rest)}_octets_of_labels")
        extra["label"] = evpn_label(rest[:3])
        if len(rest) == 6:
            extra["label2"] = evpn_label(rest[3:])
        if any(esi):
            extra["esi"] = hexes(esi)
        text = f"[2]:[{int.from_bytes(tag, 'big')}]:[48]:[{hexes(mac)}]"
        if address is not None:
            text += f":[{raw[0]}]:[{address}]"
        return EvpnKey(rd, kind, tag + mac + raw, text), extra
    if kind == 3:  # Inclusive Multicast Ethernet Tag
        tag = rest[:4]
        raw, address, rest = evpn_address(rest[4:], what)
        if address is None or rest:
            raise Malformed("evpn_type_3_originator")
        text = f"[3]:[{int.from_bytes(tag, 'big')}]:[{raw[0]}]:[{address}]"
        return EvpnKey(rd, kind, tag + raw, text), extra
    if kind == 4:  # Ethernet Segment
        esi = rest[:10]
        raw, address, rest = evpn_address(rest[10:], what)
        if address is None or rest:
            raise Malformed("evpn_type_4_originator")
        text = f"[4]:[{hexes(esi)}]:[{raw[0]}]:[{address}]"
        return EvpnKey(rd, kind, esi + raw, text), extra
    if kind == 5:  # IP Prefix: both addresses are of one family
        if len(value) not in (34, 58):
            raise Malformed(f"evpn_type_5_of_{len(value)}_octets")
        size = 4 if len(value) == 34 else 16
        esi, tag, bits = rest[:10], rest[10:14], rest[14]
        if bits > size * 8:
            raise Malformed(f"evpn_type_5_prefix_of_{bits}_bits")
        prefix = ipaddress.ip_network((rest[15 : 15 + size], bits), strict=False)
        gateway = ipaddress.ip_address(rest[15 + size : 15 + 2 * size])
        extra["label"] = evpn_label(rest[15 + 2 * size :])
        if not gateway.is_unspecified:
            extra["gw"] = gateway
        if any(esi):
            extra["esi"] = hexes(esi)
        text = f"[5]:[{int.from_bytes(tag, 'big')}]:[{bits}]:[{prefix.network_address}]"
        return EvpnKey(rd, kind, tag + rest[14 : 15 + size], text), extra
    if kind == 6:  # Selective Multicast Ethernet Tag
        tag = rest[:4]
        source_raw, source, rest = evpn_address(rest[4:], what)
        group_raw, group, rest = evpn_address(rest, what)
        router_raw, router, rest = evpn_address(rest, what)
        if group is None or router is None or len(rest) != 1:
            raise Malformed("evpn_type_6_fields")
        if rest[0]:
            extra["flags"] = rest[0]
        text = (
            f"[6]:[{int.from_bytes(tag, 'big')}]:[{source_raw[0]}]:"
            f"[{'*' if source is None else source}]:[{group_raw[0]}]:[{group}]:"
            f"[{router_raw[0]}]:[{router}]"
        )
        return EvpnKey(rd, kind, tag + source_raw + group_raw + router_raw, text), extra
    return EvpnKey(rd, kind, rest, f"[{kind}]:{rest.hex()}"), extra


def evpn_nlri(data, what, add_path=False):
    """The routes of an EVPN NLRI field, each (EvpnKey, path identifier),
    and for each what it says beside its key: a route type, a length,
    and that many octets (RFC 7432 §7), behind four octets of path
    identifier with `add_path`."""
    out, extras = [], []
    while data:
        path_id = None
        if add_path:
            need(data, 4, what)
            (path_id,) = struct.unpack("!I", data[:4])
            data = data[4:]
        need(data, 2, what)
        kind, length = data[0], data[1]
        need(data, 2 + length, what)
        key, extra = evpn_route(kind, data[2 : 2 + length], f"evpn_type_{kind}_of_{what}")
        out.append((key, path_id))
        extras.append(extra)
        data = data[2 + length :]
    return out, extras


# What an EVPN route may say beside its key, in the order it is written.
EVPN_WORDS = ("label", "label2", "esi", "gw", "flags")


def evpn_words(extras):
    """`<name>=<values>` for each field some route of `extras` has: the
    value of each route, `none` for one that has no such field."""
    return [
        f"{name}=" + ",".join(str(extra.get(name, "none")) for extra in extras)
        for name in EVPN_WORDS
        if any(name in extra for extra in extras)
    ]


class MupKey:
    """What tells a MUP route from the others (draft-ietf-bess-mup-safi
    §3.1): the address family it is of, its architecture type, its route
    type, its route distinguisher, and the fields of that type that are
    its key (`octets`). Written as the router shows it, the route type
    and the distinguisher first; it stands where the prefix of a route
    of another family does."""

    def __init__(self, afi, arch, kind, rd, octets, text):
        self.afi, self.arch, self.kind = afi, arch, kind
        self.rd, self.octets, self.text = bytes(rd), bytes(octets), text

    def __eq__(self, other):
        return isinstance(other, MupKey) and self.order() == other.order()

    def __hash__(self):
        return hash(self.order())

    def __str__(self):
        return self.text

    def order(self):
        return (self.rd, self.kind, self.afi, self.arch, self.octets)


# The route types of MUP, as the router names them.
MUP_TYPES = {1: "ISD", 2: "DSD", 3: "ST1", 4: "ST2"}
# The architecture type the router knows: 3GPP-5G.
MUP_3GPP_5G = 1


def mup_prefix(data, afi, what):
    """A prefix of the address family `afi` behind its length in bits:
    the octets of both, the network, and what follows."""
    need(data, 1, what)
    bits, size = data[0], 4 if afi == 1 else 16
    if bits > 8 * size:
        raise Malformed(f"prefix_of_{bits}_bits_in_{what}")
    end = 1 + (bits + 7) // 8
    need(data, end, what)
    address = bytes(data[1:end]).ljust(size, b"\0")
    network = ipaddress.ip_network((address, bits), strict=False)
    return data[:end], network, data[end:]


def mup_route(afi, arch, kind, value, what):
    """One MUP route of the address family `afi` (draft-ietf-bess-mup-safi
    §3.1.1 to §3.1.4): its MupKey, and what it says beside the key, by
    name — the tunnel of a Type 1 Session Transformed route."""
    size = 4 if afi == 1 else 16
    name = MUP_TYPES.get(kind)
    front = "" if arch == MUP_3GPP_5G else f"[arch={arch}]"
    if name is None:
        zero = bytes(8)
        text = f"{front}[{kind}][{rd_text(zero)}][{value.hex()}]"
        return MupKey(afi, arch, kind, zero, value, text), {}
    need(value, 8, what)
    rd, rest = value[:8], value[8:]
    head = f"{front}[{name}][{rd_text(rd)}]"
    extra = {}
    if kind == 1:  # Interwork Segment Discovery: a prefix
        raw, network, rest = mup_prefix(rest, afi, what)
        if rest:
            raise Malformed(f"{len(rest)}_octets_after_{what}")
        return MupKey(afi, arch, kind, rd, raw, f"{head}[{network}]"), extra
    if kind == 2:  # Direct Segment Discovery: an address
        if len(rest) != size:
            raise Malformed(f"{what}_address_of_{len(rest)}_octets")
        return MupKey(afi, arch, kind, rd, rest, f"{head}[{ipaddress.ip_address(rest)}]"), extra
    if kind == 3:  # Type 1 Session Transformed: the UE, and its tunnel
        raw, network, rest = mup_prefix(rest, afi, what)
        need(rest, 5, what)
        (teid,) = struct.unpack("!I", rest[:4])
        extra["teid"], extra["qfi"] = teid, rest[4]
        _, endpoint, rest = evpn_address(rest[5:], what)
        if endpoint is None:
            raise Malformed(f"{what}_without_an_endpoint")
        extra["endpoint"] = endpoint
        if rest:
            _, source, rest = evpn_address(rest, what)
            if source is not None:
                extra["source"] = source
        if rest:
            raise Malformed(f"{len(rest)}_octets_after_{what}")
        return MupKey(afi, arch, kind, rd, raw, f"{head}[ue={network}]"), extra
    # Type 2 Session Transformed: an endpoint and, in the bits of the
    # endpoint length that are past the address, the TEID from its top.
    need(rest, 1 + size, what)
    bits = rest[0]
    if bits > 8 * size + 32:
        raise Malformed(f"endpoint_of_{bits}_bits_in_{what}")
    endpoint = ipaddress.ip_address(rest[1 : 1 + size])
    teid_octets = (max(bits - 8 * size, 0) + 7) // 8
    if len(rest) != 1 + size + teid_octets:
        raise Malformed(f"{what}_of_{len(value)}_octets_for_{bits}_bits")
    teid = int.from_bytes(bytes(rest[1 + size :]).ljust(4, b"\0"), "big")
    text = f"{head}[ep={endpoint}][teid={teid}]"
    if bits != 8 * size + 32:
        text += f"[len={bits}]"
    return MupKey(afi, arch, kind, rd, rest, text), extra


def mup_nlri(data, afi, what, add_path=False):
    """The routes of a MUP NLRI field of the address family `afi`, each
    (MupKey, path identifier), and for each what it says beside its key:
    an architecture type, a route type of two octets, a length, and that
    many octets (draft-ietf-bess-mup-safi §3.1), behind four octets of
    path identifier with `add_path`."""
    out, extras = [], []
    while data:
        path_id = None
        if add_path:
            need(data, 4, what)
            (path_id,) = struct.unpack("!I", data[:4])
            data = data[4:]
        need(data, 4, what)
        arch, kind, length = struct.unpack("!BHB", data[:4])
        need(data, 4 + length, what)
        key, extra = mup_route(afi, arch, kind, data[4 : 4 + length], f"mup_type_{kind}_of_{what}")
        out.append((key, path_id))
        extras.append(extra)
        data = data[4 + length :]
    return out, extras


# What a MUP route may say beside its key, in the order it is written.
MUP_WORDS = ("teid", "qfi", "endpoint", "source")


def mup_words(extras):
    """`<name>=<values>` for each field some route of `extras` has: the
    value of each route, `none` for one that has no such field."""
    return [
        f"{name}=" + ",".join(str(extra.get(name, "none")) for extra in extras)
        for name in MUP_WORDS
        if any(name in extra for extra in extras)
    ]


def mup_tunnel_said(extra):
    """What a withdrawn route says where its tunnel was, when that is not
    zero (None when it is, or when the route has no such fields)."""
    if not extra:
        return None
    endpoint, source = extra["endpoint"], extra.get("source")
    if not (extra["teid"] or extra["qfi"] or int(endpoint) or source is not None):
        return None
    return f"{extra['teid']}/{extra['qfi']}/{endpoint}/{source if source is not None else 'none'}"


class FlowKey:
    """What tells a flow specification from the others (RFC 8955 §4): its
    address family and its components, as their octets. It stands where
    the prefix of a route of another family does."""

    def __init__(self, afi, octets, text):
        self.afi, self.octets, self.text = afi, bytes(octets), text

    def __eq__(self, other):
        return isinstance(other, FlowKey) and self.order() == other.order()

    def __hash__(self):
        return hash(self.order())

    def __str__(self):
        return self.text

    def order(self):
        return (self.afi, self.octets)


# The component types of a flow specification (RFC 8955 §4.2.2, RFC 8956
# §3), as the router names them, and the ones whose operators are those
# of a bitmask.
FLOW_TYPES = {
    1: "dst",
    2: "src",
    3: "proto",
    4: "port",
    5: "dport",
    6: "sport",
    7: "icmp-type",
    8: "icmp-code",
    9: "tcp-flags",
    10: "length",
    11: "dscp",
    12: "fragment",
    13: "flow-label",
}
FLOW_BITMASKS = (9, 12)


def flow_prefix(data, afi, what):
    """A prefix component behind its type, and what follows it: a length
    in bits and the octets it covers (RFC 8955 §4.2.2.1); for IPv6 a
    length, an offset, and the octets of what is between them (RFC 8956
    §3.1)."""
    if afi == 1:
        need(data, 1, what)
        bits = data[0]
        if bits > 32:
            raise Malformed(f"{what}_of_{bits}_bits")
        size = (bits + 7) // 8
        need(data, 1 + size, what)
        address = int.from_bytes(data[1 : 1 + size] + bytes(4 - size), "big")
        network = ipaddress.ip_network((address, bits), strict=False)
        return str(network), data[1 + size :]
    need(data, 2, what)
    bits, offset = data[0], data[1]
    if bits > 128 or offset > bits:
        raise Malformed(f"{what}_of_{bits}_bits_from_{offset}")
    size = (bits - offset + 7) // 8
    need(data, 2 + size, what)
    pattern, rest = data[2 : 2 + size], data[2 + size :]
    if offset:
        return f"{pattern.hex()}/{bits}/off{offset}", rest
    address = int.from_bytes(pattern + bytes(16 - size), "big")
    return str(ipaddress.ip_network((address, bits), strict=False)), rest


def flow_terms(data, bitmask, what):
    """The operators and values of a component behind its type, and what
    follows them: an operator octet — the last of the list, AND with the
    one before, the length of the value, and what to compare by — and a
    value of 1, 2, 4 or 8 octets (RFC 8955 §4.2.1)."""
    text, first = "", True
    while True:
        need(data, 1, what)
        op = data[0]
        size = 1 << ((op >> 4) & 3)
        need(data, 1 + size, what)
        value = int.from_bytes(data[1 : 1 + size], "big")
        if not first:
            text += "&" if op & 0x40 else "|"
        if bitmask:
            text += ("!" if op & 0x02 else "") + ("=" if op & 0x01 else "") + f"0x{value:x}"
        else:
            text += ("<" if op & 0x04 else "") + (">" if op & 0x02 else "")
            text += ("=" if op & 0x01 else "") + str(value)
        data, first = data[1 + size :], False
        if op & 0x80:
            return text, data


def flowspec_nlri(data, afi, what, add_path=False):
    """The flow specifications of an NLRI field of the address family
    `afi`, each (FlowKey, path identifier): a length — of one octet, or of
    two when it is 240 or more, the first nibble all ones — and that many
    octets of components (RFC 8955 §4.1), behind four octets of path
    identifier with `add_path`. The components are in the order of their
    types, each once (§4.2)."""
    out = []
    while data:
        path_id = None
        if add_path:
            need(data, 4, what)
            (path_id,) = struct.unpack("!I", data[:4])
            data = data[4:]
        need(data, 1, what)
        length, head = data[0], 1
        if length >= 0xF0:
            need(data, 2, what)
            length, head = ((data[0] & 0x0F) << 8) | data[1], 2
        need(data, head + length, what)
        value, data = data[head : head + length], data[head + length :]
        text, rest, last = "", value, 0
        while rest:
            kind = rest[0]
            name = FLOW_TYPES.get(kind)
            if name is None:
                raise Malformed(f"flowspec_component_{kind}_in_{what}")
            if kind <= last:
                raise Malformed(f"flowspec_component_{kind}_after_{last}_in_{what}")
            if kind in (1, 2):
                said, rest = flow_prefix(rest[1:], afi, f"flowspec_{name}_of_{what}")
            else:
                said, rest = flow_terms(rest[1:], kind in FLOW_BITMASKS, f"flowspec_{name}_of_{what}")
            text += f"[{name}:{said}]"
            last = kind
        out.append((FlowKey(afi, value, text or "[any]"), path_id))
    return out


class LsKey:
    """What tells a Link-State object from the others (RFC 9552 §5.2):
    its NLRI type and the octets of its NLRI. Written as what it is, the
    protocol it is from and its descriptors; it stands where the prefix
    of a route of another family does."""

    def __init__(self, kind, octets, text):
        self.kind, self.octets, self.text = kind, bytes(octets), text

    def __eq__(self, other):
        return isinstance(other, LsKey) and self.order() == other.order()

    def __hash__(self):
        return hash(self.order())

    def __str__(self):
        return self.text

    def order(self):
        return (self.kind, self.octets)


# The NLRI types of BGP Link-State (RFC 9552 §5.2) and the protocols an
# object may be from (Table 2).
LS_KINDS = {1: "node", 2: "link", 3: "prefix4", 4: "prefix6"}
LS_PROTOCOLS = {
    1: "isis-l1",
    2: "isis-l2",
    3: "ospfv2",
    4: "direct",
    5: "static",
    6: "ospfv3",
    7: "bgp",
}


def ls_tlvs(data, what):
    """The TLVs of a Link-State NLRI or of a BGP-LS Attribute: a type and
    a length of two octets each, and the value (RFC 9552 §5.1)."""
    out = []
    while data:
        need(data, 4, what)
        typ, length = struct.unpack("!HH", data[:4])
        need(data, 4 + length, what)
        out.append((typ, data[4 : 4 + length]))
        data = data[4 + length :]
    return out


def ls_node(value, what):
    """A node as its descriptors name it (RFC 9552 §5.2.1.4)."""
    words = []
    for typ, v in ls_tlvs(value, what):
        if typ == 512 and len(v) == 4:
            words.append(f"as={int.from_bytes(v, 'big')}")
        elif typ == 513 and len(v) == 4:
            words.append(f"ls-id={int.from_bytes(v, 'big')}")
        elif typ == 514 and len(v) == 4:
            words.append(f"area={int.from_bytes(v, 'big')}")
        elif typ == 515 and len(v) in (6, 7):
            system = ".".join(v[at : at + 2].hex() for at in (0, 2, 4))
            words.append(system + (f".{v[6]:02x}" if len(v) == 7 else ""))
        elif typ == 515 and len(v) == 4:
            words.append(str(ipaddress.IPv4Address(v)))
        else:
            words.append(f"{typ}={v.hex()}")
    return ";".join(words)


def ls_object(kind, value, what):
    """One Link-State object of the NLRI type `kind`: the protocol, the
    identifier of the topology, and the descriptors of the type — of the
    node; of the two nodes and of the link; of the node and of the
    prefix (RFC 9552 §5.2)."""
    name = LS_KINDS.get(kind)
    if name is None:
        return LsKey(kind, value, f"[type{kind}][{value.hex()}]")
    need(value, 9, what)
    protocol = LS_PROTOCOLS.get(value[0], f"proto{value[0]}")
    (identifier,) = struct.unpack("!Q", value[1:9])
    text = f"[{name}][{protocol}]" + (f"[id={identifier}]" if identifier else "")
    said = []
    for typ, v in ls_tlvs(value[9:], what):
        if typ in (256, 257):
            text += f"[{ls_node(v, what)}]"
        elif typ == 258 and len(v) == 8:
            said.append("id=%d/%d" % struct.unpack("!II", v))
        elif typ in (259, 260) and len(v) == 4:
            said.append(("if4=" if typ == 259 else "nbr4=") + str(ipaddress.IPv4Address(v)))
        elif typ in (261, 262) and len(v) == 16:
            said.append(("if6=" if typ == 261 else "nbr6=") + str(ipaddress.IPv6Address(v)))
        elif typ == 263 and len(v) == 2:
            said.append(f"mt={int.from_bytes(v, 'big') & 0x0FFF}")
        elif typ == 264 and len(v) == 1:
            said.append(f"ospf-type={v[0]}")
        elif typ == 265 and v:
            # IP Reachability: a length in bits and the octets it covers.
            bits, size = v[0], 4 if kind == 3 else 16
            if bits > 8 * size or len(v) - 1 != (bits + 7) // 8:
                raise Malformed(f"ip_reachability_of_{bits}_bits_in_{len(v) - 1}_octets")
            address = int.from_bytes(v[1:] + bytes(size - len(v) + 1), "big")
            said.append(str(ipaddress.ip_network((address, bits), strict=False)))
        else:
            said.append(f"{typ}={v.hex()}")
    if said:
        text += "[" + ";".join(said) + "]"
    return LsKey(kind, value, text)


def ls_nlri(data, what, add_path=False):
    """The objects of a Link-State NLRI field, each (LsKey, path
    identifier): an NLRI type and a length of two octets each, and that
    many octets (RFC 9552 §5.2), behind four octets of path identifier
    with `add_path`."""
    out = []
    while data:
        path_id = None
        if add_path:
            need(data, 4, what)
            (path_id,) = struct.unpack("!I", data[:4])
            data = data[4:]
        need(data, 4, what)
        kind, length = struct.unpack("!HH", data[:4])
        need(data, 4 + length, what)
        out.append((ls_object(kind, data[4 : 4 + length], f"ls_type_{kind}_of_{what}"), path_id))
        data = data[4 + length :]
    return out


# The families the station reads, by AFI and SAFI: the name an End-of-RIB
# goes by, which is the family's name in the router's configuration — but
# for MUP, whose two address families the router configures under the one
# name `mup`, and which the station tells apart.
FAMILIES = {
    (1, 1): "ipv4",
    (2, 1): "ipv6",
    (1, 4): "label-v4",
    (2, 4): "label-v6",
    (1, 128): "vpnv4",
    (2, 128): "vpnv6",
    (25, 70): "evpn",
    (1, 85): "ipv4-mup",
    (2, 85): "ipv6-mup",
    (1, 133): "flowspec-ipv4",
    (2, 133): "flowspec-ipv6",
    (16388, 71): "link-state",
}
EVPN_FAMILY = (25, 70)
MUP_SAFI = 85
FLOWSPEC_SAFI = 133
LS_FAMILY = (16388, 71)
# The SAFIs whose routes have a label (RFC 8277), and the one whose routes
# have a route distinguisher too.
LABELED_SAFIS = (4, 128)
VPN_SAFI = 128
# What the label field of a withdrawn labeled route says (RFC 8277 §2.4).
WITHDRAWN_LABEL = bytes([0x80, 0x00, 0x00])


def next_hop_text(address):
    """An address as a feature writes it: an IPv4-mapped one (RFC 4798)
    with its IPv4 part dotted, whatever the Python."""
    mapped = getattr(address, "ipv4_mapped", None)
    return f"::ffff:{mapped}" if mapped is not None else str(address)


def update_fields(pdu, add_path=frozenset()):
    """What an UPDATE says, read with 4-octet AS numbers and with path
    identifiers in the families of `add_path`: a dict of `announced`,
    `withdrawn`, `as_path`, `next_hop`, `eor`, the `family` of its routes
    (None for an End-of-RIB), the `labels` of the announced routes of a
    labeled family, and the label fields of the withdrawn ones that are
    not what RFC 8277 has there (`odd_labels`). For EVPN, `details` has
    what each announced route says beside its key, and `odd_labels` the
    label fields of the withdrawn ones that are not zero. For MUP,
    `details` is the same, and `odd_tunnels` has what the withdrawn
    Type 1 routes say where their tunnel was, when it is not zero.
    `ls_attr` is the BGP-LS Attribute, each TLV as `<type>:<hex>`, or
    None when the UPDATE has none."""
    if pdu[18] != 2:
        raise Malformed(f"route_monitoring_pdu_is_type_{pdu[18]}")
    body = pdu[BGP_HEADER:]
    need(body, 2, "update")
    (wlen,) = struct.unpack("!H", body[:2])
    need(body, 2 + wlen + 2, "update")
    v4_ids = (1, 1) in add_path
    withdrawn, _ = nlri(body[2 : 2 + wlen], 4, "withdrawn_routes", v4_ids)
    (alen,) = struct.unpack("!H", body[2 + wlen : 4 + wlen])
    need(body, 4 + wlen + alen, "update")
    attrs = body[4 + wlen : 4 + wlen + alen]
    announced, _ = nlri(body[4 + wlen + alen :], 4, "nlri", v4_ids)
    as_path, next_hop, eor, ls_attr = None, None, None, None
    labels, odd_labels, details, odd_tunnels = [], [], [], []
    # The families the UPDATE has routes of.
    families = {(1, 1)} if withdrawn or announced else set()
    if wlen == 0 and alen == 0 and not announced:
        eor = "ipv4"
    while attrs:
        need(attrs, 3, "attribute")
        flags, code = attrs[0], attrs[1]
        if flags & 0x10:
            need(attrs, 4, "attribute")
            (length,) = struct.unpack("!H", attrs[2:4])
            head = 4
        else:
            length, head = attrs[2], 3
        need(attrs, head + length, "attribute")
        value = attrs[head : head + length]
        attrs = attrs[head + length :]
        if code == 2:  # AS_PATH
            path = []
            while value:
                need(value, 2, "as_path_segment")
                seg, count = value[0], value[1]
                need(value, 2 + 4 * count, "as_path_segment")
                asns = struct.unpack(f"!{count}I", value[2 : 2 + 4 * count])
                text = "_".join(str(a) for a in asns)
                path.append(text if seg == 2 else "{" + text.replace("_", ",") + "}")
                value = value[2 + 4 * count :]
            as_path = "_".join(path) if path else "empty"
        elif code == 3:  # NEXT_HOP
            need(value, 4, "next_hop")
            next_hop = ipaddress.IPv4Address(value[:4])
        elif code == 14:  # MP_REACH_NLRI
            need(value, 5, "mp_reach")
            afi, safi, nh_len = struct.unpack("!HBB", value[:4])
            need(value, 4 + nh_len + 1, "mp_reach")
            nh = value[4 : 4 + nh_len]
            if (afi, safi) not in FAMILIES:
                raise Malformed(f"mp_reach_of_{afi}/{safi}")
            ids = (afi, safi) in add_path
            if safi == FLOWSPEC_SAFI:
                # No next hop (RFC 8955 §4): its length is zero.
                if nh_len:
                    raise Malformed(f"flowspec_next_hop_of_{nh_len}_octets")
                announced += flowspec_nlri(value[5:], afi, "mp_reach", ids)
                families.add((afi, safi))
                continue
            if safi == VPN_SAFI:
                # A VPN address: a distinguisher, which is zero, and the
                # address (RFC 4364 §4.3.2, RFC 4659 §3.2.1, RFC 8950 §3).
                if nh_len not in (12, 24, 48):
                    raise Malformed(f"vpn_next_hop_of_{nh_len}_octets")
                if any(nh[:8]):
                    raise Malformed(f"vpn_next_hop_distinguisher_{nh[:8].hex()}")
                nh, nh_plain = nh[8:], nh_len - 8
                if nh_plain == 40:
                    nh, nh_plain = nh[:16], 16
            else:
                nh_plain = nh_len
            if nh_plain in (16, 32):
                next_hop = next_hop_text(ipaddress.IPv6Address(nh[:16]))
            elif nh_plain == 4:
                next_hop = ipaddress.IPv4Address(nh)
            else:
                raise Malformed(f"mp_reach_next_hop_of_{nh_len}_octets")
            if (afi, safi) == LS_FAMILY:
                announced += ls_nlri(value[4 + nh_len + 1 :], "mp_reach", ids)
                families.add((afi, safi))
                continue
            if (afi, safi) == EVPN_FAMILY or safi == MUP_SAFI:
                field = value[4 + nh_len + 1 :]
                if safi == MUP_SAFI:
                    routes, said = mup_nlri(field, afi, "mp_reach", ids)
                else:
                    routes, said = evpn_nlri(field, "mp_reach", ids)
                announced += routes
                details += said
                families.add((afi, safi))
                continue
            version = 4 if afi == 1 else 6
            routes, bound = nlri(
                value[4 + nh_len + 1 :],
                version,
                "mp_reach",
                ids,
                safi in LABELED_SAFIS,
                safi == VPN_SAFI,
            )
            announced += routes
            labels += [(raw[0] << 12) | (raw[1] << 4) | (raw[2] >> 4) for raw in bound]
            families.add((afi, safi))
        elif code == 15:  # MP_UNREACH_NLRI
            need(value, 3, "mp_unreach")
            afi, safi = struct.unpack("!HB", value[:3])
            if (afi, safi) not in FAMILIES:
                raise Malformed(f"mp_unreach_of_{afi}/{safi}")
            ids = (afi, safi) in add_path
            if (afi, safi) == EVPN_FAMILY:
                gone, said = evpn_nlri(value[3:], "mp_unreach", ids)
                odd_labels += [f"{extra['label']:06x}" for extra in said if extra.get("label")]
            elif safi == MUP_SAFI:
                gone, said = mup_nlri(value[3:], afi, "mp_unreach", ids)
                odd_tunnels += [t for t in map(mup_tunnel_said, said) if t is not None]
            elif safi == FLOWSPEC_SAFI:
                gone = flowspec_nlri(value[3:], afi, "mp_unreach", ids)
            elif (afi, safi) == LS_FAMILY:
                gone = ls_nlri(value[3:], "mp_unreach", ids)
            else:
                gone, unbound = nlri(
                    value[3:],
                    4 if afi == 1 else 6,
                    "mp_unreach",
                    ids,
                    safi in LABELED_SAFIS,
                    safi == VPN_SAFI,
                )
                odd_labels += [raw.hex() for raw in unbound if raw != WITHDRAWN_LABEL]
            if gone:
                withdrawn += gone
                families.add((afi, safi))
            elif alen == head + length and not announced:
                eor = FAMILIES[(afi, safi)]
        elif code == 29:  # BGP-LS Attribute
            ls_attr = ",".join(f"{t}:{v.hex()}" for t, v in ls_tlvs(value, "bgp_ls_attribute"))
    if len(families) > 1:
        raise Malformed("update_of_" + "_and_".join(FAMILIES[f] for f in sorted(families)))
    return {
        "announced": announced,
        "withdrawn": withdrawn,
        "as_path": as_path,
        "next_hop": next_hop,
        "eor": eor,
        "family": families.pop() if families else None,
        "labels": labels,
        "odd_labels": odd_labels,
        "details": details,
        "odd_tunnels": odd_tunnels,
        "ls_attr": ls_attr,
    }


def route_key(route):
    """Where a route stands in its table: by distinguisher when it has
    one, then by prefix — an EVPN route and a MUP route by its type and
    the octets of its key, a flow specification by its address family
    and its components, a Link-State object by what it is and its octets
    — then by path identifier."""
    prefix, path_id = route
    if isinstance(prefix, (EvpnKey, MupKey, FlowKey, LsKey)):
        return prefix.order() + (path_id or 0,)
    rd, network = (prefix.rd, prefix.network) if isinstance(prefix, VpnPrefix) else (b"", prefix)
    return (rd, network.version, int(network.network_address), network.prefixlen, path_id or 0)


def route_text(route):
    prefix, path_id = route
    return str(prefix) if path_id is None else f"{prefix}#{path_id}"


def route_words(key, routes):
    """`key=<prefixes>`, and `path_id=<identifiers>` when they have any."""
    words = [f"{key}=" + ",".join(str(prefix) for prefix, _ in routes)]
    if any(path_id is not None for _, path_id in routes):
        words.append("path_id=" + ",".join(str(path_id) for _, path_id in routes))
    return words


def stats_words(data):
    """The words of the statistics of a Statistics Report: how many, then
    each as `name=value`."""
    need(data, 4, "stats_count")
    (count,) = struct.unpack("!I", data[:4])
    stats = tlvs(data[4:], "stat")
    if len(stats) != count:
        raise Malformed(f"stats_count_{count}_for_{len(stats)}")
    words = [f"stats={count}"]
    for typ, value in stats:
        name, per_family = STATS.get(typ, (None, False))
        if name is None:
            words.append(f"stat_{typ}={value.hex() or 'empty'}")
            continue
        if per_family:
            want, fmt = 11, "!HBQ"
        elif typ in STAT_GAUGES:
            want, fmt = 8, "!Q"
        else:
            want, fmt = 4, "!I"
        if len(value) != want:
            raise Malformed(f"stat_{typ}_of_{len(value)}_octets")
        fields = struct.unpack(fmt, value)
        if per_family:
            afi, safi, routes = fields
            words.append(f"{name}_{afi}/{safi}={routes}")
        else:
            words.append(f"{name}={fields[0]}")
    return words


def peer_of(body):
    """Whose RIBs a per-peer header speaks of: `loc_rib`, or the address
    of the neighbor — with `@` and the distinguisher after it when the
    header has one: the Loc-RIB of a VRF, or the neighbor of one, which
    may have the address of another VRF's."""
    distinguisher = body[2:10]
    instance = f"@{distinguisher.hex()}" if any(distinguisher) else ""
    if body[0] == 3:
        return f"loc_rib{instance}"
    address = str(per_peer(body)[0][0]).split("=", 1)[1]
    return f"{address}{instance}"


def is_loc_rib(peer):
    """Whether `peer`, as peer_of names it, is the Loc-RIB of an
    instance: one table, where a neighbor has two."""
    return peer.split("@", 1)[0] == "loc_rib"


def table_of(body):
    """The name of the table a Route Monitoring message speaks of: a
    Loc-RIB, or one of the RIBs of a neighbor."""
    peer = peer_of(body)
    if is_loc_rib(peer):
        return peer
    return f"{peer}/{view_of(body[1])}"


# What follows the name of a RIB in the name of the table of its labeled
# routes, and in that of its VPN routes.
LABELED = "/label"
VPN = "/vpn"
EVPN = "/evpn"
MUP = "/mup"
FLOWSPEC = "/flowspec"
LINK_STATE = "/link-state"
# The table a family's routes are in, by SAFI: unicast in the RIB's own.
TABLE_OF_SAFI = {4: LABELED, 128: VPN, 70: EVPN, 85: MUP, 133: FLOWSPEC, 71: LINK_STATE}
TABLE_OF_EOR = {
    "label-v4": LABELED,
    "label-v6": LABELED,
    "vpnv4": VPN,
    "vpnv6": VPN,
    "evpn": EVPN,
    "ipv4-mup": MUP,
    "ipv6-mup": MUP,
    "flowspec-ipv4": FLOWSPEC,
    "flowspec-ipv6": FLOWSPEC,
    "link-state": LINK_STATE,
}


def tables_of(peer):
    """The names of every table the station may hold of `peer`: its
    Loc-RIB or its RIBs, each with the table of its labeled routes,
    that of its VPN routes, that of its EVPN routes, that of its MUP
    routes, that of its flow specifications and that of its Link-State
    objects."""
    views = ("pre", "post", "out", "out-pre")
    ribs = [peer] if is_loc_rib(peer) else [f"{peer}/{view}" for view in views]
    others = (LABELED, VPN, EVPN, MUP, FLOWSPEC, LINK_STATE)
    return ribs + [rib + other for other in others for rib in ribs]


def negotiated_add_path(sent, received):
    """The families the neighbor's UPDATEs carry path identifiers in: the
    neighbor (whose OPEN was `received`) offers to send them, and the
    router (whose OPEN was `sent`) to receive them."""
    return frozenset(
        family for family, mode in received.items() if mode & 2 and sent.get(family, 0) & 1
    )


def negotiated_add_path_out(sent, received):
    """The families the UPDATEs the neighbor is sent carry path
    identifiers in: the router offers to send them, and the neighbor to
    receive them."""
    return frozenset(
        family for family, mode in sent.items() if mode & 2 and received.get(family, 0) & 1
    )


def reader_of(body):
    """Whose way of reading UPDATEs a Route Monitoring message is read
    by: the peer's, or — for its Adj-RIB-Out — the peer's with `/out`."""
    peer = peer_of(body)
    return f"{peer}/out" if body[0] != 3 and body[1] & 0x10 else peer


def describe(typ, body, add_path_of=lambda peer: frozenset()):
    """The words of one message, and what it does to what the station
    keeps: None, ("reset", peer, (add_path, add_path_out)), ("update", table, announced,
    withdrawn, as_path, next_hop, eor, said) or ("stats", peer, words);
    `said` has, for each announced route of a family whose routes say
    more than a prefix, the words of it, and is None in another.
    `add_path_of` says which families of a peer's UPDATEs carry path
    identifiers, for a name reader_of gives."""
    name = TYPES.get(typ, f"unknown_{typ}")
    fields = [f"type={name}"]
    action = None
    if typ == 4:  # Initiation
        for t, value in tlvs(body, "initiation_tlv"):
            text = word(value.decode("utf-8", "replace"))
            key = {0: "string", 1: "sys_descr", 2: "sys_name"}.get(t, f"tlv_{t}")
            fields.append(f"{key}={text}")
    elif typ == 5:  # Termination
        for t, value in tlvs(body, "termination_tlv"):
            if t == 1 and len(value) == 2:
                fields.append(f"reason={struct.unpack('!H', value)[0]}")
            elif t == 0:
                fields.append(f"string={word(value.decode('utf-8', 'replace'))}")
            else:
                fields.append(f"tlv_{t}={value.hex()}")
    elif typ == 3:  # Peer Up
        peer, flags, rest = per_peer(body)
        fields += peer
        need(rest, 20, "peer_up")
        if flags & 0x80:
            local = ipaddress.IPv6Address(rest[:16])
        else:
            local = ipaddress.IPv4Address(rest[12:16])
        local_port, remote_port = struct.unpack("!HH", rest[16:20])
        fields += [
            f"local={local}",
            f"local_port={local_port}",
            f"remote_port={remote_port}",
        ]
        sent, rest = bgp_pdu(rest[20:], "sent_open")
        received, rest = bgp_pdu(rest, "received_open")
        sent_fields, sent_add_path = open_fields(sent, "sent")
        rcvd_fields, rcvd_add_path = open_fields(received, "rcvd")
        fields += sent_fields + rcvd_fields
        for t, value in tlvs(rest, "peer_up_tlv"):
            fields.append(f"tlv_{t}={word(value.decode('utf-8', 'replace'))}")
        add_paths = (
            negotiated_add_path(sent_add_path, rcvd_add_path),
            negotiated_add_path_out(sent_add_path, rcvd_add_path),
        )
        action = ("reset", peer_of(body), add_paths)
    elif typ == 2:  # Peer Down
        peer, _flags, rest = per_peer(body)
        fields += peer
        need(rest, 1, "peer_down")
        reason, data = rest[0], rest[1:]
        fields.append(f"reason={reason}")
        if reason in (1, 3):
            pdu, extra = bgp_pdu(data, "notification")
            if pdu[18] != 3 or len(pdu) < BGP_HEADER + 2:
                raise Malformed("peer_down_pdu_is_no_notification")
            if extra:
                raise Malformed("octets_after_the_notification")
            fields.append(f"notification={pdu[19]}/{pdu[20]}")
        elif reason == 2:
            need(data, 2, "fsm_event")
            fields.append(f"fsm_event={struct.unpack('!H', data[:2])[0]}")
        elif reason == 6:  # RFC 9069 §5.3: the Loc-RIB, with its TLVs
            for t, value in tlvs(data, "peer_down_tlv"):
                fields.append(f"tlv_{t}={word(value.decode('utf-8', 'replace'))}")
        action = ("reset", peer_of(body), (frozenset(), frozenset()))
    elif typ == 0:  # Route Monitoring
        peer, _flags, rest = per_peer(body, view=True)
        fields += peer
        pdu, extra = bgp_pdu(rest, "update")
        if extra:
            raise Malformed("octets_after_the_update")
        add_path = add_path_of(reader_of(body))
        update = update_fields(pdu, add_path)
        announced, withdrawn, eor = update["announced"], update["withdrawn"], update["eor"]
        as_path, next_hop = update["as_path"], update["next_hop"]
        # A labeled family, or a VPN one: named, and a table of its own.
        safi = update["family"][1] if update["family"] is not None else None
        labeled = safi in LABELED_SAFIS
        evpn = update["family"] == EVPN_FAMILY
        mup = safi == MUP_SAFI
        link_state = update["family"] == LS_FAMILY
        if labeled or evpn or mup or link_state or safi == FLOWSPEC_SAFI:
            fields.append(f"family={FAMILIES[update['family']]}")
        ls_attr = f"ls_attr={update['ls_attr'] or 'none'}"
        if announced:
            fields += route_words("announce", announced)
            if labeled:
                fields.append("label=" + ",".join(str(label) for label in update["labels"]))
            if evpn:
                fields += evpn_words(update["details"])
            if mup:
                fields += mup_words(update["details"])
            if link_state:
                fields.append(ls_attr)
            fields.append(f"as_path={as_path if as_path is not None else 'none'}")
            fields.append(f"next_hop={next_hop if next_hop is not None else 'none'}")
        if withdrawn:
            fields += route_words("withdraw", withdrawn)
        if update["odd_labels"]:
            fields.append("withdraw_label=" + ",".join(update["odd_labels"]))
        if update["odd_tunnels"]:
            fields.append("withdraw_tunnel=" + ",".join(update["odd_tunnels"]))
        if eor:
            fields.append(f"eor={eor}")
        if not (announced or withdrawn or eor):
            raise Malformed("update_that_says_nothing")
        table = table_of(body) + TABLE_OF_SAFI.get(safi, "") + TABLE_OF_EOR.get(eor, "")
        said = None
        if labeled:
            said = [[f"label={label}"] for label in update["labels"]]
        elif evpn:
            said = [evpn_words([extra]) for extra in update["details"]]
        elif mup:
            said = [mup_words([extra]) for extra in update["details"]]
        elif link_state:
            said = [[ls_attr] for _ in announced]
        action = ("update", table, announced, withdrawn, as_path, next_hop, eor, said)
    elif typ == 1:  # Statistics Report
        peer, _flags, rest = per_peer(body)
        fields += peer
        words = stats_words(rest)
        fields += words
        action = ("stats", peer_of(body), words[1:])
    else:
        fields.append(f"len={len(body)}")
    return fields, action


class Station:
    def __init__(self, log_path):
        # A new file, never the one an earlier run's station still holds.
        try:
            os.unlink(log_path)
        except FileNotFoundError:
            pass
        self.log_path = log_path
        self.log = open(log_path, "x", buffering=1)
        stat = os.fstat(self.log.fileno())
        self.log_id = (stat.st_dev, stat.st_ino)
        self.lock = threading.Lock()
        self.conns = {}
        # (conn, table) -> ({(prefix, path id): (as_path, next_hop, label)},
        #                    {family of an EoR})
        self.tables = {}
        # (conn, peer) -> the families its UPDATEs carry path identifiers in
        self.add_path = {}
        # (conn, peer) -> (reports since its Peer Up, the words of the last)
        self.reports = {}
        self.rib_path = log_path + ".rib"
        self.stats_path = log_path + ".stats"
        # There from the start, and empty: a step may read them before
        # the first route or report arrives.
        for path in (self.rib_path, self.stats_path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            open(path, "x").close()

    def log_is_ours(self):
        try:
            stat = os.stat(self.log_path)
        except OSError:
            return False
        return (stat.st_dev, stat.st_ino) == self.log_id

    def write(self, conn_id, fields, action=None):
        with self.lock:
            self.log.write(f"conn={conn_id} " + " ".join(fields) + "\n")
            self.log.flush()
            if action is not None:
                self.apply(conn_id, action)

    def describe(self, conn_id, typ, body):
        """`describe`, reading a neighbor's UPDATEs as its Peer Up says."""
        with self.lock:
            add_path = {peer: fams for (conn, peer), fams in self.add_path.items() if conn == conn_id}
        return describe(typ, body, lambda peer: add_path.get(peer, frozenset()))

    def replace(self, path, lines):
        """Write a file whole or not at all: a step reads it while it
        changes. Not at all once the log is gone: a Teardown has removed
        the station's files, and a message that was on its way must not
        bring one back."""
        if not self.log_is_ours():
            return
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.write("".join(line + "\n" for line in lines))
        os.replace(tmp, path)

    def write_reports(self):
        self.replace(
            self.stats_path,
            [
                f"conn={conn} report={peer} {' '.join(words)} reports={seen}"
                for (conn, peer), (seen, words) in sorted(self.reports.items())
            ],
        )

    def apply(self, conn_id, action):
        """Do to the tables and the reports what a message says, and write
        them out."""
        if action[0] == "stats":
            _, peer, words = action
            seen, _ = self.reports.get((conn_id, peer), (0, None))
            self.reports[(conn_id, peer)] = (seen + 1, words)
            self.write_reports()
            return
        if action[0] == "reset":
            _, peer, (add_path, add_path_out) = action
            self.add_path[(conn_id, peer)] = add_path
            self.add_path[(conn_id, f"{peer}/out")] = add_path_out
            if self.reports.pop((conn_id, peer), None) is not None:
                self.write_reports()
            dropped = [self.tables.pop((conn_id, name), None) for name in tables_of(peer)]
            if all(table is None for table in dropped):
                return
        else:
            _, table, announced, withdrawn, as_path, next_hop, eor, said = action
            routes, eors = self.tables.setdefault((conn_id, table), ({}, set()))
            for route in withdrawn:
                routes.pop(route, None)
            for at, route in enumerate(announced):
                routes[route] = (as_path, next_hop, said[at] if said else [])
            if eor:
                eors.add(eor)
        lines = []
        for (conn, table), (routes, eors) in sorted(self.tables.items()):
            head = f"conn={conn} table={table}"
            held = sorted(routes, key=route_key)
            lines.append(
                f"{head} routes={len(held)} eor={','.join(sorted(eors)) or 'none'} "
                f"prefixes={','.join(route_text(r) for r in held) or 'none'}"
            )
            for route in held:
                as_path, next_hop, said = routes[route]
                prefix, path_id = route
                ident = "" if path_id is None else f" path_id={path_id}"
                ident += "".join(f" {word}" for word in said)
                hop = "none" if next_hop is None else next_hop
                lines.append(f"{head} route={prefix}{ident} as_path={as_path} next_hop={hop}")
        self.replace(self.rib_path, lines)

    def serve(self, conn_id, sock):
        buf = b""
        try:
            while True:
                while len(buf) >= COMMON_HEADER:
                    version, length, typ = struct.unpack("!BIB", buf[:COMMON_HEADER])
                    if version != 3:
                        raise Malformed(f"version_{version}")
                    if length < COMMON_HEADER:
                        raise Malformed(f"length_{length}")
                    if len(buf) < length:
                        break
                    body, buf = buf[COMMON_HEADER:length], buf[length:]
                    self.write(conn_id, *self.describe(conn_id, typ, body))
                chunk = sock.recv(65536)
                if not chunk:
                    if buf:
                        raise Malformed("closed_inside_a_message")
                    break
                buf += chunk
        except Malformed as e:
            self.write(conn_id, ["type=error", f"what={e}"])
        except OSError:
            pass
        finally:
            with self.lock:
                self.conns.pop(conn_id, None)
            try:
                sock.close()
            except OSError:
                pass
            self.write(conn_id, ["type=closed"])

    def close_all(self):
        with self.lock:
            socks = list(self.conns.values())
        for sock in socks:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    address, port, log_path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    trigger = log_path + ".close"
    try:
        os.unlink(trigger)
    except FileNotFoundError:
        pass

    # First of all, so that a step that reads the log finds it.
    station = Station(log_path)

    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # The address may still be coming up when the feature spawns this.
    deadline = time.monotonic() + 30
    while True:
        try:
            listener.bind((address, port))
            break
        except OSError:
            if time.monotonic() > deadline or not station.log_is_ours():
                raise
            time.sleep(0.2)
    listener.listen(16)
    listener.settimeout(0.2)

    next_id = 1
    while True:
        if not station.log_is_ours():
            return
        if os.path.exists(trigger):
            try:
                os.unlink(trigger)
            except FileNotFoundError:
                pass
            station.close_all()
        try:
            sock, _ = listener.accept()
        except socket.timeout:
            continue
        sock.settimeout(None)
        conn_id, next_id = next_id, next_id + 1
        with station.lock:
            station.conns[conn_id] = sock
        threading.Thread(target=station.serve, args=(conn_id, sock), daemon=True).start()


if __name__ == "__main__":
    main()

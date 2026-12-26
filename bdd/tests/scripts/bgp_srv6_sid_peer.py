#!/usr/bin/env python3
"""Scripted iBGP peer that reads and sends SRv6 service SIDs (RFC 9252).

It is a second opinion on what the DUT puts on the wire: it decodes the
BGP Prefix-SID attribute itself and writes what the SID Structure of every
SRv6 service SID says, which no show command of the DUT does. And it sends
VPNv4 routes with whatever SID Structure a feature asks for.

Flow:
  1. TCP-connect to the DUT, exchange OPENs (IPv6 unicast, VPNv4 with an
     IPv6 next hop, VPNv6, EVPN, MUP) and KEEPALIVEs.
  2. Announce every SPEC given before the "--" separator, one UPDATE each.
  3. Append to OUT one line for each new kind of SID received:
       FAMILY BEHAVIOR lb N ln N fn N arg N tl N
     FAMILY is ipv6, vpnv4, vpnv6, mup or evpn-type-N; BEHAVIOR the name of
     the codepoint; tl the Transposition Length.
  4. When OUT.go appears (consumed), announce every SPEC after the "--".
  5. Exit when the DUT closes the session, or when OUT is removed.

SPEC is PREFIX=SID,BEHAVIOR,LB/LN/FN/ARG: a VPNv4 route of RD LOCAL_AS:300
and route target LOCAL_AS:100, whose whole End.DT46-like SID has the
decimal codepoint BEHAVIOR.

Usage:
  bgp_srv6_sid_peer.py DUT_IP LOCAL_AS ROUTER_ID NEXTHOP OUT \
      [SPEC...] [-- SPEC...]
"""

import ipaddress
import os
import socket
import struct
import sys
import time

MARKER = b"\xff" * 16
MSG_OPEN, MSG_UPDATE, MSG_NOTIFICATION, MSG_KEEPALIVE = 1, 2, 3, 4
CAP_MP, CAP_ENHE, CAP_AS4 = 1, 5, 65
ATTR_MP_REACH, ATTR_PREFIX_SID = 14, 40
HOLDTIME = 90
FAMILIES = {
    (2, 1): "ipv6",
    (1, 128): "vpnv4",
    (2, 128): "vpnv6",
    (25, 70): "evpn",
    (1, 85): "mup",
}
BEHAVIORS = {
    18: "End.DT6",
    20: "End.DT46",
    21: "End.DX2",
    22: "End.DX2V",
    23: "End.DT2U",
    24: "End.DT2M",
}


def bgp_msg(msg_type, body):
    return MARKER + struct.pack("!HB", 19 + len(body), msg_type) + body


def open_msg(local_as, router_id):
    caps = b""
    for afi, safi in FAMILIES:
        caps += bytes([CAP_MP, 4]) + struct.pack("!HBB", afi, 0, safi)
    # RFC 8950: a VPNv4 route may come with an IPv6 next hop.
    caps += bytes([CAP_ENHE, 6]) + struct.pack("!HHH", 1, 128, 2)
    caps += bytes([CAP_AS4, 4]) + struct.pack("!I", local_as)
    opt = bytes([2, len(caps)]) + caps
    body = struct.pack("!BHH4sB", 4, local_as, HOLDTIME,
                       socket.inet_aton(router_id), len(opt)) + opt
    return bgp_msg(MSG_OPEN, body)


def tlv(typ, value):
    return struct.pack("!BH", typ, len(value)) + value


def attr(flags, type_code, value):
    return bytes([flags, type_code, len(value)]) + value


def announce(local_as, nexthop, spec):
    prefix, _, rest = spec.partition("=")
    sid, behavior, parts = rest.split(",")
    lb, ln, fn, arg = (int(n) for n in parts.split("/"))
    structure = tlv(1, bytes([lb, ln, fn, arg, 0, 0]))
    info = (b"\x00" + ipaddress.IPv6Address(sid).packed
            + struct.pack("!BHB", 0, int(behavior), 0) + structure)
    prefix_sid = tlv(5, b"\x00" + tlv(1, info))

    net = ipaddress.ip_network(prefix)
    # Implicit NULL, bottom of stack: the SID is whole.
    label_rd = b"\x00\x00\x31" + struct.pack("!HHI", 0, local_as, 300)
    nlri = (bytes([24 + 64 + net.prefixlen]) + label_rd
            + net.network_address.packed[:(net.prefixlen + 7) // 8])
    nh = b"\x00" * 8 + ipaddress.IPv6Address(nexthop).packed
    reach = struct.pack("!HBB", 1, 128, len(nh)) + nh + b"\x00" + nlri

    attrs = attr(0x40, 1, b"\x00")
    attrs += attr(0x40, 2, b"")
    attrs += attr(0x40, 5, struct.pack("!I", 100))
    attrs += attr(0xC0, 16, struct.pack("!HHI", 0x0002, local_as, 100))
    attrs += attr(0x80, ATTR_MP_REACH, reach)
    attrs += attr(0xC0, ATTR_PREFIX_SID, prefix_sid)
    return bgp_msg(MSG_UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def read_msg(sock):
    """The next message, or None when there is none for a second."""
    try:
        first = sock.recv(1)
    except socket.timeout:
        return None
    if not first:
        raise ConnectionError("peer closed")
    sock.settimeout(30)
    hdr = first + recv_exact(sock, 18)
    length, msg_type = struct.unpack("!HB", hdr[16:19])
    body = recv_exact(sock, length - 19)
    sock.settimeout(1)
    return msg_type, body


def attributes(body):
    pos = 2 + struct.unpack("!H", body[:2])[0]
    end = pos + 2 + struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 2
    out = {}
    while pos < end:
        flags, code = body[pos], body[pos + 1]
        if flags & 0x10:
            length = struct.unpack("!H", body[pos + 2:pos + 4])[0]
            pos += 4
        else:
            length = body[pos + 2]
            pos += 3
        out[code] = body[pos:pos + length]
        pos += length
    return out


def tlvs(data):
    while data:
        typ, length = struct.unpack("!BH", data[:3])
        yield typ, data[3:3 + length]
        data = data[3 + length:]


def sid_lines(body):
    """What the SID Structure of each SRv6 service SID in an UPDATE says."""
    attrs = attributes(body)
    if ATTR_MP_REACH not in attrs or ATTR_PREFIX_SID not in attrs:
        return
    reach = attrs[ATTR_MP_REACH]
    afi, safi, nh_len = struct.unpack("!HBB", reach[:4])
    family = FAMILIES.get((afi, safi), f"{afi}/{safi}")
    if family == "evpn":
        family += f"-type-{reach[5 + nh_len]}"
    for typ, service in tlvs(attrs[ATTR_PREFIX_SID]):
        # SRv6 L3 Service, SRv6 L2 Service.
        if typ not in (5, 6):
            continue
        for sub, info in tlvs(service[1:]):
            if sub != 1:
                continue
            code = struct.unpack("!H", info[18:20])[0]
            name = BEHAVIORS.get(code, str(code))
            parts = [v for t, v in tlvs(info[21:]) if t == 1]
            if not parts:
                yield f"{family} {name} no structure"
                continue
            lb, ln, fn, arg, tl, _to = parts[0]
            yield f"{family} {name} lb {lb} ln {ln} fn {fn} arg {arg} tl {tl}"


def session(dut_ip, local_as, router_id, nexthop, out, now, later):
    sock = socket.create_connection((dut_ip, 179), timeout=10)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(1)
    sock.sendall(open_msg(local_as, router_id))
    seen = set()
    up = False
    last_keepalive = time.time()
    while os.path.exists(out):
        m = read_msg(sock)
        if m and m[0] == MSG_OPEN:
            sock.sendall(bgp_msg(MSG_KEEPALIVE, b""))
        elif m and m[0] == MSG_KEEPALIVE and not up:
            up = True
            for spec in now:
                sock.sendall(announce(local_as, nexthop, spec))
        elif m and m[0] == MSG_NOTIFICATION:
            raise ConnectionError(f"NOTIFICATION {m[1].hex()}")
        elif m and m[0] == MSG_UPDATE:
            for line in sid_lines(m[1]):
                if line not in seen:
                    seen.add(line)
                    with open(out, "a", encoding="ascii") as f:
                        f.write(line + "\n")
        if time.time() - last_keepalive > 20:
            sock.sendall(bgp_msg(MSG_KEEPALIVE, b""))
            last_keepalive = time.time()
        if up and os.path.exists(out + ".go"):
            os.unlink(out + ".go")
            for spec in later:
                sock.sendall(announce(local_as, nexthop, spec))


def main():
    dut_ip, local_as, router_id, nexthop, out = (
        sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5])
    specs = sys.argv[6:]
    split = specs.index("--") if "--" in specs else len(specs)
    now, later = specs[:split], specs[split + 1:]
    for path in (out, out + ".go"):
        if os.path.exists(path):
            os.unlink(path)
    open(out, "w", encoding="ascii").close()
    while os.path.exists(out):
        try:
            session(dut_ip, local_as, router_id, nexthop, out, now, later)
        except (ConnectionError, OSError) as e:
            print(f"session ended ({e}); retrying", flush=True)
            time.sleep(2)


if __name__ == "__main__":
    main()

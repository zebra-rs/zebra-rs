#!/usr/bin/env python3
"""Scripted BGP speaker that pads a prefix with non-zero trailing bits.

A prefix is sent as its length in bits and then as many whole octets as
hold that many bits. When the length is not a multiple of eight the last
octet has bits left over, and RFC 4271 section 4.3 says of them, for the
Withdrawn Routes and for the NLRI alike: "the value of trailing bits is
irrelevant" (RFC 4760 section 5 says the same of the multiprotocol
NLRI). Every router sends them as zero, so a router-to-router topology
cannot show what a receiver does when they are not. This script sends
them set.

Flow:
  1. TCP-connect to the DUT, send OPEN with capabilities MP(1/1), MP(2/1)
     and 4-octet AS, answer its OPEN with a KEEPALIVE, wait for its
     KEEPALIVE.
  2. Announce PREFIX (traditional NLRI field) and PREFIX6 (MP_REACH_NLRI)
     with every trailing bit set.
  3. Keep the session alive and act on trigger files, each consumed
     (unlinked) when it fires:
       <TRIGGER_BASE>.announce_padded   announce, every trailing bit set
       <TRIGGER_BASE>.announce_clean    announce, trailing bits clear, and
                                        with the AS_PATH prepended once:
                                        the path shows which announce
                                        the DUT holds
       <TRIGGER_BASE>.withdraw_padded   withdraw, every other trailing
                                        bit set (a third padding, so it
                                        matches neither announce byte
                                        for byte)
       <TRIGGER_BASE>.withdraw_clean    withdraw, trailing bits clear
     IPv4 is withdrawn in the Withdrawn Routes field, IPv6 in
     MP_UNREACH_NLRI.
  4. Exit when the peer closes the connection (feature teardown stops the
     DUT). The feature wraps the script in `timeout N` as a backstop.

Usage:
  bgp_trailing_bits_send.py DUT_IP LOCAL_AS ROUTER_ID NEXTHOP PREFIX \
      NEXTHOP6 PREFIX6 TRIGGER_BASE
"""

import ipaddress
import os
import socket
import struct
import sys
import time

MARKER = b"\xff" * 16
MSG_OPEN, MSG_UPDATE, MSG_NOTIFICATION, MSG_KEEPALIVE = 1, 2, 3, 4
CAP_MP, CAP_AS4 = 1, 65
ATTR_MP_REACH, ATTR_MP_UNREACH = 14, 15
AFI_IP, AFI_IP6, SAFI_UNICAST = 1, 2, 1
HOLDTIME = 90
TRIGGERS = ("announce_padded", "announce_clean", "withdraw_padded",
            "withdraw_clean")
# The trailing bits each trigger sends, as a pattern for the last octet.
PAD_ONES, PAD_ALTERNATE, PAD_CLEAN = 0xFF, 0x55, 0x00


def bgp_msg(msg_type, body):
    return MARKER + struct.pack("!HB", 19 + len(body), msg_type) + body


def open_msg(local_as, router_id):
    caps = b""
    for afi in (AFI_IP, AFI_IP6):
        caps += bytes([CAP_MP, 4]) + struct.pack("!HBB", afi, 0, SAFI_UNICAST)
    caps += bytes([CAP_AS4, 4]) + struct.pack("!I", local_as)
    opt = bytes([2, len(caps)]) + caps  # one Capabilities optional parameter
    my_as2 = local_as if local_as < 65536 else 23456  # AS_TRANS
    body = struct.pack("!BHH4sB", 4, my_as2, HOLDTIME,
                       socket.inet_aton(router_id), len(opt)) + opt
    return bgp_msg(MSG_OPEN, body)


def peer_open_has_as4(body):
    """Scan the OPEN's optional parameters for the 4-octet-AS capability."""
    opt_len = body[9]
    opts = body[10:10 + opt_len]
    while len(opts) >= 2:
        ptype, plen = opts[0], opts[1]
        pval, opts = opts[2:2 + plen], opts[2 + plen:]
        if ptype != 2:
            continue
        while len(pval) >= 2:
            code, clen = pval[0], pval[1]
            if code == CAP_AS4:
                return True
            pval = pval[2 + clen:]
    return False


def spare_bits(prefix):
    """How many bits of the last octet come after the prefix length."""
    return -ipaddress.ip_network(prefix).prefixlen % 8


def nlri_bytes(prefix, pad):
    """Length octet + the significant octets, trailing bits from `pad`."""
    net = ipaddress.ip_network(prefix)
    nbytes = (net.prefixlen + 7) // 8
    octets = bytearray(net.network_address.packed[:nbytes])
    spare = spare_bits(prefix)
    if spare:
        octets[-1] |= pad & ((1 << spare) - 1)
    return bytes([net.prefixlen]) + bytes(octets)


def attr(flags, type_code, value):
    return bytes([flags, type_code, len(value)]) + value


def update_msg(withdrawn, attrs, nlri=b""):
    body = (struct.pack("!H", len(withdrawn)) + withdrawn
            + struct.pack("!H", len(attrs)) + attrs + nlri)
    return bgp_msg(MSG_UPDATE, body)


def base_attrs(local_as, as4, path_len):
    attrs = attr(0x40, 1, b"\x00")  # ORIGIN = IGP
    asn = struct.pack("!I" if as4 else "!H", local_as)
    # AS_PATH: one AS_SEQUENCE of `path_len` times our AS.
    return attrs + attr(0x40, 2, bytes([2, path_len]) + asn * path_len)


def announce(cfg, pad):
    """One UPDATE for the IPv4 prefix, one for the IPv6 prefix."""
    path_len = 2 if pad == PAD_CLEAN else 1
    v4 = base_attrs(cfg["as"], cfg["as4"], path_len)
    v4 += attr(0x40, 3, socket.inet_aton(cfg["nexthop"]))  # NEXT_HOP
    v6 = base_attrs(cfg["as"], cfg["as4"], path_len)
    nexthop6 = ipaddress.ip_address(cfg["nexthop6"]).packed
    v6 += attr(0x80, ATTR_MP_REACH,
               struct.pack("!HBB", AFI_IP6, SAFI_UNICAST, len(nexthop6))
               + nexthop6 + b"\x00" + nlri_bytes(cfg["prefix6"], pad))
    return (update_msg(b"", v4, nlri_bytes(cfg["prefix"], pad))
            + update_msg(b"", v6))


def withdraw(cfg, pad):
    v6 = attr(0x80, ATTR_MP_UNREACH,
              struct.pack("!HB", AFI_IP6, SAFI_UNICAST)
              + nlri_bytes(cfg["prefix6"], pad))
    return (update_msg(nlri_bytes(cfg["prefix"], pad), b"")
            + update_msg(b"", v6))


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def read_msg(sock):
    hdr = recv_exact(sock, 19)
    if hdr is None:
        return None
    length, msg_type = struct.unpack("!HB", hdr[16:19])
    body = recv_exact(sock, length - 19) if length > 19 else b""
    if length > 19 and body is None:
        return None
    return msg_type, body


def clear_triggers(base):
    """Drop stale trigger files so a crashed prior run cannot fire one."""
    for name in TRIGGERS:
        try:
            os.unlink(f"{base}.{name}")
        except FileNotFoundError:
            pass


def take_trigger(base):
    """Return the name of one fired trigger, consuming it, else None."""
    for name in TRIGGERS:
        path = f"{base}.{name}"
        if os.path.exists(path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            return name
    return None


def session(dut_ip, router_id, cfg, base):
    sock = socket.create_connection((dut_ip, 179), timeout=10)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(30)
    sock.sendall(open_msg(cfg["as"], router_id))
    got_open = False
    while True:
        m = read_msg(sock)
        if m is None:
            raise ConnectionError("peer closed during handshake")
        msg_type, body = m
        if msg_type == MSG_OPEN:
            cfg["as4"] = peer_open_has_as4(body)
            got_open = True
            sock.sendall(bgp_msg(MSG_KEEPALIVE, b""))
        elif msg_type == MSG_KEEPALIVE and got_open:
            break  # Established
        elif msg_type == MSG_NOTIFICATION:
            raise ConnectionError(f"NOTIFICATION in handshake: {body.hex()}")
    print(f"established; announcing {cfg['prefix']} as "
          f"{nlri_bytes(cfg['prefix'], PAD_ONES).hex()} and {cfg['prefix6']} "
          f"as {nlri_bytes(cfg['prefix6'], PAD_ONES).hex()}", flush=True)
    sock.sendall(announce(cfg, PAD_ONES))

    actions = {
        "announce_padded": (announce, PAD_ONES),
        "announce_clean": (announce, PAD_CLEAN),
        "withdraw_padded": (withdraw, PAD_ALTERNATE),
        "withdraw_clean": (withdraw, PAD_CLEAN),
    }
    sock.settimeout(1)
    last_keepalive = time.time()
    while True:
        try:
            m = read_msg(sock)
            if m is None:
                print("peer closed; exiting", flush=True)
                return
            if m[0] == MSG_NOTIFICATION:
                print(f"NOTIFICATION: {m[1].hex()}; exiting", flush=True)
                return
        except socket.timeout:
            pass
        if time.time() - last_keepalive > 20:
            sock.sendall(bgp_msg(MSG_KEEPALIVE, b""))
            last_keepalive = time.time()
        fired = take_trigger(base)
        if fired:
            build, pad = actions[fired]
            print(f"{fired}: {nlri_bytes(cfg['prefix'], pad).hex()} "
                  f"{nlri_bytes(cfg['prefix6'], pad).hex()}", flush=True)
            sock.sendall(build(cfg, pad))


def main():
    dut_ip, local_as, router_id, nexthop, prefix, nexthop6, prefix6, base = (
        sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4],
        sys.argv[5], sys.argv[6], sys.argv[7], sys.argv[8])
    for p in (prefix, prefix6):
        if spare_bits(p) < 2:
            # Fewer than two spare bits and the paddings are not distinct.
            sys.exit(f"{p}: needs a length with at least 2 trailing bits")
    cfg = {"as": local_as, "as4": False, "nexthop": nexthop,
           "prefix": prefix, "nexthop6": nexthop6, "prefix6": prefix6}
    clear_triggers(base)
    # The DUT's neighbor config may not be applied yet when we are spawned
    # (it closes/refuses until then) -- retry the whole handshake.
    deadline = time.time() + 120
    while True:
        try:
            session(dut_ip, router_id, cfg, base)
            return
        except (ConnectionError, OSError) as e:
            if time.time() > deadline:
                print(f"giving up: {e}", file=sys.stderr, flush=True)
                sys.exit(1)
            print(f"session attempt failed ({e}); retrying", flush=True)
            time.sleep(2)


if __name__ == "__main__":
    main()

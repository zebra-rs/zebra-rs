#!/usr/bin/env python3
"""A ping of a UE in a GTP-U tunnel, for a host with no GTP-U of its own.

    gtpu_ping.py <upf> <teid-up> <ue> <destination> <teid-down>

Sends an ICMP Echo Request from <ue> to <destination> in a G-PDU to <upf>,
UDP 2152 to 2152, with the TEID <teid-up>, as a gNB sends what its UE
sends. Then waits for what comes back to UDP 2152 and prints it: the
answer of <destination> is in a G-PDU with the TEID <teid-down>, that of
the gNB, if the tunnel of the UE is there. It exits 0 either way; what it
prints tells (the BDD steps which run a command fail on any other status,
without trying again).
"""

import socket
import struct
import sys


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s & 0xFFFF) + (s >> 16)
    return ~(s + (s >> 16)) & 0xFFFF


def ping(src, dst):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x4242, 1) + b"zebra-rs gtp-u"
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(icmp), 0, 0, 64, 1, 0)
    head += socket.inet_aton(src) + socket.inet_aton(dst)
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return head + icmp


def main():
    upf, ue, dst = sys.argv[1], sys.argv[3], sys.argv[4]
    teid_up, teid_down = int(sys.argv[2], 0), int(sys.argv[5], 0)
    inner = ping(ue, dst)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", 2152))
    s.settimeout(2)
    s.sendto(struct.pack("!BBHI", 0x30, 0xFF, len(inner), teid_up) + inner, (upf, 2152))
    try:
        data, (peer, _) = s.recvfrom(2048)
    except socket.timeout:
        print("no answer")
        return
    flags, kind, _, teid = struct.unpack("!BBHI", data[:8])
    pdu = data[8 + (4 if flags & 0x07 else 0) :]
    if kind != 0xFF or len(pdu) < 28 or pdu[0] >> 4 != 4:
        print(f"from {peer}: GTP-U message {kind}, not an IPv4 packet in a tunnel")
        return
    src, to = socket.inet_ntoa(pdu[12:16]), socket.inet_ntoa(pdu[16:20])
    icmp = pdu[(pdu[0] & 0x0F) * 4 :]
    print(f"from {peer}: TEID {teid:#x}, {src} -> {to}, ICMP type {icmp[0]}")
    if teid == teid_down and icmp[0] == 0 and src == dst and to == ue:
        print("an Echo Reply in the tunnel of the UE")


if __name__ == "__main__":
    main()

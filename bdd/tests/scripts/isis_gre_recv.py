#!/usr/bin/env python3
"""Read the IS-IS frames a GRE tunnel delivers, as a router that runs
IS-IS over GRE reads them, until a Hello, and say whether that router
takes them.

    isis_gre_recv.py IFACE [SYSTEM-ID [SECONDS [OCTETS]]]

Such a router wants two things of a frame on a point-to-point link with
no Ethernet header: protocol type 0x00FE, OSI over GRE (RFC 1701), and
the PDU first, with no LLC header before it. FRR's `isis_recv_pdu_p2p`
is that rule: any other protocol type is a "protocol mismatch", and the
frame is dropped.

Exits 0, printing what it read, at the first point-to-point Hello framed
so, from SYSTEM-ID if one is given (written 0000.0000.0001). Exits 1,
saying what it read instead, at the first IS-IS frame of any kind that
is framed another way, and when no such Hello comes within SECONDS (15).
With OCTETS the Hello must be that long, which a Hello padded to the
tunnel's MTU is: the PDU is the whole payload, with no LLC header to
leave room for.

Frames that are not IS-IS, an IPv6 Router Solicitation for one, are
passed over the way the IS-IS socket filter passes over them: IS-IS is
an LLC frame FE FE 03 whose PDU begins 0x83, or a 0x00FE frame that
begins 0x83.
"""
import socket
import sys
import time

ETH_P_ALL = 0x0003
OSI_OVER_GRE = 0x00FE
PACKET_OUTGOING = 4
P2P_HELLO = 17
# The fixed part of a point-to-point Hello: 8 octets common to every PDU,
# circuit type, source ID (6), holding time (2), PDU length (2), local
# circuit ID.
P2P_HELLO_FIXED = 20


def dotted(octets):
    text = octets.hex()
    return ".".join(text[i : i + 4] for i in range(0, len(text), 4))


def is_isis(protocol, frame):
    llc = len(frame) > 3 and frame[:2] == b"\xfe\xfe" and frame[3] == 0x83
    bare = protocol == OSI_OVER_GRE and frame[:1] == b"\x83"
    return llc or bare


def refused(protocol, frame):
    """Why the frame is not taken, or None when it is."""
    seen = f"protocol type 0x{protocol:04x}, first octets {frame[:4].hex(' ')}"
    if protocol != OSI_OVER_GRE:
        return f"{seen}: the protocol type is not 0x00fe"
    if frame[0] != 0x83:
        return f"{seen}: the PDU is not first"
    return None


def hello_from(frame, source):
    """Whether the PDU is a whole point-to-point Hello, from `source` if
    one is asked for. An LSP or a sequence-numbers PDU is not, and the
    next frame is read."""
    if len(frame) < P2P_HELLO_FIXED or frame[4] & 0x1F != P2P_HELLO:
        return False
    if int.from_bytes(frame[17:19], "big") != len(frame):
        sys.exit(f"a Hello of {len(frame)} octets says it is {frame[17:19].hex()}")
    return source is None or dotted(frame[9:15]) == source


def main():
    if not 2 <= len(sys.argv) <= 5:
        sys.exit(__doc__)
    iface = sys.argv[1]
    source = sys.argv[2] if len(sys.argv) > 2 else None
    deadline = time.monotonic() + float(sys.argv[3] if len(sys.argv) > 3 else 15)
    octets = int(sys.argv[4]) if len(sys.argv) > 4 else None
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL)) as sock:
        sock.bind((iface, ETH_P_ALL))
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                sys.exit(f"no point-to-point Hello on {iface}")
            sock.settimeout(left)
            try:
                frame, (_, protocol, pkttype, _, _) = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if pkttype == PACKET_OUTGOING or not is_isis(protocol, frame):
                continue
            why = refused(protocol, frame)
            if why:
                sys.exit(why)
            if not hello_from(frame, source):
                continue
            if octets is not None and len(frame) != octets:
                sys.exit(f"a Hello of {len(frame)} octets, not {octets}")
            print(
                f"protocol type 0x{protocol:04x}, point-to-point Hello of "
                f"{len(frame)} octets from {dotted(frame[9:15])}"
            )
            return


if __name__ == "__main__":
    main()

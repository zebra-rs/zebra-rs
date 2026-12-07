#!/usr/bin/env python3
"""Send one OSI frame out a GRE tunnel, as a router that runs IS-IS over
GRE does: protocol type 0x00FE, and no LLC header (RFC 1701).

    isis_gre_send.py IFACE short
    isis_gre_send.py IFACE hello SYSTEM-ID

`short` sends a frame of two octets, 0x83 0x1b: all the IS-IS socket
filter asks of a GRE frame is a first octet of 0x83, so this one reaches
the reader, which has to refuse it.

`hello` sends a level-2 point-to-point Hello from SYSTEM-ID (written
0000.0000.0099), area 49.0097, holding time 60 s, three-way state Down.
The receiver lists SYSTEM-ID as a neighbour in Init.

IFACE is a point-to-point GRE device of the namespace this runs in. Such
a device has no link-layer header of its own, and the kernel writes the
protocol the frame is sent with into the GRE header.
"""
import socket
import struct
import sys

OSI_OVER_GRE = 0x00FE


def system_id(text):
    octets = bytes.fromhex(text.replace(".", ""))
    if len(octets) != 6:
        sys.exit(f"{text}: a system ID is six octets")
    return octets


def tlv(code, value):
    return bytes([code, len(value)]) + value


def p2p_hello(source):
    tlvs = b"".join(
        [
            tlv(1, bytes([3, 0x49, 0x00, 0x97])),  # Area Addresses: 49.0097
            tlv(129, bytes([0xCC])),  # Protocols Supported: IPv4
            tlv(132, socket.inet_aton("10.0.99.2")),  # IP Interface Address
            tlv(240, bytes([2]) + struct.pack("!I", 1)),  # Three-way: Down
        ]
    )
    fixed = 20
    return (
        bytes([0x83, fixed, 1, 0, 17, 1, 0, 0])  # P2P IIH
        + bytes([0x02])  # circuit type: level 2 only
        + source
        + struct.pack("!HH", 60, fixed + len(tlvs))  # holding time, PDU length
        + bytes([1])  # local circuit ID
        + tlvs
    )


def main():
    if len(sys.argv) == 3 and sys.argv[2] == "short":
        frame = bytes([0x83, 0x1B])
    elif len(sys.argv) == 4 and sys.argv[2] == "hello":
        frame = p2p_hello(system_id(sys.argv[3]))
    else:
        sys.exit(__doc__)
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM) as sock:
        sent = sock.sendto(frame, (sys.argv[1], OSI_OVER_GRE))
    if sent != len(frame):
        sys.exit(f"sent {sent} of {len(frame)} octets")


if __name__ == "__main__":
    main()

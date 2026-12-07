#!/usr/bin/env python3
"""Ask a LAN neighbour for its whole database, again and again, and count
the LSPs it sends.

    isis_csnp_repeat.py IFACE SYSTEM-ID COUNT INTERVAL-MS WINDOW-MS MIN MAX

Sends COUNT level-2 CSNPs out IFACE, one every INTERVAL-MS, from
SYSTEM-ID (written 0000.0000.0002) and from IFACE's own MAC address: the
router of the namespace this runs in. Each CSNP covers every LSP ID and
lists none, which tells its receiver that the sender holds nothing and
is to be sent every LSP.

Counts the level-2 LSPs that arrive on IFACE from the first CSNP until
WINDOW-MS after it, and fails unless there are MIN to MAX of them: fewer
means the CSNPs were not acted on, more that every one of them was.
"""
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
ALL_L2_ISS = bytes.fromhex("0180c2000015")
LLC = bytes([0xFE, 0xFE, 0x03])
L2_LSP = 20
L2_CSNP = 25
CSNP_FIXED = 33


def system_id(text):
    octets = bytes.fromhex(text.replace(".", ""))
    if len(octets) != 6:
        sys.exit(f"{text}: a system ID is six octets")
    return octets


def csnp(source):
    """A level-2 CSNP from `source` for the whole range of LSP IDs, with
    no LSP entry in it."""
    return (
        bytes([0x83, CSNP_FIXED, 1, 0, L2_CSNP, 1, 0, 0])
        + struct.pack("!H", CSNP_FIXED)  # PDU length: no TLV follows
        + source
        + bytes([0])  # circuit ID of the source
        + bytes(8)  # Start LSP ID
        + bytes([0xFF] * 8)  # End LSP ID
    )


def frame_of(mac, pdu):
    payload = LLC + pdu
    return ALL_L2_ISS + mac + struct.pack("!H", len(payload)) + payload


def is_l2_lsp(frame):
    if len(frame) < 14 + len(LLC) + 8:
        return False
    if int.from_bytes(frame[12:14], "big") > 1500 or frame[14:17] != LLC:
        return False
    pdu = frame[17:]
    return pdu[0] == 0x83 and pdu[4] & 0x1F == L2_LSP


def main():
    if len(sys.argv) != 8:
        sys.exit(__doc__)
    iface = sys.argv[1]
    source = system_id(sys.argv[2])
    count, interval_ms, window_ms, least, most = (int(arg) for arg in sys.argv[3:8])
    with open(f"/sys/class/net/{iface}/address") as f:
        mac = bytes.fromhex(f.read().strip().replace(":", ""))
    frame = frame_of(mac, csnp(source))

    arrivals = []
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)) as sock:
        sock.bind((iface, ETH_P_ALL))
        start = time.monotonic()
        sent = 0
        while True:
            now = time.monotonic()
            if now >= start + window_ms / 1000:
                break
            if sent < count and now >= start + sent * interval_ms / 1000:
                sock.send(frame)
                sent += 1
                continue
            wake = start + window_ms / 1000
            if sent < count:
                wake = min(wake, start + sent * interval_ms / 1000)
            sock.settimeout(max(wake - now, 0.001))
            try:
                received, (_, _, pkttype, _, _) = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if pkttype != PACKET_OUTGOING and is_l2_lsp(received):
                arrivals.append(int((time.monotonic() - start) * 1000))

    report = (
        f"{sent} CSNPs out {iface}, {len(arrivals)} LSPs back, "
        f"at ms {' '.join(str(ms) for ms in arrivals)}"
    )
    if not least <= len(arrivals) <= most:
        sys.exit(f"{report}: not {least} to {most}")
    print(report)


if __name__ == "__main__":
    main()

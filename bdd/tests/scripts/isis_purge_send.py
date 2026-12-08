#!/usr/bin/env python3
"""Send a LAN neighbour an LSP, or the purge of one, with a sequence
number of the sender's choosing.

    isis_purge_send.py IFACE lsp LSP-ID SEQ NAME [zero]
    isis_purge_send.py IFACE purge LSP-ID SEQ [zero | kept NAME]
    isis_purge_send.py IFACE purge-held SYSTEM-ID LSP-ID WAIT-MS
    isis_purge_send.py IFACE expire SYSTEM-ID LSP-ID

A purge is an LSP with no Remaining Lifetime and nothing but its header.
It has the sequence number of the LSP it purges: the router that purges
an LSP whose lifetime has run out is not its source and cannot give it
a new one, and there are routers that purge their own LSPs the same way.

`lsp` sends version SEQ of the level-2 LSP LSP-ID (written
0000.0000.0099.00-00) out IFACE, with a lifetime of 1200 seconds and
NAME as its host name. `purge` sends the purge of that version. The
purge names the source of the LSP as the system that purges it.

Both have the checksum computed over what is sent, unless the last
argument says otherwise: `zero` sends a checksum of zero, and `kept
NAME` sends the purge with the checksum the LSP it purges had when its
host name was NAME, which is what a purge has in ISO 10589 and which
does not check over the purge.

`purge-held` purges an LSP its receiver holds, with the sequence number
the LSP has there. It learns that number first: it sends a CSNP that
lists nothing, from SYSTEM-ID (the router of the namespace this runs
in), and reads LSP-ID among the LSPs that come back. Then it sends the
purge, and waits for a version of LSP-ID with a larger sequence number.
It fails unless one arrives within WAIT-MS: the source of an LSP that
is purged under it originates it again.

`expire` sends an LSP its receiver holds back to it with no Remaining
Lifetime and everything else as it is held: its TLVs, and its checksum,
which is not over the Remaining Lifetime and checks as before. That is
what a router sends that keeps the whole LSP when its lifetime runs
out, and not the header alone (FRR does). It learns the LSP as
`purge-held` does.

Every frame goes out with IFACE's own MAC address.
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
LSP_FIXED = 27
CSNP_FIXED = 33
TLV_AREA_ADDRESSES = 1
TLV_PURGE_ORIGINATOR = 13
TLV_HOSTNAME = 137
AREA = bytes.fromhex("490097")
LIFETIME = 1200


def system_id(text):
    octets = bytes.fromhex(text.replace(".", ""))
    if len(octets) != 6:
        sys.exit(f"{text}: a system ID is six octets")
    return octets


def lsp_id(text):
    octets = bytes.fromhex(text.replace(".", "").replace("-", ""))
    if len(octets) != 8:
        sys.exit(f"{text}: an LSP ID is eight octets")
    return octets


def tlv(kind, value):
    return bytes([kind, len(value)]) + value


def fletcher(data, at):
    """The checksum of `data`, whose two checksum octets at `at` are
    zero (ISO 8473 annex C)."""
    c0 = c1 = 0
    for octet in data:
        c0 = (c0 + octet) % 255
        c1 = (c1 + c0) % 255
    x = ((len(data) - at - 1) * c0 - c1) % 255
    if x <= 0:
        x += 255
    y = 510 - c0 - x
    if y > 255:
        y -= 255
    return bytes([x, y])


def checks(data):
    c0 = c1 = 0
    for octet in data:
        c0 = (c0 + octet) % 255
        c1 = (c1 + c0) % 255
    return c0 == 0 and c1 == 0


def lsp(ident, seq, lifetime, tlvs, checksum=None):
    """A level-2 LSP. Its checksum is over what follows the Remaining
    Lifetime, so a purge has the same kind of checksum as any LSP.
    `checksum` is sent in place of the one computed."""
    length = LSP_FIXED + len(tlvs)
    body = ident + struct.pack("!I", seq) + bytes(2) + bytes([0x03]) + tlvs
    body = body[:12] + fletcher(body, 12) + body[14:]
    if not checks(body):
        sys.exit("the checksum computed does not check")
    if checksum is not None:
        body = body[:12] + checksum + body[14:]
        if checks(body):
            sys.exit(f"the checksum {checksum.hex()} checks: nothing to tell it by")
    return (
        bytes([0x83, LSP_FIXED, 1, 0, L2_LSP, 1, 0, 0])
        + struct.pack("!HH", length, lifetime)
        + body
    )


def named(ident, seq, name, checksum=None):
    """Version `seq` of the LSP `ident`, with a lifetime and `name` as
    its host name."""
    tlvs = tlv(TLV_AREA_ADDRESSES, bytes([len(AREA)]) + AREA) + tlv(TLV_HOSTNAME, name)
    return lsp(ident, seq, LIFETIME, tlvs, checksum)


def purge_of(ident, seq, checksum=None):
    poi = tlv(TLV_PURGE_ORIGINATOR, bytes([1]) + ident[:6])
    return lsp(ident, seq, 0, poi, checksum)


def checksum_of(pdu):
    return pdu[24:26]


def csnp(source):
    """A level-2 CSNP from `source` for every LSP ID, with no LSP entry
    in it."""
    return (
        bytes([0x83, CSNP_FIXED, 1, 0, L2_CSNP, 1, 0, 0])
        + struct.pack("!H", CSNP_FIXED)  # PDU length: no TLV follows
        + source
        + bytes([0])  # circuit ID of the source
        + bytes(8)
        + bytes([0xFF] * 8)
    )


def frame_of(mac, pdu):
    payload = LLC + pdu
    return ALL_L2_ISS + mac + struct.pack("!H", len(payload)) + payload


def l2_lsp_in(frame):
    """(LSP ID, sequence number, lifetime, PDU) of the level-2 LSP in
    `frame`, or None."""
    if len(frame) < 14 + len(LLC) + LSP_FIXED:
        return None
    if int.from_bytes(frame[12:14], "big") > 1500 or frame[14:17] != LLC:
        return None
    pdu = frame[17:]
    if pdu[0] != 0x83 or pdu[4] & 0x1F != L2_LSP:
        return None
    length = int.from_bytes(pdu[8:10], "big")
    lifetime = int.from_bytes(pdu[10:12], "big")
    return pdu[12:20], int.from_bytes(pdu[20:24], "big"), lifetime, pdu[:length]


def await_lsp(sock, ident, wait_ms, wanted):
    """(sequence number, PDU) of the first version of `ident` that
    arrives within `wait_ms` and that `wanted` (sequence number,
    lifetime) holds for, or None."""
    deadline = time.monotonic() + wait_ms / 1000
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        sock.settimeout(left)
        try:
            received, (_, _, pkttype, _, _) = sock.recvfrom(65535)
        except socket.timeout:
            return None
        if pkttype == PACKET_OUTGOING:
            continue
        seen = l2_lsp_in(received)
        if seen and seen[0] == ident and wanted(seen[1], seen[2]):
            return seen[1], seen[3]


def expired(pdu):
    """`pdu`, an LSP, with no Remaining Lifetime and nothing else
    changed."""
    return pdu[:10] + bytes(2) + pdu[12:]


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    iface, what, args = sys.argv[1], sys.argv[2], sys.argv[3:]
    with open(f"/sys/class/net/{iface}/address") as f:
        mac = bytes.fromhex(f.read().strip().replace(":", ""))

    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)) as sock:
        sock.bind((iface, ETH_P_ALL))
        if what == "lsp" and (len(args) == 3 or args[3:] == ["zero"]):
            ident, seq, name = lsp_id(args[0]), int(args[1]), args[2].encode()
            pdu = named(ident, seq, name, bytes(2) if args[3:] else None)
            sock.send(frame_of(mac, pdu))
            print(f"LSP {args[0]} sequence number {seq} checksum {checksum_of(pdu).hex()} out {iface}")
        elif what == "purge" and (len(args) == 2 or args[2:] == ["zero"] or args[2:3] == ["kept"]):
            ident, seq = lsp_id(args[0]), int(args[1])
            checksum = None
            if args[2:] == ["zero"]:
                checksum = bytes(2)
            elif len(args) == 4:
                checksum = checksum_of(named(ident, seq, args[3].encode()))
            elif args[2:]:
                sys.exit(__doc__)
            pdu = purge_of(ident, seq, checksum)
            sock.send(frame_of(mac, pdu))
            print(f"purge of {args[0]} sequence number {seq} checksum {checksum_of(pdu).hex()} out {iface}")
        elif what == "purge-held" and len(args) == 3:
            source, ident, wait_ms = system_id(args[0]), lsp_id(args[1]), int(args[2])
            sock.send(frame_of(mac, csnp(source)))
            learned = await_lsp(sock, ident, 3000, lambda seq, lifetime: lifetime != 0)
            if learned is None:
                sys.exit(f"{args[1]} did not come back for a CSNP that lists nothing")
            held = learned[0]
            sock.send(frame_of(mac, purge_of(ident, held)))
            again = await_lsp(sock, ident, wait_ms, lambda seq, lifetime: seq > held and lifetime != 0)
            if again is None:
                sys.exit(
                    f"{args[1]} purged with its sequence number {held}: "
                    f"not originated again within {wait_ms} ms"
                )
            print(f"{args[1]} purged with its sequence number {held}, originated again with {again[0]}")
        elif what == "expire" and len(args) == 2:
            source, ident = system_id(args[0]), lsp_id(args[1])
            sock.send(frame_of(mac, csnp(source)))
            learned = await_lsp(sock, ident, 3000, lambda seq, lifetime: lifetime != 0)
            if learned is None:
                sys.exit(f"{args[1]} did not come back for a CSNP that lists nothing")
            held, pdu = learned
            if len(pdu) <= LSP_FIXED:
                sys.exit(f"{args[1]} came back with no TLV: nothing to keep")
            sock.send(frame_of(mac, expired(pdu)))
            print(
                f"{args[1]} sent back with no lifetime: sequence number {held}, "
                f"{len(pdu)} octets, {len(pdu) - LSP_FIXED} of them TLVs"
            )
        else:
            sys.exit(__doc__)


if __name__ == "__main__":
    main()

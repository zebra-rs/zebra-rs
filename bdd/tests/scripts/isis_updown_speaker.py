#!/usr/bin/env python3
"""Speak IS-IS to a point-to-point neighbour as a router that sets the
up/down bit, which zebra-rs reads and sets on no prefix itself.

    isis_updown_speaker.py speak IFACE MODE-FILE
    isis_updown_speaker.py set MODE-FILE clear|down

`speak` brings up a point-to-point adjacency at both levels out IFACE,
as the router `x` (0000.0000.0009, area 49.0001), and floods four LSPs:
its own at each level and those of a router `y` (0000.0000.000a) that
is behind it, 10 away. It stops when IFACE goes away, as it does with
the neighbour's namespace, and not before: run it under `timeout`. The
LSPs say the neighbour is 10 away from `x`; the neighbour's routes have
its own metric to `x`.

What the LSPs carry, with the cost each has on top of the cost to its
router:

    prefix                         level 1        level 2
    10.9.9.9/32, 2001:db8:9::9     x, 20 [bit]    x, 5
    10.9.9.10/32, 2001:db8:9::a    -              x, 0 bit; y, 0

`[bit]` is the up/down bit, set while MODE-FILE says `down` and clear
while it says `clear`; `speak` starts with `clear` and writes that to
the file. `bit` is the up/down bit, always set. `set` writes the file,
and `speak` sends new versions of its LSPs within a second.

So the first pair of prefixes is reached at both levels, cheaper at
level 2, with a level-1 route that came down from level 2 or did not.
The second pair is reached at level 2 from two routers: the nearer one
says the prefix came down, the farther one does not.

The sequence numbers start at the time of day in seconds, so that a
second run sends newer LSPs than the first.
"""
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
ALL_ISS = bytes.fromhex("09002b000005")
LLC = bytes([0xFE, 0xFE, 0x03])
P2P_HELLO = 17
L1_LSP = 18
L2_LSP = 20
HELLO_FIXED = 20
LSP_FIXED = 27
TLV_AREA_ADDRESSES = 1
TLV_EXT_IS_REACH = 22
TLV_PROTOCOLS = 129
TLV_IPV4_ADDRESS = 132
TLV_EXT_IP_REACH = 135
TLV_HOSTNAME = 137
TLV_IPV6_ADDRESS = 232
TLV_IPV6_REACH = 236
TLV_THREE_WAY = 240
AREA = bytes.fromhex("490001")
X = bytes.fromhex("000000000009")
Y = bytes.fromhex("00000000000a")
CIRCUIT = 1
HOLD = 10
LIFETIME = 1200
UP, INIT, DOWN = 0, 1, 2
P4, P6 = "10.9.9.9", "2001:db8:9::9"
Q4, Q6 = "10.9.9.10", "2001:db8:9::a"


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


def neighbour(system, metric):
    """One entry of the Extended IS Reachability TLV: no sub-TLV."""
    return system + bytes([0]) + metric.to_bytes(3, "big") + bytes([0])


def ipv4(prefix, metric, down):
    """One entry of the Extended IP Reachability TLV, a /32."""
    control = 32 | (0x80 if down else 0)
    return struct.pack("!IB", metric, control) + socket.inet_aton(prefix)


def ipv6(prefix, metric, down):
    """One entry of the IPv6 Reachability TLV, a /128."""
    control = 0x80 if down else 0
    return struct.pack("!IBB", metric, control, 128) + socket.inet_pton(
        socket.AF_INET6, prefix
    )


def lsp(kind, system, seq, name, neighbours, v4, v6):
    tlvs = (
        tlv(TLV_AREA_ADDRESSES, bytes([len(AREA)]) + AREA)
        + tlv(TLV_PROTOCOLS, bytes([0xCC, 0x8E]))
        + tlv(TLV_HOSTNAME, name)
        + tlv(TLV_EXT_IS_REACH, b"".join(neighbours))
    )
    if v4:
        tlvs += tlv(TLV_EXT_IP_REACH, b"".join(v4))
    if v6:
        tlvs += tlv(TLV_IPV6_REACH, b"".join(v6))
    # From the LSP ID on: the checksum is over what follows the
    # Remaining Lifetime. The last octet of the header says a router
    # of both levels.
    body = system + bytes(2) + struct.pack("!I", seq) + bytes(2) + bytes([0x03]) + tlvs
    body = body[:12] + fletcher(body, 12) + body[14:]
    return (
        bytes([0x83, LSP_FIXED, 1, 0, kind, 1, 0, 0])
        + struct.pack("!HH", LSP_FIXED + len(tlvs), LIFETIME)
        + body
    )


def lsps(seq, down, peer):
    """The four LSPs, at version `seq`. `peer` is the neighbour's system
    ID: `x` reports it, which the neighbour's SPF asks for."""
    x_links = [neighbour(peer, 10), neighbour(Y, 10)]
    y_links = [neighbour(X, 10)]
    return [
        lsp(L1_LSP, X, seq, b"x", x_links, [ipv4(P4, 20, down)], [ipv6(P6, 20, down)]),
        lsp(L1_LSP, Y, seq, b"y", y_links, [], []),
        lsp(
            L2_LSP,
            X,
            seq,
            b"x",
            x_links,
            [ipv4(P4, 5, False), ipv4(Q4, 0, True)],
            [ipv6(P6, 5, False), ipv6(Q6, 0, True)],
        ),
        lsp(L2_LSP, Y, seq, b"y", y_links, [ipv4(Q4, 0, False)], [ipv6(Q6, 0, False)]),
    ]


def hello(state, peer):
    """A point-to-point Hello for both levels. `peer` is the neighbour
    as its last Hello named itself: (system ID, extended circuit ID)."""
    three_way = bytes([state]) + struct.pack("!I", CIRCUIT)
    if peer is not None:
        three_way += peer[0] + peer[1]
    tlvs = (
        tlv(TLV_AREA_ADDRESSES, bytes([len(AREA)]) + AREA)
        + tlv(TLV_PROTOCOLS, bytes([0xCC, 0x8E]))
        + tlv(TLV_IPV4_ADDRESS, socket.inet_aton("10.0.1.9"))
        + tlv(TLV_IPV6_ADDRESS, socket.inet_pton(socket.AF_INET6, "fe80::9"))
        + tlv(TLV_THREE_WAY, three_way)
    )
    return (
        bytes([0x83, HELLO_FIXED, 1, 0, P2P_HELLO, 1, 0, 0])
        + bytes([0x03])  # circuit type: both levels
        + X
        + struct.pack("!HH", HOLD, HELLO_FIXED + len(tlvs))
        + bytes([CIRCUIT])
        + tlvs
    )


def frame(mac, pdu):
    return ALL_ISS + mac + struct.pack("!H", len(LLC) + len(pdu)) + LLC + pdu


def heard(sock):
    """The neighbour of a point-to-point Hello that has come in, as
    (system ID, extended circuit ID, three-way state), or None."""
    try:
        data, address = sock.recvfrom(2048)
    except socket.timeout:
        return None
    if address[2] == PACKET_OUTGOING or data[14:17] != LLC:
        return None
    pdu = data[17:]
    if len(pdu) < HELLO_FIXED or pdu[0] != 0x83 or pdu[4] & 0x1F != P2P_HELLO:
        return None
    system = pdu[9:15]
    at, end = HELLO_FIXED, min(len(pdu), struct.unpack("!H", pdu[17:19])[0])
    while at + 2 <= end:
        kind, length = pdu[at], pdu[at + 1]
        value = pdu[at + 2 : at + 2 + length]
        if kind == TLV_THREE_WAY and length >= 5:
            return (system, value[1:5], value[0])
        at += 2 + length
    return None


def mode(path):
    try:
        with open(path) as file:
            return file.read().strip() == "down"
    except OSError:
        return False


def speak(iface, path):
    with open(path, "w") as file:
        file.write("clear\n")
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    sock.settimeout(0.2)
    mac = sock.getsockname()[4]
    state, peer = DOWN, None
    seq = int(time.time()) & 0x3FFFFFFF
    down = False
    said = flooded = 0.0
    while True:
        got = heard(sock)
        if got is not None:
            # RFC 5303 section 3.2: what the neighbour's state makes
            # of ours.
            peer = (got[0], got[1])
            if got[2] == DOWN:
                state = INIT
            elif got[2] == INIT:
                state = UP
            elif state != DOWN:
                state = UP
        now = time.monotonic()
        wanted = mode(path)
        if wanted != down:
            down, seq, flooded = wanted, seq + 1, 0.0
        try:
            if now - said >= 1.0:
                sock.send(frame(mac, hello(state, peer)))
                said = now
            if state == UP and now - flooded >= 2.0:
                for pdu in lsps(seq, down, peer[0]):
                    sock.send(frame(mac, pdu))
                flooded = now
        except OSError:
            # The link is gone, with the neighbour's namespace.
            return


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "speak":
        speak(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "set" and sys.argv[3] in ("clear", "down"):
        with open(sys.argv[2], "w") as file:
            file.write(sys.argv[3] + "\n")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()

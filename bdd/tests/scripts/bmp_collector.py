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
  conn=1 type=termination reason=4
  conn=1 type=closed

(Each message is one line; the examples are wrapped.) A space inside a value
is written as an underscore. `sent_as` / `rcvd_as` is the AS of the OPEN: the
4-octet AS capability when there is one, the My Autonomous System field when
not. `time=zero` says the per-peer header carries no timestamp.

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


def per_peer(data):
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
    if flags & 0x7F:
        fields.append(f"flags=0x{flags & 0x7f:02x}")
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
    """What an OPEN says: AS, identifier, hold time, capability codes."""
    if pdu[18] != 1:
        raise Malformed(f"{prefix}_open_is_type_{pdu[18]}")
    body = pdu[BGP_HEADER:]
    need(body, 10, f"{prefix}_open")
    _version, my_as, hold, bgp_id, opt_len = struct.unpack("!BHH4sB", body[:10])
    params = body[10 : 10 + opt_len]
    asn = my_as
    caps = set()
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
    return [
        f"{prefix}_as={asn}",
        f"{prefix}_id={ipaddress.IPv4Address(bgp_id)}",
        f"{prefix}_hold={hold}",
        f"{prefix}_caps={','.join(str(c) for c in sorted(caps))}",
    ]


def describe(typ, body):
    name = TYPES.get(typ, f"unknown_{typ}")
    fields = [f"type={name}"]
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
        fields += open_fields(sent, "sent")
        fields += open_fields(received, "rcvd")
        for t, value in tlvs(rest, "peer_up_tlv"):
            fields.append(f"tlv_{t}={word(value.decode('utf-8', 'replace'))}")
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
    elif typ in (0, 1):  # Route Monitoring, Statistics Report
        peer, _flags, rest = per_peer(body)
        fields += peer
        fields.append(f"len={len(rest)}")
    else:
        fields.append(f"len={len(body)}")
    return fields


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

    def log_is_ours(self):
        try:
            stat = os.stat(self.log_path)
        except OSError:
            return False
        return (stat.st_dev, stat.st_ino) == self.log_id

    def write(self, conn_id, fields):
        with self.lock:
            self.log.write(f"conn={conn_id} " + " ".join(fields) + "\n")
            self.log.flush()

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
                    self.write(conn_id, describe(typ, body))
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

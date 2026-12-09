#!/usr/bin/env python3
"""A stub RPKI cache for the BDD features: the server side of RTR
(draft-ietf-sidrops-8210bis for version 2, RFC 8210 for version 1,
RFC 6810 for version 0).

usage: rtr_cache.py <listen-address> <port> <vrp-file> <log-file>
                    [tcp-ao=<prefix>,<send-id>,<recv-id>,<key>]

The cache serves the VRPs and the ASPA records of <vrp-file>, which it
reads again whenever the file changes. A feature steers the cache by
copying another file over it.

With `tcp-ao=` the cache hears the routers inside <prefix> under that
TCP-AO key only (RFC 5925; HMAC-SHA-1-96, the MAC over the TCP options),
and no router of <prefix> without it. <send-id> is the ID the cache
sends, which is the router's recv-id, and <recv-id> the router's send-id.

  # a comment
  session 7                 the Session ID (default 1)
  version 1                 the highest version spoken, with every lower
                            one (default 2)
  timers 120 2 900          Refresh, Retry and Expire of an End of Data
                            of version 1 or 2 (default 3600 600 7200)
  reset                     answer a Serial Query with Cache Reset
  error 1                   answer every query with an Error Report of
                            this code, in the query's version, and close
  mismatch corrupt          answer a Serial Query under another Session ID
                            with Error Report 0 (default: with a Cache
                            Response under its own, which leaves the
                            router to find the mismatch)
  down                      no listener and no connection while it is here
  10.1.0.0/24 24 65001      a VRP: prefix, max-length, origin AS
  2001:db8:1::/48 48 65001
  aspa 64496 64497 64498    an ASPA record: the customer AS and its
                            providers. A router that asks in version 2
                            is sent it; one that asks in a lower version
                            is not

What a change of the file does:

- the VRPs or the ASPA records differ: the serial goes up by one and every
  router that has had an answer is sent a Serial Notify. A Serial Query is
  answered with what changed since the serial it names: for an ASPA record
  that is new or has other providers the record, for one that is gone a
  withdrawal of twelve octets;
- `session` differs: the cache starts over as a restarted one does. Its
  connections are closed, the serial is 1 again and no earlier serial is
  known;
- `version` differs, `down` or `error` appears: the connections are
  closed.

The cache exits when <vrp-file> is removed.

<log-file> has a line per event, for `should eventually contain`:

  state session=7 serial=1 vrps=3 aspas=2
  conn=1 open from=192.168.0.2
  conn=1 recv v2 reset_query
  conn=1 send v2 cache_response session=7 announce=3 withdraw=0 serial=1 aspa_announce=2 aspa_withdraw=0
  conn=1 send v2 serial_notify session=7 serial=2
  conn=1 recv v2 serial_query session=7 serial=1
  conn=1 send v2 cache_reset
  conn=1 send v1 error code=4
  conn=1 recv v2 error code=0 text=Session_ID_8,_not_7:_...
  conn=1 closed

The answer to a query of version 0 or 1 has no ASPA record, and its line
no `aspa_` counts.

A space inside a value is written as an underscore.
"""
import ipaddress
import os
import select
import socket
import struct
import sys
import time

SERIAL_NOTIFY = 0
SERIAL_QUERY = 1
RESET_QUERY = 2
CACHE_RESPONSE = 3
IPV4_PREFIX = 4
IPV6_PREFIX = 6
END_OF_DATA = 7
CACHE_RESET = 8
ERROR_REPORT = 10
ASPA = 11

CORRUPT_DATA = 0
UNSUPPORTED_VERSION = 4
UNSUPPORTED_PDU = 5

POLL = 0.2

# linux/tcp.h
TCP_AO_ADD_KEY = 38


def tcp_ao_add(spec):
    """`struct tcp_ao_add` for `<prefix>,<send-id>,<recv-id>,<key>`."""
    prefix, sndid, rcvid, key = spec.split(",", 3)
    net = ipaddress.ip_network(prefix)
    if net.version == 4:
        addr = struct.pack("=H2x4s120x", socket.AF_INET, net.network_address.packed)
    else:
        addr = struct.pack("=H2x4x16s104x", socket.AF_INET6, net.network_address.packed)
    key = key.encode()
    # alg_name, ifindex, flags, reserved2, prefix, sndid, rcvid, maclen,
    # keyflags, keylen, key.
    return addr + struct.pack(
        "=64siIHBBBBBB80s",
        b"hmac(sha1)",
        0,
        0,
        0,
        net.prefixlen,
        int(sndid),
        int(rcvid),
        12,
        0,
        len(key),
        key,
    )


def header(version, kind, field, length):
    return struct.pack("!BBHI", version, kind, field, length)


def serial_notify(version, session, serial):
    return header(version, SERIAL_NOTIFY, session, 12) + struct.pack("!I", serial)


def cache_response(version, session):
    return header(version, CACHE_RESPONSE, session, 8)


def prefix(version, announce, vrp):
    net, max_len, asn = vrp
    flags = 1 if announce else 0
    body = struct.pack("!BBBB", flags, net.prefixlen, max_len, 0)
    body += net.network_address.packed + struct.pack("!I", asn)
    kind = IPV4_PREFIX if net.version == 4 else IPV6_PREFIX
    return header(version, kind, 0, 8 + len(body)) + body


def aspa(announce, customer, providers):
    """An ASPA PDU (8210bis section 5.12). A withdrawal is the customer AS
    alone."""
    body = struct.pack("!I", customer)
    if announce:
        body += b"".join(struct.pack("!I", asn) for asn in providers)
    flags = 1 if announce else 0
    return struct.pack("!BBBBI", 2, ASPA, flags, 0, 8 + len(body)) + body


def end_of_data(version, session, serial, timers):
    body = struct.pack("!I", serial)
    if version >= 1:
        body += struct.pack("!III", *timers)
    return header(version, END_OF_DATA, session, 8 + len(body)) + body


def cache_reset(version):
    return header(version, CACHE_RESET, 0, 8)


def error_report(version, code, pdu, text):
    text = text.encode()
    body = struct.pack("!I", len(pdu)) + pdu + struct.pack("!I", len(text)) + text
    return header(version, ERROR_REPORT, code, 8 + len(body)) + body


def order(vrp):
    net, max_len, asn = vrp
    return (net.version, int(net.network_address), net.prefixlen, max_len, asn)


class Config:
    """What <vrp-file> says."""

    def __init__(self, text):
        self.session = 1
        self.version = 2
        self.timers = (3600, 600, 7200)
        self.reset = False
        self.corrupt = False
        self.down = False
        self.error = None
        vrps = set()
        aspas = {}
        for line in text.splitlines():
            words = line.split("#", 1)[0].split()
            if not words:
                continue
            if words[0] == "session":
                self.session = int(words[1])
            elif words[0] == "version":
                self.version = int(words[1])
            elif words[0] == "timers":
                self.timers = tuple(int(word) for word in words[1:4])
            elif words[0] == "reset":
                self.reset = True
            elif words[0] == "mismatch":
                self.corrupt = words[1] == "corrupt"
            elif words[0] == "down":
                self.down = True
            elif words[0] == "error":
                self.error = int(words[1])
            elif words[0] == "aspa":
                # In ascending order, as the PDU has them.
                aspas[int(words[1])] = tuple(sorted(int(word) for word in words[2:]))
            else:
                net = ipaddress.ip_network(words[0])
                vrps.add((net, int(words[1]), int(words[2])))
        self.vrps = frozenset(vrps)
        self.aspas = aspas
        # What the cache has, as one value to compare and to keep.
        self.data = (self.vrps, tuple(sorted(aspas.items())))


class Conn:
    def __init__(self, number, sock):
        self.number = number
        self.sock = sock
        self.buf = b""
        # The version of the router's queries, once it has had an answer:
        # a Serial Notify goes to such a connection only.
        self.version = None


class Cache:
    def __init__(self, address, port, log, tcp_ao=None):
        self.address = address
        self.port = port
        self.log_file = log
        self.tcp_ao = tcp_ao
        self.config = None
        self.serial = 0
        # The VRPs and the ASPA records as of each serial of this session.
        self.snapshots = {}
        self.listener = None
        self.conns = {}
        self.count = 0

    def log(self, line):
        self.log_file.write(line + "\n")
        self.log_file.flush()

    def note(self, conn, way, version, what):
        self.log("conn=%d %s v%d %s" % (conn.number, way, version, what))

    # -- the VRP file ------------------------------------------------------

    def load(self, text):
        new = Config(text)
        old = self.config
        self.config = new
        if old is None or new.session != old.session:
            self.close_all()
            self.serial = 1
            self.snapshots = {1: (new.vrps, new.aspas)}
        elif new.data != old.data:
            self.serial += 1
            self.snapshots[self.serial] = (new.vrps, new.aspas)
        if old is not None and (
            new.version != old.version or new.down or (new.error is not None and old.error is None)
        ):
            self.close_all()
        self.log(
            "state session=%d serial=%d vrps=%d aspas=%d%s"
            % (new.session, self.serial, len(new.vrps), len(new.aspas), " down" if new.down else "")
        )
        if old is not None and new.session == old.session and new.data != old.data:
            for conn in list(self.conns.values()):
                if conn.version is not None:
                    self.send(
                        conn,
                        serial_notify(conn.version, new.session, self.serial),
                        conn.version,
                        "serial_notify session=%d serial=%d" % (new.session, self.serial),
                    )

    # -- connections -------------------------------------------------------

    def listen(self):
        family = socket.AF_INET6 if ":" in self.address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if self.tcp_ao is not None:
            # Before the listen: no SYN of the prefix is taken without.
            sock.setsockopt(socket.IPPROTO_TCP, TCP_AO_ADD_KEY, tcp_ao_add(self.tcp_ao))
        try:
            sock.bind((self.address, self.port))
        except OSError:
            # An IPv6 address still in duplicate address detection: tried
            # again at the next round.
            sock.close()
            return
        sock.listen(8)
        self.listener = sock

    def close(self, conn):
        if self.conns.pop(conn.sock, None) is None:
            return
        try:
            conn.sock.close()
        except OSError:
            pass
        self.log("conn=%d closed" % conn.number)

    def close_all(self):
        for conn in list(self.conns.values()):
            self.close(conn)

    def send(self, conn, data, version, what):
        try:
            conn.sock.sendall(data)
        except OSError:
            self.close(conn)
            return
        self.note(conn, "send", version, what)

    def refuse(self, conn, version, code, pdu, text):
        self.send(conn, error_report(version, code, pdu, text), version, "error code=%d" % code)
        self.close(conn)

    # -- the protocol ------------------------------------------------------

    def answer(self, conn, version, since):
        """A Cache Response to End of Data: everything, or with `since`
        what changed after that serial."""
        config = self.config
        now, aspas = config.vrps, config.aspas
        if since is None:
            announce, withdraw = sorted(now, key=order), []
            aspa_announce, aspa_withdraw = sorted(aspas), []
        else:
            was, had = self.snapshots[since]
            announce = sorted(now - was, key=order)
            withdraw = sorted(was - now, key=order)
            # One PDU for a customer AS: its record as it is now, which
            # takes the place of the one the router has, or its
            # withdrawal.
            aspa_announce = sorted(c for c in aspas if had.get(c) != aspas[c])
            aspa_withdraw = sorted(c for c in had if c not in aspas)
        data = cache_response(version, config.session)
        for vrp in withdraw:
            data += prefix(version, False, vrp)
        for vrp in announce:
            data += prefix(version, True, vrp)
        what = "cache_response session=%d announce=%d withdraw=%d serial=%d" % (
            config.session,
            len(announce),
            len(withdraw),
            self.serial,
        )
        if version >= 2:
            # The ASPA PDU is one of version 2.
            for customer in aspa_withdraw:
                data += aspa(False, customer, ())
            for customer in aspa_announce:
                data += aspa(True, customer, aspas[customer])
            what += " aspa_announce=%d aspa_withdraw=%d" % (len(aspa_announce), len(aspa_withdraw))
        data += end_of_data(version, config.session, self.serial, config.timers)
        conn.version = version
        self.send(conn, data, version, what)

    def pdu(self, conn, pdu):
        version, kind, field, _length = struct.unpack("!BBHI", pdu[:8])
        config = self.config
        if kind == ERROR_REPORT:
            (pdu_len,) = struct.unpack("!I", pdu[8:12])
            at = 12 + pdu_len
            (text_len,) = struct.unpack("!I", pdu[at : at + 4])
            text = pdu[at + 4 : at + 4 + text_len].decode(errors="replace")
            self.note(conn, "recv", version, "error code=%d text=%s" % (field, text.replace(" ", "_")))
            self.close(conn)
            return
        serial = None
        if kind == RESET_QUERY:
            self.note(conn, "recv", version, "reset_query")
        elif kind == SERIAL_QUERY:
            (serial,) = struct.unpack("!I", pdu[8:12])
            self.note(conn, "recv", version, "serial_query session=%d serial=%d" % (field, serial))
        else:
            self.note(conn, "recv", version, "pdu_%d" % kind)
        if version > config.version:
            # RFC 8210 §7: a cache that does not speak the version says so
            # in the one it speaks.
            self.refuse(conn, config.version, UNSUPPORTED_VERSION, pdu, "no version above %d" % config.version)
        elif config.error is not None and kind in (RESET_QUERY, SERIAL_QUERY):
            self.refuse(conn, version, config.error, b"", "error %d, as told" % config.error)
        elif kind == RESET_QUERY:
            self.answer(conn, version, None)
        elif kind == SERIAL_QUERY:
            if field != config.session:
                if config.corrupt:
                    self.refuse(conn, version, CORRUPT_DATA, pdu, "Session ID %d is not mine" % field)
                else:
                    self.answer(conn, version, None)
            elif config.reset or serial not in self.snapshots:
                self.send(conn, cache_reset(version), version, "cache_reset")
            else:
                self.answer(conn, version, serial)
        else:
            self.refuse(conn, version, UNSUPPORTED_PDU, pdu, "a cache has no use for it")

    def read(self, conn):
        try:
            data = conn.sock.recv(65536)
        except OSError:
            data = b""
        if not data:
            self.close(conn)
            return
        conn.buf += data
        while conn.sock in self.conns and len(conn.buf) >= 8:
            (length,) = struct.unpack("!I", conn.buf[4:8])
            if length < 8 or length > 65536:
                self.close(conn)
                return
            if len(conn.buf) < length:
                return
            pdu, conn.buf = conn.buf[:length], conn.buf[length:]
            self.pdu(conn, pdu)

    def run(self, vrp_path):
        last = None
        while True:
            try:
                with open(vrp_path) as f:
                    text = f.read()
            except FileNotFoundError:
                return
            if text != last:
                # A file caught half written is read again.
                time.sleep(0.05)
                try:
                    with open(vrp_path) as f:
                        again = f.read()
                except FileNotFoundError:
                    return
                if again != text:
                    continue
                last = text
                self.load(text)
            if self.config.down and self.listener is not None:
                self.listener.close()
                self.listener = None
            elif not self.config.down and self.listener is None:
                self.listen()
            socks = list(self.conns)
            if self.listener is not None:
                socks.append(self.listener)
            if not socks:
                time.sleep(POLL)
                continue
            readable, _, _ = select.select(socks, [], [], POLL)
            for sock in readable:
                if sock is self.listener:
                    accepted, peer = sock.accept()
                    self.count += 1
                    conn = Conn(self.count, accepted)
                    self.conns[accepted] = conn
                    self.log("conn=%d open from=%s" % (conn.number, peer[0]))
                elif sock in self.conns:
                    self.read(self.conns[sock])


def main():
    if len(sys.argv) not in (5, 6):
        sys.exit(__doc__)
    address, port, vrp_path, log_path = sys.argv[1:5]
    tcp_ao = None
    if len(sys.argv) == 6:
        if not sys.argv[5].startswith("tcp-ao="):
            sys.exit(__doc__)
        tcp_ao = sys.argv[5][len("tcp-ao=") :]
    with open(log_path, "w") as log:
        cache = Cache(address, int(port), log, tcp_ao)
        try:
            cache.run(vrp_path)
        finally:
            cache.close_all()
    try:
        os.remove(log_path)
    except OSError:
        pass


if __name__ == "__main__":
    main()

# BGP Monitoring Protocol (BMP)

BMP (RFC 7854) lets a **monitoring station** follow a router's BGP
without logging in to ask. The router opens a TCP session to the station
and reports, as it happens, which neighbors are up, what each side said
in its OPEN, and how each session ended. A station such as OpenBMP,
goBMP or pmacct turns that into a history of the network's BGP sessions.

The session is one way. The router sends; whatever the station sends is
read and thrown away. A station cannot change anything on the router.

```
router bgp {
  bmp {
    target collector1 {
      address 192.0.2.10;
      port 5000;
    }
  }
}
```

> **What is sent today.** The session itself and the neighbors' sessions:
> Initiation, Termination, Peer Up and Peer Down. Routes (Route
> Monitoring), counters (Statistics Reports) and the neighbors of a VRF
> are not sent yet. A station that draws a table of routes from BMP shows
> the neighbors and no routes.

## Targets

A `target` is one monitoring station, under a name of your choosing.
Several targets run side by side, each with its own session, and one
that is slow or down does not hold up another.

| Statement | Default | |
| --- | --- | --- |
| `address <ip>` | none | The station, IPv4 or IPv6. |
| `port <1-65535>` | none | The TCP port the station listens on. BMP has no well-known port. |
| `source-address <ip>` | chosen by the kernel | The address the session is opened from. It must be of the family of `address`. |
| `min-retry <1-3600>` | 30 | Seconds before the first new attempt after a failure. |
| `max-retry <1-86400>` | 720 | The longest wait between attempts, in seconds. |

A target is dialed once it has both `address` and `port`; until then it
is `idle`. The router always connects to the station. It does not listen
for one.

The session is opened from the default VRF.

## What the station is told

**Initiation**, first on every session: the router's name (sysName) and
what it runs (sysDescr). The name is `router bgp hostname`, else `system
hostname`, else the host's own name; the description is the zebra-rs
version, as `zebra-rs 26.12.2 (0a1b2c3)`. If the name changes while the
session is up, a second Initiation says so.

**Peer Up**, for each neighbor of the default instance whose session is
Established — numbered, on an interface (`interface-neighbor`), or
dynamic. Right after the Initiation the station gets one for every
session that is already up, then one whenever a session comes up. It
carries:

- the neighbor's address, AS number and BGP identifier;
- when the session came up;
- the local address and both TCP ports of the session;
- the OPEN the router sent and the OPEN the neighbor sent, octet for
  octet. From these a station reads the capabilities the two agreed on.
  When two connections to a neighbor collide (RFC 4271 section 6.8), the
  OPENs are those of the connection the session runs on.

**Peer Down**, when a session reported up ends, with why:

| Reason | Meaning | When |
| --- | --- | --- |
| 1 | The router closed the session and sent a NOTIFICATION. The NOTIFICATION follows. | Hold timer expired, a malformed UPDATE, `maximum-prefix` exceeded. |
| 2 | The router closed the session and sent no NOTIFICATION. The FSM event (RFC 4271 section 8.1) follows. | `clear bgp`, `enabled false`, a deleted neighbor, a configuration change that resets the session, BFD or the interface going down: event 2, ManualStop. |
| 3 | The neighbor closed the session with a NOTIFICATION. The NOTIFICATION follows. | |
| 4 | The neighbor closed the session and sent no NOTIFICATION. | The connection was closed or lost. |

zebra-rs resets a session it clears or shuts down by closing the
connection, with no NOTIFICATION. That is why those are reason 2, and
why a station sees reason 4 for a session a zebra-rs neighbor cleared.

**Termination**, last on a session the router closes on purpose:

| Reason | When |
| --- | --- |
| 0, administratively closed | `address`, `port` or `source-address` changed. The router connects again at once, to the new station. |
| 2, out of resources | The station did not keep up (below). |
| 4, permanently administratively closed | The target was deleted. The router does not connect again. |

## When the session fails

BMP has no way to resume. A new session starts from nothing: the
Initiation, then a Peer Up for every session that is up.

The first attempt after a failure waits `min-retry`. Each one after that
waits twice as long, up to `max-retry`. A session that lasted a minute
or more was a working one, and the wait starts at `min-retry` again
after it. A station that accepts the connection and drops it is
therefore not dialed in a loop.

A connection attempt gives up after 30 seconds. TCP keepalives are sent
on an idle session, so a station that vanished is noticed while there is
nothing to tell it.

## A station that does not keep up

The router never waits for a station. What a session has not yet been
sent sits in a queue of 65,536 events, each a reference to data BGP
already holds. If the queue fills, the session is closed and counted as
an overrun; a Termination with reason 2 is sent first, if the station
takes it within two seconds. The station is dialed again after the wait,
which an overrun never shortens, and is told everything again. A slow
station costs a bounded amount of memory and no BGP convergence time.

## Changing a target

- `min-retry` and `max-retry` take effect without touching the session.
- `address`, `port` or `source-address` closes the session with a
  Termination and opens one to the new station at once.
- `delete router bgp bmp target <name>` closes it for good.

## Show

`show bgp bmp` lists the targets:

```
Peers reported up: 2

BMP target collector1
  State: up for 01:02:05
  Monitoring station: 192.0.2.10 port 5000
  Local endpoint: 192.0.2.1:40000
  Retry: 30 to 720 seconds
  Sessions: 2 opened, 1 failed connects, 0 overruns
  Last close: 1d01h01m ago, the monitoring station closed the connection
  Sent: 2 initiation, 3 peer up, 1 peer down, 0 termination, 512 octets
  Queued: 0
```

- **State** is `idle` (no `address` or no `port`), `connecting`,
  `waiting` (with the seconds until the next attempt) or `up`.
- **Peers reported up** is the number of Established sessions a station
  is told of.
- **Sessions**, **Sent** and **Last close** count from when the target
  was configured, across its sessions.
- **Queued** is what the current session has not been sent yet. It is 0
  on a station that keeps up.

With `-j` / `--json` the same is an object with `peers_up` and a
`targets` array, the times in whole seconds.

## Tracing

`router bgp tracing bmp` logs each session to a station as it opens and
as it closes, with the reason. An overrun is logged as a warning whether
or not tracing is on. See [Conditional Tracing](ch-02-10-bgp-tracing.md).

## Coming from FRR

| FRR | zebra-rs |
| --- | --- |
| `bmp targets NAME` | `bmp target NAME` |
| `bmp connect HOST port P min-retry A max-retry B` | `address HOST`, `port P`, `min-retry`, `max-retry` |
| `bmp connect … source-interface IFNAME` | `source-address <ip>`: an address, not an interface |
| `bmp monitor …`, `bmp stats interval`, `bmp mirror`, `bmp listener` | not yet |

FRR takes `min-retry` and `max-retry` in milliseconds. zebra-rs takes
seconds.

# Command Line Options

The `zebra-rs` daemon is configured at startup by a small set of command
line options. Running `zebra-rs --help` prints the authoritative list;
this chapter explains what each option does and how they interact.

## Quick reference

| Option | Short | Argument | Default | Purpose |
|---|---|---|---|---|
| `--yang-path` | `-y` | `PATH` | search order (below) | Directory the YANG schema is loaded from |
| `--config-file` | `-c` | `FILENAME` | search order (below) | Configuration file loaded at startup |
| `--feature` | | `[MODULE:]FEATURE` | none | Turn on an optional part of the schema; repeatable |
| `--daemon` | `-d` | — | foreground | Detach and run in the background |
| `--log-output` | | `stdout \| syslog \| file` | `stdout` | Where log records are written |
| `--log-file` | | `PATH` | `./zebra-rs.log` | Log file path when `--log-output=file` |
| `--log-format` | | `terminal \| json \| elasticsearch` | `terminal` | Log record serialization |
| `--no-nhid` | | — | off | Embed nexthops in routes instead of using nexthop IDs (kernels < 5.3) |
| `--pid-file` | | `PATH` | `/var/run/zebra-rs.pid` (daemon mode) | Write the process ID to this file |
| `--check-config` | | `FILENAME` | — | Check a configuration file and exit; nothing is started |
| `--check-format` | | `text \| json` | `text` | Report format of `--check-config` |
| `--dump-schema` | | — | off | Print the configuration schema as JSON and exit; nothing is started |
| `--vty-socket` | | `unix:NAME \| unix:/PATH \| tcp:HOST:PORT` | `unix:zebra-rs/vty` | Management (VTY gRPC) listen address |

## `-c`, `--config-file FILENAME`

Loads a configuration file at startup and commits it as the running
configuration. When omitted, the daemon looks for `zebra-rs.conf` in the
following locations, in order:

1. `~/.zebra-rs/zebra-rs.conf`, if it exists
2. `/etc/zebra-rs/zebra-rs.conf` (the default load/save target)

This is the load *and* save target, so when neither exists the daemon
still defaults to the system path. Passing `--config-file` overrides both
the *load* and *save* target, so the `load` and `save` commands in the
`configure` mode also operate on the file you named.

The file format is detected automatically from its first meaningful
line, mirroring the `vtyctl apply -f FILENAME` handler. Any of the four
configuration representations is accepted:

- **CLI** — the Cisco-style indented block format (`show running-config`).
- **JSON** — a JSON document of the configuration tree.
- **YAML** — a YAML document of the configuration tree.
- **set/delete** — a flat list of `set …` / `delete …` statements
  (exactly what `show running-config formal` prints).

In the CLI format a value is written as it is, `^65002_` or `a,b`, unless
it holds a `;`, `{` or `}`, or one of its words begins with `"` or `#`.
Such a value goes in double quotes, with `\"` for a quote and `\\` for a
backslash inside them:

```
as-path-set PATHS {
  members {
    ^65002_;
    "^[0-9]{5}$";
  }
}
```

`save` writes the file back in the format it was loaded in, so the round
trip preserves your choice. A file that carried no configuration at
startup — missing, empty, or comment-only like the shipped
`zebra-rs.conf` — has no format to preserve, and saves in the **CLI**
format. To convert a
config file, name a format: `save { cli | formal | json | yaml }` writes
that one and keeps the file in it from then on (see
[Show Config Commands](ch-06-02-show-config-commands.md)).

The four formats are interchangeable; see
[Show Config Commands](ch-06-02-show-config-commands.md) for examples of
each. The same configuration expressed in every format:

```
# CLI
system {
  hostname r1;
  router-id 10.0.0.1;
}
```

```yaml
# YAML
system:
  hostname: r1
  router-id: 10.0.0.1
```

```json
{ "system": { "hostname": "r1", "router-id": "10.0.0.1" } }
```

```
# set/delete
set system hostname r1
set system router-id 10.0.0.1
```

```sh
zebra-rs --config-file /etc/zebra-rs/zebra-rs.conf
zebra-rs -c /etc/zebra-rs/startup.yaml
```

An empty (or comment-only) file is loaded as an empty configuration. If
the document references a key the YANG schema does not recognize, the
file is rejected as a whole — no partial configuration is applied — and
the offending key is reported on the error log so a typo cannot silently
leave a half-applied configuration.

## `-y`, `--yang-path PATH`

Sets the directory the YANG schema is loaded from. The schema defines
every available configuration and show command, so the daemon cannot
start without it. When `--yang-path` is not given (or the path does not
exist), the following locations are tried in order:

1. `--yang-path` argument, if the path exists
2. `~/.zebra-rs/yang`
3. `/usr/share/zebra-rs/yang` (`make install` and Debian package layout)

Startup aborts if none resolve. The schemas are program data, so both
`make install` and the `.deb` place them under `/usr/share`, and a bare
`zebra-rs` on a package host resolves them without a flag.

## `--feature [MODULE:]FEATURE`

Turns on an optional part of the schema. The commands of a feature exist
only while the daemon runs with it, and the flag can be given several
times. A bare name refers to the `zebra-features` module.

`--feature insomnia` adds the trees that the separate insomnia daemon
enforces: `firewall`, `vpn`, `vrrp` and `service` (the DHCP server and
relay), with their show commands. The insomnia package ships a systemd
drop-in that sets the flag. `--feature iso` is its old name; it still
works, with a warning at startup.

`--feature sonic` is for a SONiC device, where CONFIG_DB holds the
device's configuration. It adds the `sonic` configuration subtree, whose
schema is SONiC's own YANG models, and lets a process copy CONFIG_DB into
it: what is running under `sonic` is that copy. The subtree is edited in
the candidate like the rest of the configuration. `compare config-db`
prints the pending edits as the JSON Patch that SONiC's `config
apply-patch` takes, and `commit` hands that patch to a writer process on
the device and is made when the writer has written it; with no writer
connected the commit is refused. `save` leaves the subtree out, and
`rollback` keeps it as CONFIG_DB has it. The models are read from a
directory named `sonic` under the YANG path; without them the flag is
reported at startup and there is no `sonic` subtree.

With the flag the VRF devices of the namespace are SONiC's, and
zebra-rs makes, removes and sweeps none of them: see
[VRF devices found at startup](#vrf-devices-found-at-startup).

The flag also changes how the whole configuration is read and written,
because SONiC's models need it: a list is addressed by all its keys, a
`pattern` is matched against the whole of a value, and in the block
format a `#` inside a statement is part of a value, not the start of a
comment. Without the flag all of that is unchanged, and the daemon does not serve the
interface a writer of CONFIG_DB uses.
`docs/design/sonic-junos-style-config.md` has the design.

`--feature sdplane` is for a router whose data plane is sdplane, which
reads the kernel's routes and forwards in their place. It adds
`segment-routing sid-interface <name>`, which installs the local SRv6
SIDs that have no outgoing interface on the named interface, where they
are on the `sr0` dummy by default. It also installs an End.DX4 or
End.DX6 SID on the interface its next hop is on, with that leaf or
without it. See
[The device of a local SID](ch-04-00-srv6.md#the-device-of-a-local-sid).

The DHCP *client* is not among them. `interface <name> ipv4 address
dhcp`, `ipv6 address autoconf`, `ipv6 address dhcpv6` and their options
are there without any flag, and so is the use of the name servers they
learn: see [DHCP Client](ch-00-10-dhcp-client.md).

### System host name

`system hostname` names the router inside zebra-rs: the vty prompt,
`show hostname`, the host name the DHCP client sends, and the name IS-IS
(TLV 137) and BGP (the FQDN capability) advertise when they have no
hostname of their own configured. With `--feature insomnia` zebra-rs owns
the configuration of the whole system, and the name also becomes the
system's own:

- the kernel host name, which `hostname` and `uname -n` print, changes
  when the commit ends;
- `/etc/hostname` is rewritten, so the name holds from the start of the
  next boot.

`delete system hostname` gives the system back the name it had before
zebra-rs first changed it; zebra-rs keeps that name in
`/var/lib/zebra-rs/system/hostname.json`. The same happens at the next
start when the line was removed from the configuration file while
zebra-rs was stopped.

Only a zebra-rs in the default network namespace does this. One started
with `ip netns exec` shares the host's name with every other namespace
and leaves it alone, and so does one that is not root. `show hostname`
then says why the name was not applied (see
[Show Commands](ch-06-03-show-commands.md)).

The name is applied when it is committed and when zebra-rs starts. A name
somebody sets by hand afterwards (`hostnamectl hostname …`) stays until
then. `/etc/hosts` is not edited: where neither systemd-resolved nor
`libnss-myhostname` resolves the local name, `sudo` warns that it cannot
resolve the host. The insomnia package recommends `libnss-myhostname` for
this reason; without it, add the new name to `/etc/hosts`.

A host name is at most 64 characters, in labels of letters, digits and
hyphens separated by single dots. A commit refuses anything else, with or
without the feature.

## `--check-config FILENAME`

Checks a configuration file as a commit would, and exits. No protocol is
started, no socket is opened and nothing in the kernel is touched, so it
runs without privileges, beside a running daemon or on another machine
such as a CI runner. The file is in any of the formats `--config-file`
takes, and `-` reads standard input:

```sh
zebra-rs --check-config zebra-rs.conf
generate-config | zebra-rs --check-config -
```

The exit status is the answer:

| Status | Meaning |
|---|---|
| 0 | The file is valid |
| 1 | The file has problems, which are printed |
| 2 | Nothing was checked: the file cannot be read, `--yang-path` is no directory, or the schema does not have a `--feature` that was given |

```
$ zebra-rs --check-config r1.yaml
r1.yaml:5: router bgp global: unknown key `asn`
```

`--check-format json` prints the same for a program:

```json
{"file":"r1.yaml","valid":false,"problems":[{"line":5,"command":null,"message":"router bgp global: unknown key `asn`"}]}
```

The schema is the one `--yang-path` and `--feature` select. Give the check
the features the daemon runs with, or what they add is reported as unknown.

In a file in the block format, the check also reports what the daemon loads
without an error: a statement without its `;`, a block that is not closed,
and a `"` that no other on the line closes.

## `--dump-schema`

Prints the configuration schema as JSON, and exits: every container, list,
leaf, key, type, range, pattern, enumeration and choice, as the daemon
resolves them, with the `--feature` flags that were given. It is for
programs that generate configuration or typed models of it. The document has
the `zebra_rs_version` it came from, and its exit status is 2 when the
schema is not the one asked for, as above.

```sh
zebra-rs --dump-schema > schema.json
```

## `-d`, `--daemon`

Detaches from the controlling terminal and runs in the background. The
current working directory is preserved across the fork, so relative
paths passed to `--yang-path`, `--config-file`, or `--pid-file` resolve
the same way they would in the foreground. In daemon mode the process ID
is written to `/var/run/zebra-rs.pid` unless `--pid-file` overrides it.

The command returns as soon as the daemon is in the background, with
exit status 0, and the daemon's standard output and standard error are
`/dev/null` from then on. What goes wrong after that is not seen by
whoever started it: the YANG schema is not found, the pid file cannot be
written, the VTY address is taken by a daemon that is already running.
Such a start ends with an error in the log, and the daemon exits. A
second daemon in a network namespace that has one:

```
2026-12-08T00:28:47.007158Z ERROR zebra-rs/src/main.rs:232: zebra-rs failed to start: abstract VTY socket '@zebra-rs/vty' is already in use.
Another zebra-rs daemon is likely running in this network namespace.
```

One given a pid file in a directory that does not exist:

```
2026-12-08T00:28:47.482845Z ERROR zebra-rs/src/main.rs:232: zebra-rs failed to start: Failed to write PID to /nonexistent/zebra-rs.pid: No such file or directory (os error 2)
```

So a daemon needs a log to write to. With `--log-output=stdout`, the
default, it has none, its standard output being `/dev/null`: start a
daemon with `--log-output=syslog` or `--log-output=file`. When the
daemon is not there after a start, look for `failed to start` in the
log.

In the foreground the same failure is in the log and on standard error
both, and the exit status is 1.

Releases up to v26.12.2 wrote a failed start to standard error only, and
set the log up after the pid file was written: a daemon that did not
start left no line anywhere.

BDD coverage: `daemon_start_failure` — a second daemon in a namespace
that has one, and a daemon whose pid file cannot be written, each read
from the log file.

## `--pid-file PATH`

Writes the process ID to `PATH` on startup. This is useful for service
managers and for the test harness to locate and stop the daemon. In
`--daemon` mode it replaces the default `/var/run/zebra-rs.pid`.

## Stopping zebra-rs

SIGINT and SIGTERM both stop zebra-rs in order. Before it exits, with
status 0, it takes back what nothing would find again after it:

- its VRF devices, and the routes it installed in their tables: every
  VRF of the configuration, whether zebra-rs made the device in this run
  or found it in the kernel when it started (see
  [VRF devices found at startup](#vrf-devices-found-at-startup));
- the bridge and VXLAN devices it set up;
- its MPLS label routes, and the EVPN entries it put in the bridge
  forwarding tables.

SIGKILL ends it at once, and all of that stays in the kernel. The next
start takes it over: the routes as the protocols learn them again, the
VRF devices as described [below](#vrf-devices-found-at-startup).

`systemctl stop zebra-rs` sends both signals: the unit's
`ExecStop=/bin/kill -INT`, and systemd's own SIGTERM as soon as that
command has returned. The second signal does not cut short what the
first began, and neither does a third: once it is stopping, zebra-rs
ignores them.

Releases up to v26.12.2 stopped in order at SIGINT only, and SIGTERM
ended the process at once, behind a SIGINT as well. A plain `kill` and a
`systemctl stop` both left the VRF devices behind.

BDD coverage: `vrf_delete_routes` — a daemon stopped by SIGINT, by
SIGTERM, and by the two together takes the VRF it created with it.

## VRF devices found at startup

zebra-rs takes every VRF device of its network namespace as its own. A
VRF is a `vrf NAME` of the configuration, and zebra-rs makes its device.

A daemon that is killed, or that crashes, leaves its VRF devices in the
kernel, each with its table and its interfaces. The next start finds
them, and:

- **Their tables are taken.** A VRF made afterwards is given the lowest
  table that no VRF device has.
- **A device the configuration names is used as it is**, with the table
  it has. From then on it is a VRF like one made in this run: it goes
  when the VRF is deleted, and when zebra-rs is stopped.
- **A device no configuration names is removed** when the leftovers of
  the earlier run are swept, `--leftover-sweep-time` seconds after the
  start (120 by default). The routes zebra-rs left in its table go with
  it, and its interfaces are back in the global table. Until then it
  stays as it was left, so a configuration that is applied after the
  start finds its VRFs in place. A daemon that is stopped before the
  sweep removes it then.

A VRF device made by hand is treated the same way:

- Named in the configuration, it is used with the table it was made on,
  and it goes when zebra-rs stops. The next start makes the VRF's device
  itself, on the lowest free table: a table chosen by hand does not
  outlast a stop.
- Not named, it goes at the sweep after the next start.

So zebra-rs is not to be run in a network namespace where another
program keeps VRF devices of its own, such as a management VRF the
system's network configuration sets up: zebra-rs removes a VRF device
its configuration does not name.

`--feature sonic` is the exception. On a SONiC device the `bgp`
container is in the host's network namespace, and every VRF device
there is SONiC's: `vrfmgrd` makes one for each row of CONFIG_DB's `VRF`
and `VNET` tables and numbers its table, and the host's network
configuration makes the management VRF. With the flag zebra-rs takes
the VRF devices as another program's:

- **None is a leftover.** Nothing is listed at startup and nothing is
  removed at the sweep.
- **None is made.** A `vrf NAME` of the configuration is the device of
  that name when there is one. When there is none the VRF waits, and is
  added when the kernel reports the device.
- **None is removed**, when the VRF is deleted or when zebra-rs stops.
  What zebra-rs installed in the VRF's table is withdrawn, as always.
- **Its table is left as it is**: no unreachable default is put at its
  end, and zebra-rs gives out no table numbers.
- **A device its owner removes** takes the VRF out here as a deleted VRF
  goes, and the VRF waits for the device again.

A device made by hand while zebra-rs runs can hold the table zebra-rs
would give out next. The kernel refuses a second VRF on a table
(`net.vrf.strict_mode`, which zebra-rs turns on), and zebra-rs takes the
table after it. A kernel that lacks the knob does not refuse: there the
two VRFs would share the table, so make no VRF device by hand while
zebra-rs runs.

Releases up to v26.12.2 left a VRF device they found in the kernel
alone, whoever had made it:

- It was not removed at a stop, even if the daemon itself had made it
  before it was killed. After one kill, no later stop removed it.
- A device no configuration named any more stayed, with its interfaces
  in it.
- Its table was given out again. The VRF that was given it was not made:
  the log had `vrf_add(NAME, table=N) error: … Device or resource busy`,
  and nothing tried again.

BDD coverage: `vrf_leftover_device` — after a kill, a VRF of another
name is made on the next table, the device no configuration names goes
at the sweep and its interface is back in the global table, a device
that is named again goes when the daemon is stopped, and a table the
kernel refuses is passed over. `vrf_unreachable_default` — a device made
by hand before the start is used with its table and goes when the daemon
stops.

## `--vty-socket ADDRESS`

Sets the address the management interface (the VTY gRPC server that
`vtyctl` connects to) listens on. Three forms are accepted:

- `unix:NAME` — a Linux abstract unix-domain socket (the default,
  `unix:zebra-rs/vty`).
- `unix:/PATH` — a filesystem unix-domain socket; a name starting with
  `/` selects this form. A stale socket file left by a dead daemon is
  removed and rebound; a live one refuses startup, matching the
  abstract socket's `EADDRINUSE`. `unix:@NAME` forces the abstract
  interpretation even when NAME starts with `/`.
- `tcp:HOST:PORT` — a TCP endpoint.

Running several daemons on one host — for example in test namespaces —
requires giving each a distinct `--vty-socket`.

## `--no-nhid`

Disables the use of kernel nexthop IDs and instead embeds the nexthop
directly in each route. Nexthop ID objects require Linux kernel 5.3 or
newer; set this flag on older kernels.

## Logging options

`--log-output`, `--log-file`, and `--log-format` control where log
records go and how they are serialized. These are covered in detail in
[Logging Configuration](ch-03-00-logging-overview.md); the quick summary
is:

- `--log-output stdout|syslog|file` selects the destination
  (default `stdout`).
- `--log-file PATH` names the file when `--log-output=file`
  (default `./zebra-rs.log`).
- `--log-format terminal|json|elasticsearch` selects the record format
  (default `terminal`).

# SONiC with zebra-rs, step by step: build the image, boot it, configure it

*zebra-rs 26.11.4 · SONiC master (Debian 13) · November 2026 · DRAFT*

> **Draft note.** All output below is from a SONiC **virtual switch**.
> Nothing here has been run on hardware. The source is published: the
> `zebra-rs-container` branch of `zebra-rs/sonic-buildimage`, which pins
> a commit of zebra-rs's `main`.

SONiC runs its routing stack in one container, named `bgp`. Today that
container holds FRR. This guide replaces it with **zebra-rs**: one Rust
process in place of FRR's five daemons, with a YANG-based configuration
that is edited in a candidate and applied with `commit`.

You will:

1. build a SONiC virtual switch image with zebra-rs as its routing stack;
2. boot two switches in QEMU and bring up eBGP between them;
3. look at what runs where;
4. connect to zebra-rs's shell, `vty`;
5. follow a route from BGP to the ASIC;
6. change the switch's configuration, VLANs and ports included, with
   `set` and `commit`.

Nothing below the `bgp` container changes. `fpmsyncd`, `orchagent`,
`syncd` and SAI are SONiC's own, untouched.

## What you are building

```mermaid
flowchart LR
  subgraph host["SONiC host"]
    cli["SONiC CLI<br/>show / config"]
    cdb[("CONFIG_DB")]
    gcu["config apply-patch<br/>(Generic Config Updater)"]
    writer["zebra-rs-configdb-writer<br/>(systemd service)"]
    appl[("APPL_DB")]
    orch["orchagent"]
    asic[("ASIC_DB")]
    syncd["syncd / SAI"]
  end
  subgraph bgp["bgp container: docker-fpm-zebra-rs"]
    cfgd["bgpcfgd<br/>zebra-rs backend + mirror"]
    zrs["zebra-rs<br/>BGP, RIB, FIB, config"]
    vty["vty shell"]
    fpm["fpmsyncd"]
  end
  cli --> cdb
  cdb -- "BGP tables, as zebra-rs config" --> cfgd
  cdb -- "every table, as the sonic subtree" --> cfgd
  cfgd --> zrs
  vty -- "set / commit" --> zrs
  zrs -- "JSON Patch" --> writer --> gcu --> cdb
  zrs -- "FPM, TCP 2620" --> fpm --> appl --> orch --> asic --> syncd
```

Three things connect zebra-rs to the rest of SONiC:

| Seam | With FRR | With zebra-rs |
|---|---|---|
| Routes to the ASIC | zebra's `dplane_fpm_sonic` plugin | an FPM tee inside zebra-rs's FIB layer |
| CONFIG_DB to the daemon | `bgpcfgd` renders FRR config | `bgpcfgd` renders zebra-rs config, and mirrors every table |
| `show` commands and monitors | `vtysh` | `vtysh` is zebra-rs's client, answering in FRR's JSON schema |

## Before you start

You need one Linux machine that can build SONiC and run KVM guests.

| | What we used | Notes |
|---|---|---|
| OS | Ubuntu 24.04 | any distribution SONiC's build supports |
| CPU | 32 cores | the build runs 8 jobs in this guide |
| Memory | 62 GB | each guest takes 4 GB |
| Disk | about 150 GB free | the build tree reaches 116 GB |
| Docker | 29.1 | your user must be in the `docker` group |
| QEMU | 8.2, with KVM | `/dev/kvm` must be usable by your user |

Install the build prerequisites that SONiC's own README lists, then
check them:

```bash
sudo apt install -y git make python3-pip qemu-system-x86 qemu-utils
pip3 install --user j2cli           # SONiC's Makefiles call `j2`
sudo modprobe overlay
docker run --rm hello-world         # works without sudo?
ls -l /dev/kvm
```

## Step 1: Get the source

The zebra-rs work lives on a branch of a fork of `sonic-buildimage`.

```bash
git clone -b zebra-rs-container https://github.com/zebra-rs/sonic-buildimage
cd sonic-buildimage
make init                           # fetches every submodule
```

`make init` takes a while: SONiC is some fifty git submodules, several
of them large.
zebra-rs is one of them, at `src/sonic-zebra-rs/zebra-rs`, pinned to a
commit like any other:

```console
$ git -C src/sonic-zebra-rs/zebra-rs log --oneline -1
1ce5c036 config: everything SONiC needs is behind `--feature sonic`
```

What the branch adds to SONiC:

| Path | What it is |
|---|---|
| `src/sonic-zebra-rs/` | the zebra-rs submodule, its `Cargo.lock`, and the Makefile that builds the `.deb` |
| `rules/zebra-rs.mk`, `rules/docker-fpm-zebra-rs.mk` | build rules for the package and the container |
| `dockers/docker-fpm-zebra-rs/` | the container: Dockerfile, supervisord config, zebra-rs templates, host wrappers |
| `src/sonic-bgpcfgd/` | the zebra-rs backend of `bgpcfgd`, its templates, and the CONFIG_DB mirror |

## Step 2: Choose the routing stack

One variable selects which routing container is installed in the image.
Both are built; only one goes in.

```bash
cat > rules/config.user <<'EOF'
SONIC_ROUTING_STACK = zebra-rs
EOF
```

`rules/config.user` is read after `rules/config` and is not tracked by
git, so this is a local setting. Remove the file, or set the value to
`frr`, and the same tree builds a stock FRR image.

## Step 3: Build the image

```bash
make configure PLATFORM=vs
make SONIC_BUILD_JOBS=8 target/sonic-vs.img.gz
```

`PLATFORM=vs` is the virtual switch: SONiC with a software ASIC, made
for exactly this kind of test.

The first build is long. On the machine above it took about three and a
half hours, most of it SONiC's own packages: the kernel, the build
container, SAI, swss. The result is one file:

```console
$ ls -lh target/sonic-vs.img.gz
-rw-r--r-- 1 you you 2.4G Nov 29 19:18 target/sonic-vs.img.gz
```

The three zebra-rs targets are built on the way:

| Target | Content |
|---|---|
| `target/debs/trixie/zebra-rs_26.11.4-sonic-0_amd64.deb` | `zebra-rs`, `vtyctl`, `vtyhelper`, the `vty` shell, the YANG models |
| `target/python-wheels/trixie/sonic_bgpcfgd-1.0-py3-none-any.whl` | `bgpcfgd` with the zebra-rs backend |
| `target/docker-fpm-zebra-rs.gz` | the `bgp` container image |

### Rebuilding after a change

SONiC's build does not notice a new commit in a submodule. After you
move the zebra-rs pin or edit `bgpcfgd`, delete what must be rebuilt
and run the same `make` again. It takes about 25 minutes.

```bash
# a newer zebra-rs
git -C src/sonic-zebra-rs/zebra-rs fetch origin
git -C src/sonic-zebra-rs/zebra-rs checkout <commit>
# if zebra-rs's dependencies changed, refresh src/sonic-zebra-rs/Cargo.lock too

rm -f target/debs/trixie/zebra-rs_*.deb \
      target/python-wheels/trixie/sonic_bgpcfgd-*.whl \
      target/docker-fpm-zebra-rs.gz \
      target/sonic-vs.img.gz
make SONIC_BUILD_JOBS=8 target/sonic-vs.img.gz
```

If a build stops in a package that has nothing to do with zebra-rs, run
`make` again before investigating. One of ours stopped in
`p4lang-bmv2`, where a timing test failed under load, and passed on the
retry.

## Step 4: Boot two switches

One switch with nobody to talk to shows little. We boot two and connect
them back to back:

```mermaid
flowchart LR
  subgraph vm1["VM1: zebra-rs image, AS 65100"]
    a0["Ethernet0<br/>10.0.0.0/31"]
    a4["Ethernet4<br/>10.0.0.2/31"]
  end
  subgraph vm2["VM2: stock FRR image, AS 65200"]
    b0["Ethernet0<br/>10.0.0.1/31"]
    b4["Ethernet4<br/>10.0.0.3/31"]
  end
  a0 --- b0
  a4 --- b4
```

VM1 is the image you just built. VM2 can be a second copy of it, or a
stock SONiC image; we used a stock FRR one, to show the two stacks
peering.

### Prepare the disks

```bash
mkdir ~/sonic-lab && cd ~/sonic-lab
gunzip -c ~/sonic-buildimage/target/sonic-vs.img.gz > sonic-vs-zebra-rs.img
cp /path/to/a/stock/sonic-vs.img sonic-vs-frr.img     # or reuse the one above

qemu-img create -f qcow2 -b $PWD/sonic-vs-zebra-rs.img -F qcow2 vm1.qcow2
qemu-img create -f qcow2 -b $PWD/sonic-vs-frr.img      -F qcow2 vm2.qcow2
```

Each VM writes to its own overlay, so the images stay clean. To start
over, delete `vmN.qcow2` and create it again.

### Start the VMs

Save this as `run-vm.sh`:

```bash
#!/usr/bin/env bash
# usage: run-vm.sh <n>   (1 listens on the inter-VM links, 2 connects)
set -euo pipefail
n=$1; here=$(cd "$(dirname "$0")" && pwd)
if [[ $n == 1 ]]; then mode() { echo "listen=127.0.0.1:$1"; }
else                   mode() { echo "connect=127.0.0.1:$1"; }; fi
exec qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4096 -name sonic-vm$n \
  -drive file=$here/vm$n.qcow2,if=virtio,format=qcow2 \
  -display none -daemonize -pidfile $here/vm$n.pid \
  -chardev socket,id=ser,path=$here/vm$n.sock,server=on,wait=off,logfile=$here/vm$n.console.log \
  -serial chardev:ser \
  -netdev user,id=mgmt -device e1000,netdev=mgmt,mac=52:54:00:00:0$n:00 \
  -netdev socket,id=l1,$(mode 10001) -device e1000,netdev=l1,mac=52:54:00:00:0$n:01 \
  -netdev socket,id=l2,$(mode 10002) -device e1000,netdev=l2,mac=52:54:00:00:0$n:02
```

Each VM gets three NICs. The first is the management port, `eth0`. The
next two become the front-panel ports `Ethernet0` and `Ethernet4`, and
QEMU joins them to the other VM's over local TCP sockets. Start VM1
first: it is the listening side.

```bash
chmod +x run-vm.sh
./run-vm.sh 1
./run-vm.sh 2
```

A first boot takes two to three minutes. To stop a VM:
`kill $(cat vm1.pid)`.

### Open the console

Each VM's serial console is a Unix socket, `vmN.sock`. Do **not** use
`nc -U vm1.sock`: it leaves your terminal in line mode, so `?`, Tab and
Ctrl-L reach the switch only after Enter, and the shell looks broken.
Use a client that puts the terminal in raw mode. Save this as
`console.py`:

```python
#!/usr/bin/env python3
"""console.py <n>: an interactive console on lab VM n. Ctrl-] leaves."""
import os, select, shutil, socket, sys, termios, tty

n = sys.argv[1] if len(sys.argv) > 1 else "1"
s = socket.socket(socket.AF_UNIX)
s.connect(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vm%s.sock" % n))
size = shutil.get_terminal_size()
print("Ctrl-] leaves. On the VM: stty rows %d cols %d\r" % (size.lines, size.columns))
fd = sys.stdin.fileno()
saved = termios.tcgetattr(fd)
tty.setraw(fd)
try:
    s.sendall(b"\r")
    while True:
        ready, _, _ = select.select([fd, s], [], [])
        if s in ready:
            data = s.recv(65536)
            if not data:
                break
            os.write(sys.stdout.fileno(), data)
        if fd in ready:
            data = os.read(fd, 1024)
            if not data or b"\x1d" in data:
                break
            s.sendall(data)
finally:
    termios.tcsetattr(fd, termios.TCSADRAIN, saved)
    print()
```

```console
$ chmod +x console.py
$ ./console.py 1
Ctrl-] leaves. On the VM: stty rows 50 cols 160

sonic login: admin
Password: YourPaSsWoRd
admin@sonic:~$ stty rows 50 cols 160
```

`admin` / `YourPaSsWoRd` is the default account of a SONiC image. A
serial line does not carry your window size, so tell the VM with the
`stty` line the client prints. Without it SONiC assumes 24 rows, and
the pager stops in the wrong places.

### Make VM2 the peer

A stock image is AS 65100, with `10.0.0.0/31` on `Ethernet0` and
`10.0.0.2/31` on `Ethernet4`, and it expects AS 65200 at `10.0.0.1` and
`10.0.0.3`. So VM1 needs no configuration at all. VM2 has to become the
other end of both links.

On VM2 (`./console.py 2`), save this as `peer.py`:

```python
#!/usr/bin/env python3
"""Turn a stock SONiC VS into the eBGP peer of another stock SONiC VS."""
import json

PATH = "/etc/sonic/config_db.json"
config = json.load(open(PATH))

config["DEVICE_METADATA"]["localhost"].update(bgp_asn="65200", hostname="sonic2")
config["LOOPBACK_INTERFACE"] = {"Loopback0": {}, "Loopback0|10.1.0.2/32": {}}

interfaces = config["INTERFACE"]
for key in [k for k in interfaces if k.startswith(("Ethernet0|", "Ethernet4|"))]:
    del interfaces[key]
interfaces["Ethernet0|10.0.0.1/31"] = {}
interfaces["Ethernet4|10.0.0.3/31"] = {}

def neighbor(local):
    return {"asn": "65100", "holdtime": "180", "keepalive": "60", "local_addr": local,
            "name": "VM1", "nhopself": "0", "rrclient": "0"}

config["BGP_NEIGHBOR"] = {"10.0.0.0": neighbor("10.0.0.1"), "10.0.0.2": neighbor("10.0.0.3")}
config.pop("DEVICE_NEIGHBOR", None)
config.pop("DEVICE_NEIGHBOR_METADATA", None)

json.dump(config, open(PATH, "w"), indent=4, sort_keys=True)
print("written:", PATH)
```

Then apply it:

```console
admin@sonic:~$ sudo python3 peer.py
written: /etc/sonic/config_db.json
admin@sonic:~$ sudo config reload -y
```

About a minute later both sessions are up on VM2:

```console
admin@sonic2:~$ show ip bgp summary
Neighbhor      V     AS    MsgRcvd    MsgSent    TblVer    InQ    OutQ  Up/Down      State/PfxRcd  NeighborName
-----------  ---  -----  ---------  ---------  --------  -----  ------  ---------  --------------  --------------
10.0.0.0       4  65100          5         10         2      0       0  00:01:06                1  VM1
10.0.0.2       4  65100          6         10         2      0       0  00:01:06                1  VM1
```

VM2 is ordinary SONiC with FRR. It cannot tell that its peer is not.

## Step 5: Look around VM1

Back on VM1 (`./console.py 1`).

### The same containers, one of them different

```console
admin@sonic:~$ show version | head -2
SONiC Software Version: SONiC.zebra-rs-container.0-18a65564f
SONiC OS Version: 13

admin@sonic:~$ docker ps --format "table {{.Names}}\t{{.Image}}"
NAMES            IMAGE
snmp             docker-snmp:latest
pmon             docker-platform-monitor:latest
mgmt-framework   docker-sonic-mgmt-framework:latest
lldp             docker-lldp:latest
eventd           docker-eventd:latest
gbsyncd          docker-gbsyncd-vs:latest
gnmi             docker-sonic-gnmi:latest
radv             docker-router-advertiser:latest
bgp              docker-fpm-zebra-rs:latest
syncd            docker-syncd-vs:latest
teamd            docker-teamd:latest
sysmgr           docker-sysmgr:latest
swss             docker-orchagent:latest
database         docker-database:latest
```

The container is still called `bgp`, so the service unit, the `show`
commands and the monitoring scripts all find it where they expect.
Inside:

```console
admin@sonic:~$ docker exec bgp supervisorctl status
bgpcfgd                          RUNNING   pid 34, uptime 0:04:27
bgpmon                           RUNNING   pid 26, uptime 0:04:27
dependent-startup                EXITED    Nov 30 03:23 AM
fpmsyncd                         RUNNING   pid 25, uptime 0:04:27
rsyslogd                         RUNNING   pid 19, uptime 0:04:27
supervisor-proc-exit-listener    RUNNING   pid 16, uptime 0:04:29
zebra-rs                         RUNNING   pid 24, uptime 0:04:27

admin@sonic:~$ docker exec bgp ps -o user=,args= -C zebra-rs,fpmsyncd,bgpcfgd
frr      /usr/bin/zebra-rs --claim-main-bgp --feature sonic --config-file /etc/zebra-rs/zebra-rs.conf
root     fpmsyncd
root     /usr/bin/python3 /usr/local/bin/bgpcfgd
```

One `zebra-rs` where FRR has `mgmtd`, `zebra`, `staticd`, `bgpd` and
`bfdd`. `fpmsyncd`, `bgpcfgd` and `bgpmon` are SONiC's.

The two flags matter:

| Flag | Meaning |
|---|---|
| `--claim-main-bgp` | zebra-rs is the only BGP speaker on this host, so BGP routes it finds in the kernel at startup are leftovers of its own earlier run: it replaces the ones it learns again and removes the rest |
| `--feature sonic` | turn on the SONiC integration: the `sonic` configuration subtree (step 7) and what it needs. Without the flag zebra-rs behaves as it does on any Linux router |

### SONiC's own commands still work

```console
admin@sonic:~$ show ip bgp summary

IPv4 Unicast Summary:
BGP router identifier 10.1.0.1, local AS number 65100 vrf-id 0
...
Neighbhor      V     AS    MsgRcvd    MsgSent    TblVer    InQ    OutQ  Up/Down    State/PfxRcd    NeighborName
-----------  ---  -----  ---------  ---------  --------  -----  ------  ---------  --------------  --------------
10.0.0.1       4  65200         10          4         0      0       0  00:01:21   1               ARISTA01T2
10.0.0.3       4  65200         10          4         0      0       0  00:01:21   1               ARISTA02T2
10.0.0.5       4  65200          0          0         0      0       0  never      Active          ARISTA03T2
...
Total number of neighbors 32
```

`show ip bgp summary` runs `vtysh` in the `bgp` container and parses
FRR's JSON. In this image `vtysh` is zebra-rs's client, and it answers
in that JSON schema. The other 30 neighbors are the rest of the default
topology, with nobody at the far end.

### Follow a route to the ASIC

VM2 advertises its loopback, `10.1.0.2/32`. On VM1:

```console
admin@sonic:~$ docker exec bgp vtyctl show "show ip route"
...
C  *> 10.0.0.0/31 is directly connected, Ethernet0, 00:05:01, offloaded
C  *> 10.1.0.1/32 is directly connected, Loopback0, 00:05:01, offloaded
B  *> 10.1.0.2/32 [20/0] via 10.0.0.1, Ethernet0, weight 1, 00:04:40, offloaded

admin@sonic:~$ sonic-db-cli APPL_DB hgetall "ROUTE_TABLE:10.1.0.2"
{'protocol': 'bgp', 'nexthop': '10.0.0.1,10.0.0.3', 'ifname': 'Ethernet0,Ethernet4', 'weight': '1,1'}
```

**`offloaded`** at the end of a line means the ASIC has the route. It
is an acknowledgement that came back from the hardware, not a guess:

```mermaid
sequenceDiagram
  participant Z as zebra-rs (RIB, FIB)
  participant K as Linux kernel
  participant F as fpmsyncd
  participant A as APPL_DB
  participant O as orchagent
  participant S as syncd / SAI
  Z->>K: 1. netlink: install the route
  Z->>F: 2. the same route as a netlink message in an FPM frame, TCP 2620
  F->>A: 3. ROUTE_TABLE row
  A->>O: 4. orchagent picks it up
  O->>S: 5. ASIC_DB, then SAI programs the ASIC
  O-->>F: 6. result, through APPL_STATE_DB
  F-->>Z: 7. RTM_NEWROUTE with RTM_F_OFFLOAD, on the same socket
  Note over Z: 8. the RIB marks the route "offloaded"
  Note over Z: 9. BGP advertises it to peers only now (suppress-fib-pending)
```

Steps 1 to 5 install. Steps 6 to 9 are the answer. SONiC's default
configuration turns on `suppress-fib-pending`, so BGP does not
advertise a route it cannot yet forward. zebra-rs implements the same
gate: a route is held until its acknowledgement arrives, a withdrawal
is never held, and a lost acknowledgement releases on a timeout.

### Why zebra-rs runs as `frr`

In the process list above zebra-rs runs as the user `frr`, not as root.
That is what lets step 2 of the chart happen at all.

SONiC's host firewall, `caclmgrd`, restricts who may talk to
`fpmsyncd`. Only UID 300, the routing stack's user, may connect to its
port on the loopback interface; everyone else is dropped, root
included:

```console
admin@sonic:~$ sudo iptables -S OUTPUT | grep 2620
-A OUTPUT -o lo -p tcp -m tcp --dport 2620 -m owner --uid-owner 300 -j ACCEPT
-A OUTPUT -o lo -p tcp -m tcp --dport 2620 -j DROP
```

FRR's daemons run as that user, and so does zebra-rs in this image. The
container creates the same `frr` user with the same UID, starts
zebra-rs as it, and gives the binary the three capabilities it then
needs in place of being root:

| Capability | For |
|---|---|
| `cap_net_bind_service` | listening on BGP's port, 179 |
| `cap_net_admin` | programming routes in the kernel |
| `cap_net_raw` | raw sockets |

```console
admin@sonic:~$ docker exec bgp getcap /usr/bin/zebra-rs
/usr/bin/zebra-rs cap_net_bind_service,cap_net_admin,cap_net_raw=ep

admin@sonic:~$ sudo ss -tnp | grep 2620
ESTAB 0 0 127.0.0.1:2620  127.0.0.1:49700 users:(("fpmsyncd",pid=4235,fd=33))
ESTAB 0 0 127.0.0.1:49700 127.0.0.1:2620  users:(("zebra-rs",pid=4219,fd=18))
```

If that connection shows `SYN-SENT` instead of `ESTAB`, the firewall is
dropping it: check which user zebra-rs runs as.

## Step 6: Connect to vty

`vty` is zebra-rs's interactive shell. The image installs a wrapper on
the host that opens it inside the container:

```console
admin@sonic:~$ vty
sonic>
```

It has two modes.

| Prompt | Mode | For |
|---|---|---|
| `sonic>` | exec | `show` commands |
| `sonic#` | configure | `set`, `delete`, `compare`, `commit`; entered with `configure`, left with `exit` |

### Help and completion

`?` lists what can come next, with a description of each. Tab
completes. Neither needs Enter.

```console
sonic>show ip ?
-> route                IPv4 routing table

sonic>show ip ro<Tab>
sonic>show ip route
```

In configure mode the help comes from the YANG model, SONiC's own
included:

```console
sonic#set sonic PORT Ethernet8 a?
   admin_status         Administrative up or down state of the port
   adv_interface_types  Port advertised interface type, valid value could be a list of stypes:in…
   adv_speeds           Port advertised speeds, valid value could be a list of interger or all
   alias                Vendor-specific port alias or front-panel label
   asic_port_name       port name in asic and asic name, e.g Eth0-ASIC1
   autoneg              Port auto negotiation mode
```

### The pager

Long output goes through `less`: Space pages, `q` leaves. This catches
people out with `?`. `show ?` has more entries than fit on a screen, so
the list opens in the pager, and until you press `q` every key you type
goes to `less`. To switch the pager off:

```console
admin@sonic:~$ CLI_PAGER=cat vty
```

Put `export CLI_PAGER=cat` in `~/.bashrc` to keep it off.

### Without the shell

`vtyctl` runs one command and exits, which is what scripts want:

```console
admin@sonic:~$ docker exec bgp vtyctl show "show bgp summary"
IPv4 Unicast Summary:
BGP router identifier 10.1.0.1, local AS number 65100 VRF default vrf-id 0
RIB entries 2
Peers 32
FIB-pending suppression: enabled, 0 held, 0 released by timeout

Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State        PfxRcd/Snt Hostname
10.0.0.1        4      65200        10         4        0    0    0 00:01:21 Established         1/1 sonic2
10.0.0.3        4      65200        10         4        0    0    0 00:01:21 Established         1/2 sonic2
...
```

`vtysh -c '...'` also works on this image, with FRR's command lines.

## Step 7: Read the configuration

```console
sonic>show running-config
```

prints two kinds of configuration in one tree.

**zebra-rs's own**: BGP, policy, static routes. On SONiC it is written
by `bgpcfgd` from CONFIG_DB, exactly as `bgpcfgd` writes FRR's:

```console
sonic>show running-config formal | grep "router bgp" | head -4
set router bgp global
set router bgp global as 65100
set router bgp global router-id 10.1.0.1
set router bgp neighbor 10.0.0.1
```

**The `sonic` subtree**: every table of CONFIG_DB, as it is:

```console
sonic>show running-config formal | grep "sonic PORT Ethernet8 "
set sonic PORT Ethernet8 admin_status up
set sonic PORT Ethernet8 alias fortyGigE0/8
set sonic PORT Ethernet8 dhcp_rate_limit 300
set sonic PORT Ethernet8 index 2
set sonic PORT Ethernet8 lanes 33,34,35,36
set sonic PORT Ethernet8 mtu 9100
set sonic PORT Ethernet8 speed 40000
```

On this switch the subtree is 1,322 lines from 23 tables: `PORT`,
`INTERFACE`, `LOOPBACK_INTERFACE`, `DEVICE_METADATA`, `FEATURE`, `NTP`,
`SNMP`, `SYSLOG_CONFIG` and the rest. The schema is SONiC's own YANG
models, all 146 modules of `sonic-yang-models`, loaded by zebra-rs at
start. A table's rows are named as in CONFIG_DB: the row
`VLAN_MEMBER|Vlan100|Ethernet0` is `sonic VLAN_MEMBER Vlan100 Ethernet0`.

The subtree is a **copy**. A thread in `bgpcfgd` hands zebra-rs the
whole of CONFIG_DB at start and after every change. Try it from a
second console, on the host:

```console
admin@sonic:~$ sudo config vlan add 400
```

and within a few seconds, in `vty`:

```console
sonic>show running-config formal | grep Vlan400
set sonic VLAN Vlan400
set sonic VLAN Vlan400 vlanid 400
```

`show running-config json` and `show running-config yaml` give the
same tree in those formats.

The shell is bash underneath, so output can be piped: `| grep`,
`| head`, `| wc -l`.

## Step 8: Change the configuration

Enter configure mode and make three changes: a new VLAN, and a new MTU
and a description on a port.

```console
sonic>configure
sonic#set sonic VLAN Vlan300 vlanid 300
sonic#set sonic PORT Ethernet8 mtu 9000
sonic#set sonic PORT Ethernet8 description uplink to spine1
```

Nothing has happened yet. The edits are in the **candidate**. `compare`
shows them against what is running:

```console
sonic#compare
 sonic {
   PORT Ethernet8 {
+    description uplink to spine1;
-    mtu 9100;
+    mtu 9000;
   }
+  VLAN Vlan300 {
+    vlanid 300;
+  }
 }
```

Values are checked as you type, against SONiC's model. These are
refused on the spot:

```console
sonic#set sonic PORT Ethernet8 mtu 99999
% No such command: set sonic PORT Ethernet8 mtu 99999
sonic#set sonic VLAN Vlan5000 vlanid 5000
% No such command: set sonic VLAN Vlan5000 vlanid 5000
```

`compare config-db` shows the same edits the way SONiC will receive
them, as a JSON Patch (RFC 6902):

```console
sonic#compare config-db
[
  {
    "op": "add",
    "path": "/PORT/Ethernet8/description",
    "value": "uplink to spine1"
  },
  {
    "op": "replace",
    "path": "/PORT/Ethernet8/mtu",
    "value": "9000"
  },
  {
    "op": "add",
    "path": "/VLAN",
    "value": {
      "Vlan300": {
        "vlanid": "300"
      }
    }
  }
]
```

Then:

```console
sonic#commit
sonic#compare
sonic#
```

The commit takes about five seconds, and `compare` is empty afterwards.
From the host, the change is everywhere it should be:

```console
admin@sonic:~$ show vlan brief
+-----------+--------------+---------+----------------+-------------+--------------------------+-----------------------+
|   VLAN ID | IP Address   | Ports   | Port Tagging   | Proxy ARP   | Static Anycast Gateway   | DHCP Helper Address   |
+===========+==============+=========+================+=============+==========================+=======================+
|       300 |              |         |                | disabled    | disabled                 |                       |
+-----------+--------------+---------+----------------+-------------+--------------------------+-----------------------+

admin@sonic:~$ show interfaces status Ethernet8
  Interface        Lanes    Speed    MTU    FEC         Alias    Vlan    Oper    Admin    Type    Asym PFC
-----------  -----------  -------  -----  -----  ------------  ------  ------  -------  ------  ----------
  Ethernet8  33,34,35,36      40G   9000    N/A  fortyGigE0/8  routed    down       up     N/A         N/A

admin@sonic:~$ sonic-db-cli CONFIG_DB hgetall "PORT|Ethernet8"
{'admin_status': 'up', 'alias': 'fortyGigE0/8', 'index': '2', 'lanes': '33,34,35,36', 'mtu': '9000',
 'speed': '40000', 'dhcp_rate_limit': '300', 'description': 'uplink to spine1'}
```

### What `commit` did

zebra-rs does not write CONFIG_DB. SONiC's Generic Config Updater does:
the same tool as `config apply-patch`. It validates a change against
SONiC's models and applies its steps in an order the services accept.

```mermaid
sequenceDiagram
  participant V as vty
  participant Z as zebra-rs
  participant W as zebra-rs-configdb-writer (host)
  participant G as config apply-patch
  participant C as CONFIG_DB
  participant M as bgpcfgd mirror
  V->>Z: commit
  Z->>Z: run every commit check on the candidate
  Z->>Z: turn the sonic edits into a JSON Patch
  Z-->>W: the patch, over gRPC (the writer was waiting)
  W->>G: config apply-patch
  G->>C: validated, ordered writes
  G-->>W: result
  W-->>Z: done, or SONiC's error
  Z->>V: commit is made, or refused with that error
  C-->>M: keyspace notification
  M->>Z: the new CONFIG_DB, as the sonic subtree
```

The writer is a small service on the host, where SONiC's updater
lives. Its log has both sides of the exchange:

```console
admin@sonic:~$ sudo journalctl -u zebra-rs-configdb-writer -n 8 -o cat
Patch Applier: localhost: applying 3 changes in order:
Patch Applier:   * [{"op": "add", "path": "/VLAN", "value": {"Vlan300": {"vlanid": "300"}}}]
Patch Applier:   * [{"op": "replace", "path": "/PORT/Ethernet8/mtu", "value": "9000"}]
Patch Applier:   * [{"op": "add", "path": "/PORT/Ethernet8/description", "value": "uplink to spine1"}]
Patch Applier: localhost: verifying patch updates are reflected on ConfigDB.
Patch Applier: localhost patch application completed.
Patch applied successfully.
order 1: 3 step(s): written
```

While a commit waits for the writer, the candidate is locked: a `set`
from another session is refused until the commit is made. `show`
commands keep working.

### When SONiC says no

A VLAN member needs its VLAN. zebra-rs's schema check does not know
that; SONiC's updater does:

```console
sonic#set sonic VLAN_MEMBER Vlan999 Ethernet8 tagging_mode untagged
sonic#commit
% The change of CONFIG_DB failed, and nothing is committed here: ... Error: Validate json patch: ...
% CONFIG_DB may have been changed in part: `compare` shows what is still pending
sonic#discard
```

SONiC's refusal is the commit's refusal, word for word. `discard`
throws the candidate's edits away.

### Undo

There is no special undo: make the opposite edits and commit.

```console
sonic#delete sonic VLAN Vlan300
sonic#set sonic PORT Ethernet8 mtu 9100
sonic#delete sonic PORT Ethernet8 description
sonic#commit
```

### Save

CONFIG_DB is the running configuration; `/etc/sonic/config_db.json` is
what survives a reboot. That part is SONiC's, unchanged:

```console
admin@sonic:~$ sudo config save -y
```

## What belongs where

There are now two ways to change the switch. They do not conflict,
because both end in CONFIG_DB:

| You want to change | Use | Path |
|---|---|---|
| A port, VLAN, interface address, any CONFIG_DB table | `set sonic ...` and `commit` in `vty`, **or** SONiC's `config ...` | CONFIG_DB, then the mirror |
| BGP neighbors and AS number | the same: they are the `BGP_NEIGHBOR` and `DEVICE_METADATA` tables | CONFIG_DB, then `bgpcfgd`, then zebra-rs |
| Something only zebra-rs has, such as an OSPF or IS-IS instance | `set router ...` and `commit` in `vty` | zebra-rs directly |

The last row has a limit today. Configuration set directly in zebra-rs
is not in CONFIG_DB, so `bgpcfgd` does not know it, and it is lost when
the `bgp` container restarts. SONiC's models have no tables for OSPF or
IS-IS to put it in.

A BGP neighbor therefore shows twice in `show running-config`: once
under `sonic`, as its CONFIG_DB row, and once under `router bgp`, as
what `bgpcfgd` made of it.

## Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| `?` and Tab do nothing until Enter | the console client is in line mode (`nc -U`) | use `console.py` above, or SSH |
| After `?`, the shell ignores what you type | the help list opened in the pager | press `q`; start `vty` with `CLI_PAGER=cat` |
| Output wraps or pages at the wrong place | a serial console has no window size | `stty rows R cols C` on the VM |
| `commit` says `no writer of CONFIG_DB is connected` | the writer service is not running | `systemctl status zebra-rs-configdb-writer`; `sudo systemctl start` it |
| `commit` fails in the first minute after boot, but the change is there | SONiC's updater verifies CONFIG_DB while other services are still writing it | wait for the system to settle; `compare` shows what is still pending |
| No route says `offloaded`, BGP shows "released by timeout" | the FPM connection to `fpmsyncd` is not up | `sudo ss -tnp \| grep 2620`; `SYN-SENT` means the host firewall is dropping it, so check that zebra-rs runs as `frr` (end of step 5) |
| No BGP neighbors at all in `show ip bgp summary` | `bgpcfgd` is waiting for a table | `sudo grep bgpcfgd /var/log/syslog` |
| `set sonic ...` is `No such command` | zebra-rs runs without `--feature sonic`, or SONiC's YANG models are not in the container | check `docker exec bgp ps -o user=,args= -C zebra-rs` |

Where to look:

```bash
docker exec bgp supervisorctl status                 # what runs in the container
sudo grep -a 'bgp#' /var/log/syslog | tail -50       # zebra-rs, bgpcfgd and fpmsyncd log here
sudo journalctl -u zebra-rs-configdb-writer -n 30    # the writer
docker exec bgp vtyctl show "show running-config formal"
```

## Going back to FRR

On a switch, nothing zebra-rs did is in the way: CONFIG_DB is the
configuration, and it is the same for both stacks. Build the other
image and install it.

```bash
rm rules/config.user                 # or: SONIC_ROUTING_STACK = frr
rm -f target/sonic-vs.img.gz
make SONIC_BUILD_JOBS=8 target/sonic-vs.img.gz
```

## Where this stands

Working, on the virtual switch:

- the image builds from a stock `config_db.json` to a switch that peers
  over eBGP with an FRR SONiC;
- SONiC's `show` and `config` commands for BGP, and its monitors;
- routes through FPM to the ASIC, with the offload acknowledgement and
  `suppress-fib-pending`;
- all 146 SONiC YANG modules as the schema of the `sonic` subtree;
- `commit` of `sonic` edits through SONiC's Generic Config Updater.

Not yet:

- `rollback` and `commit confirmed` do not cover a change of CONFIG_DB;
- a commit of `sonic` edits usually does not appear in
  `show commit history`, because the mirror's copy arrives first;
- zebra-rs's own configuration does not survive a restart of the `bgp`
  container unless it came from CONFIG_DB;
- `bgpcfgd` tables not ported to zebra-rs yet are ignored, and logged at
  start: `BGP_INTERNAL_NEIGHBOR`, `BGP_MONITORS`, `BGP_ALLOWED_PREFIXES`
  and a few others;
- hardware platforms: everything here is the virtual switch.

Planned next is the path this guide does not have: zebra-rs programming
routes through SAI directly, without the FPM, APPL_DB and `orchagent`
hops, and graceful restart built on that.

Source: [github.com/zebra-rs/zebra-rs](https://github.com/zebra-rs/zebra-rs)
and the `zebra-rs-container` branch of
[github.com/zebra-rs/sonic-buildimage](https://github.com/zebra-rs/sonic-buildimage).

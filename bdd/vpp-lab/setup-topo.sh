#!/bin/bash
# Two VPP routers with zebra-rs as their control plane, and a host behind each.
# Stock VPP: linux-cp gives zebra-rs a tap for every VPP interface, linux-nl
# mirrors what zebra-rs installs in the kernel into VPP's FIB.
#
#  vl-h1                  vl-r1                              vl-r2                  vl-h2
#  eth0 ───── tap ───── e1  [VPP]  e0 ───── memif ───── e0  [VPP]  e1 ───── tap ───── eth0
#  10.0.1.2/24      10.0.1.1     10.0.12.1/30      10.0.12.2     10.0.2.1      10.0.2.2/24
#  2001:db8:1::2    ::1          2001:db8:12::1    ::2           ::1           2001:db8:2::2
#                   loop0 192.168.1.1/32                loop0 192.168.1.2/32
#                         2001:db8::1/128                     2001:db8::2/128
#
# Each router is one network namespace holding one VPP, the taps linux-cp
# creates for it, and one zebra-rs. Run as root:
#
#   sudo VPP_BIN=/path/to/vpp ZEBRA_BIN=/path/to/zebra-rs ./setup-topo.sh
set -e

VPP_BIN=${VPP_BIN:-/usr/bin/vpp}
VPPCTL=${VPPCTL:-$(dirname "$VPP_BIN")/vppctl}
VPP_PLUGIN_PATH=${VPP_PLUGIN_PATH:-}      # empty: where VPP looks by default
ZEBRA_BIN=${ZEBRA_BIN:-/usr/bin/zebra-rs}
ZEBRA_YANG=${ZEBRA_YANG:-}                # empty: where zebra-rs looks by default
VPP_EXTRA_CONF=${VPP_EXTRA_CONF:-}        # more startup.conf, e.g. 'linux-nl { no-route-sync }'
# 1: zebra-rs programs VPP's FIB itself, through the cradle plugin of VPP
# (Phase 2 of the plan). Needs a VPP which has the plugin; linux-nl then keeps
# links, addresses and neighbours and leaves the routes alone.
VPP_CRADLE=${VPP_CRADLE:-0}
RUN=${VPP_LAB_RUN:-/run/vpp-lab}
HERE=$(cd "$(dirname "$0")" && pwd)

vpp() { "$VPPCTL" -s "$RUN/$1/cli.sock" "${@:2}"; }

# One VPP inside namespace vl-$1, everything it creates under $RUN/$1.
start_vpp() {
    local name=$1 dir=$RUN/$1
    mkdir -p "$dir"
    cat > "$dir/startup.conf" <<CONF
unix {
  nodaemon
  nosyslog
  log $dir/vpp.log
  cli-listen $dir/cli.sock
  runtime-dir $dir
  # A lab has no use for a core at 100%: sleep between two polls.
  poll-sleep-usec 100
}
api-segment { prefix vl-$name }
socksvr { socket-name $dir/api.sock }
statseg { socket-name $dir/stats.sock }
# Ordinary pages: as root VPP would otherwise raise the hugepage count of
# the host for its buffers and leave it raised.
buffers { buffers-per-numa 8192 page-size default }
plugins {
  ${VPP_PLUGIN_PATH:+path $VPP_PLUGIN_PATH}
  plugin default { disable }
  plugin linux_cp_plugin.so { enable }
  plugin linux_nl_plugin.so { enable }
  plugin memif_plugin.so { enable }
  plugin tap_plugin.so { enable }
  # IS-IS: linux-cp takes OSI frames from the osi plugin, which needs ppp.
  plugin ppp_plugin.so { enable }
  plugin osi_plugin.so { enable }
  plugin ping_plugin.so { enable }
$( [ "$VPP_CRADLE" = 1 ] && echo "  plugin cradle_plugin.so { enable }" )
}
linux-cp { lcp-sync lcp-auto-subint }
$( [ "$VPP_CRADLE" = 1 ] && echo "cradle { socket-name $dir/cradle.sock }
linux-nl { no-route-sync }" )
$VPP_EXTRA_CONF
CONF
    ip netns exec "vl-$name" "$VPP_BIN" -c "$dir/startup.conf" > "$dir/vpp.out" 2>&1 &
    echo $! > "$dir/vpp.pid"
    for _ in $(seq 1 100); do [ -S "$dir/cli.sock" ] && break; sleep 0.1; done
    [ -S "$dir/cli.sock" ] || { echo "VPP $name did not start, see $dir/vpp.out"; exit 1; }
    vpp "$name" show version > /dev/null
}

# One zebra-rs inside namespace vl-$1, configured from $1.yaml.
start_zebra() {
    local name=$1 dir=$RUN/$1
    cp "$HERE/$name.yaml" "$dir/zebra.yaml"
    if [ "$VPP_CRADLE" = 1 ]; then
        # An engine zebra-rs does not manage, at the socket of the plugin.
        cat >> "$dir/zebra.yaml" <<YAML
system:
  cradle:
    enabled: true
    grpc-endpoint: unix:$dir/cradle.sock
    probe: true
YAML
    fi
    # --claim-main-bgp: zebra-rs is the only BGP speaker of the namespace. A
    # route an earlier run left in the kernel under `proto bgp` is then
    # swept at start. Unclaimed it comes back as a kernel route, which
    # outranks the BGP route and is not sent to the engine: after a restart
    # of zebra-rs VPP would have no route for the prefix.
    ip netns exec "vl-$name" "$ZEBRA_BIN" -c "$dir/zebra.yaml" \
        ${ZEBRA_YANG:+--yang-path "$ZEBRA_YANG"} \
        $( [ "$VPP_CRADLE" = 1 ] && echo --claim-main-bgp ) \
        --pid-file "$dir/zebra.pid" > "$dir/zebra.log" 2>&1 &
}

for ns in vl-h1 vl-r1 vl-r2 vl-h2; do
    ip netns add $ns
    ip -n $ns link set lo up
done

start_vpp r1
start_vpp r2

# r1 -- r2: memif, r1 owns the socket.
mkdir -p "$RUN"
vpp r1 create memif socket id 1 filename "$RUN/r1-r2.sock"
vpp r1 create interface memif socket-id 1 id 0 master
vpp r2 create memif socket id 1 filename "$RUN/r1-r2.sock"
vpp r2 create interface memif socket-id 1 id 0 slave

# The hosts: a tap whose kernel end VPP puts in the host's namespace.
vpp r1 create tap id 1 host-ns vl-h1 host-if-name eth0
vpp r2 create tap id 1 host-ns vl-h2 host-if-name eth0

for r in r1 r2; do
    vpp $r create loopback interface instance 0
    # linux-cp: a tap in the router's namespace for each VPP interface.
    vpp $r lcp create memif1/0 host-if e0
    vpp $r lcp create tap1 host-if e1
    vpp $r lcp create loop0 host-if loop0
    # IS-IS is not IP: hand OSI 0x83 to the taps as well.
    vpp $r lcp osi-proto enable 0x83
    # Up in Linux; linux-nl brings the VPP interface up with it.
    for i in e0 e1 loop0; do ip -n vl-$r link set $i up; done
done

ip -n vl-h1 link set eth0 up
ip -n vl-h1 addr add 10.0.1.2/24 dev eth0
ip -n vl-h1 addr add 2001:db8:1::2/64 dev eth0
ip -n vl-h1 route add default via 10.0.1.1
ip -n vl-h1 -6 route add default via 2001:db8:1::1
ip -n vl-h2 link set eth0 up
ip -n vl-h2 addr add 10.0.2.2/24 dev eth0
ip -n vl-h2 addr add 2001:db8:2::2/64 dev eth0
ip -n vl-h2 route add default via 10.0.2.1
ip -n vl-h2 -6 route add default via 2001:db8:2::1

start_zebra r1
start_zebra r2

echo "topology up; logs and sockets under $RUN"

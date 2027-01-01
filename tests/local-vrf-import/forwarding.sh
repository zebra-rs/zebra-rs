#!/usr/bin/env bash
# Exercise both FIB representations without depending on BGP convergence.
set -euo pipefail
fw=fw3018-$$
host=host3018-$$
exitns=exit3018-$$
created=()
cleanup() {
    if [[ -n ${capture:-} ]]; then kill "$capture" || true; wait "$capture" || true; fi
    for ns in "${created[@]}"; do ip netns del "$ns" || true; done
}
trap cleanup EXIT
trap 'exit 1' INT TERM
f() { ip netns exec "$fw" "$@"; }
h() { ip netns exec "$host" "$@"; }
e() { ip netns exec "$exitns" "$@"; }
uname -r
for ns in "$fw" "$host" "$exitns"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
    ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.accept_dad=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
f sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
f ip link add lan type veth peer name eth0 netns "$host"
f ip link add wan type veth peer name eth0 netns "$exitns"
for table in 54 104009; do
    f ip link add vrf$table type vrf table "$table"
    f ip link set vrf$table up
done
f ip link set lan master vrf54
f ip link set lan up
f ip addr add 10.0.0.1/24 dev lan
f ip addr add 2001:db8:1::1/64 dev lan
h ip link set eth0 up
h ip addr add 10.0.0.2/24 dev eth0
h ip addr add 2001:db8:1::2/64 dev eth0
h ip route add default via 10.0.0.1
h ip -6 route add default via 2001:db8:1::1
f ip link set wan up
f ip addr add 192.0.2.1/24 dev wan
e ip link set eth0 up
e ip addr add 192.0.2.2/24 dev eth0
e ip addr add 198.51.100.1/32 dev lo
e ip addr add 2001:db8:2::1/128 dev lo

# A second address and RMAC on the exit allow a live forwarding change.
overlay() {
    local node=$1 local_ip=$2 remote=$3
    "$node" ip link add name br104 type bridge
    "$node" ip link set br104 address "02:00:00:00:00:0$local_ip"
    if [[ $node = f ]]; then "$node" ip link set br104 master vrf104009; fi
    "$node" ip link set br104 up
    "$node" ip link add vx type vxlan id 104009 local "192.0.2.$local_ip" dstport 4789 nolearning
    "$node" ip link set vx master br104
    "$node" ip link set vx up
    adjacency "$node" "$remote"
}
adjacency() {
    local node=$1 remote=$2 mac=02:00:00:00:00:0$2
    "$node" bridge fdb replace "$mac" dev vx master static
    "$node" bridge fdb replace "$mac" dev vx self dst "192.0.2.$remote"
    for addr in "192.0.2.$remote" "::ffff:192.0.2.$remote"; do
        "$node" ip neigh replace "$addr" lladdr "$mac" nud permanent dev br104
    done
}
overlay f 1 2
overlay e 2 1
e ip route add 10.0.0.0/24 via 192.0.2.1 dev br104 onlink
e ip -6 route add 2001:db8:1::/64 via ::ffff:192.0.2.1 dev br104 onlink
defaults() {
    f ip route replace table "$1" default via "192.0.2.$2" dev br104 onlink
    f ip -6 route replace table "$1" default via "::ffff:192.0.2.$2" dev br104 onlink
}
defaults 104009 2
f nft add table inet probe
f nft 'add chain inet probe forward { type filter hook forward priority filter; policy accept; }'
f nft 'add rule inet probe forward meta l4proto { icmp, ipv6-icmp } counter'
ip netns exec "$fw" tcpdump -lnnei any 'icmp or icmp6 or udp port 4789' >&2 &
capture=$!
sleep 0.5
probe() {
    local label=$1 expected=$2 result
    for family in 4 6; do
        local dst=198.51.100.1 src=10.0.0.2
        if [[ $family = 6 ]]; then dst=2001:db8:2::1; src=2001:db8:1::2; fi
        for node in h e; do
            local args=("$dst")
            if [[ $node = e ]]; then args=(-I "$dst" "$src"); fi
            if "$node" ping "-$family" -c1 -W1 "${args[@]}" >/dev/null; then
                result=reachable
            else
                [[ $? -eq 1 ]] || return 1
                result=blocked
            fi
            echo "$label IPv$family from=$node $result"
            [[ $result = "$expected" ]]
        done
    done
}
dump() {
    for af in -4 -6; do
        for table in main 54 104009; do
            echo "$af table $table"
            f ip "$af" route show table "$table"
        done
    done
}
probe isolated blocked
f ip route add table 54 default dev vrf104009
f ip -6 route add table 54 default dev vrf104009
f ip route add table 104009 10.0.0.0/24 dev vrf54
f ip -6 route add table 104009 2001:db8:1::/64 dev vrf54
dump
probe device reachable
# Does importing a default also follow more-specific source-table decisions?
shadow() {
    f ip route "$1" table 104009 blackhole 198.51.100.1/32
    f ip -6 route "$1" table 104009 blackhole 2001:db8:2::1/128
}
shadow add
probe device-shadow blocked
shadow del
# Verify that a firewall drop affects both families, even for VRF egress.
f nft add rule inet probe forward counter drop
probe filtered blocked
f nft flush chain inet probe forward
f nft 'add rule inet probe forward meta l4proto { icmp, ipv6-icmp } counter'
e ip link del vx
e ip link del br104
e ip addr add 192.0.2.3/24 dev eth0
overlay e 3 1
e ip route replace 10.0.0.0/24 via 192.0.2.1 dev br104 onlink
e ip -6 route replace 2001:db8:1::/64 via ::ffff:192.0.2.1 dev br104 onlink
adjacency f 3
defaults 104009 3
dump
probe moved reachable
# Withdraw the source default with the importing VRF route still present.
f ip route del table 104009 default
f ip -6 route del table 104009 default
probe withdrawn blocked
# Deliberately make main usable to expose lookup fall-through.
defaults main 3
probe main-fallback reachable
f ip route add table 104009 unreachable default metric 4278198272
f ip -6 route add table 104009 unreachable default metric 4278198272
probe guarded blocked
f ip route del table main default
f ip -6 route del table main default
defaults 104009 3
probe restored reachable
defaults 54 3
f ip route replace table 104009 10.0.0.0/24 dev lan
f ip -6 route replace table 104009 2001:db8:1::/64 dev lan
dump
probe resolved reachable
shadow add
probe resolved-shadow reachable
shadow del
f nft list table inet probe
f nft add rule inet probe forward counter drop
probe resolved-filtered blocked
f nft flush chain inet probe forward
# Removing only the source path cannot invalidate a copied next hop.
f ip route del table 104009 default via 192.0.2.3
f ip -6 route del table 104009 default via ::ffff:192.0.2.3
probe stale-copy reachable
# Model a synchronized withdrawal with an otherwise usable main table.
defaults main 3
f ip route add table 54 unreachable default metric 4278198272
f ip -6 route add table 54 unreachable default metric 4278198272
f ip route del table 54 default via 192.0.2.3
f ip -6 route del table 54 default via ::ffff:192.0.2.3
probe copy-withdrawn blocked
defaults 104009 3
f ip route replace table 54 default dev vrf104009
f ip -6 route replace table 54 default dev vrf104009
f ip route replace table 104009 10.0.0.0/24 dev vrf54
f ip -6 route replace table 104009 2001:db8:1::/64 dev vrf54
probe before-removal reachable
f ip link del vrf104009
dump
probe removed blocked
sleep 0.3
kill -0 "$capture"
echo "PASS: forwarding observations matched"

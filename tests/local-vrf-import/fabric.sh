#!/usr/bin/env bash
# Real Type-5 defaults through an FRR leaf, zebra-rs gateway and two FRR receivers.
set -euo pipefail
stage=$(realpath "$(dirname "$0")/../../bdd/.stage")
test -x "$stage/bin/zebra-rs"
dir=$(mktemp -d)
fw=gw3018-$$
origin=origin3018-$$
a=leafA3018-$$
b=leafB3018-$$
pids=()
containers=()
namespaces=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" || true; done
    for id in "${containers[@]}"; do docker rm -f "$id" >/dev/null || true; done
    for ns in "${namespaces[@]}"; do ip netns del "$ns" || true; done
    rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
for ns in "$fw" "$origin"; do
    ip netns add "$ns"
    namespaces+=("$ns")
    ip -n "$ns" link set lo up
done
for leaf in "$a" "$b"; do
    id=$(docker run --pull never -d --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --name "$leaf" \
        --entrypoint sh quay.io/frrouting/frr:10.4.1 -c \
        'touch /etc/frr/frr.conf /etc/frr/vtysh.conf; sed -i s/bgpd=no/bgpd=yes/ /etc/frr/daemons; exec /usr/lib/frr/docker-start')
    containers+=("$id")
    ip netns attach "$leaf" "$(docker inspect -f '{{.State.Pid}}' "$id")"
    namespaces+=("$leaf")
done
link() {
    ip -n "$1" link add p"$3" type veth peer name p"$3" netns "$2"
    ip -n "$1" addr add 192.0."$3".1/24 dev p"$3"
    ip -n "$2" addr add 192.0."$3".2/24 dev p"$3"
    ip -n "$1" link set p"$3" up
    ip -n "$2" link set p"$3" up
}
link "$fw" "$a" 1
link "$fw" "$b" 2
link "$origin" "$a" 3
ip -n "$fw" route add 192.0.3.1/32 via 192.0.1.2
ip -n "$b" route add 192.0.1.1/32 via 192.0.2.1

leaf_config() {
    local leaf=$1 number=$2
    local peers=("192.0.$number.1 65000")
    if [[ $leaf = "$a" ]]; then peers+=("192.0.3.1 65020"); fi
    {
        echo "configure terminal"
        echo "router bgp 6501$number"
        echo "bgp router-id 192.0.$number.2"
        echo "no bgp ebgp-requires-policy"
        echo "no bgp default ipv4-unicast"
        for peer in "${peers[@]}"; do
            echo "neighbor ${peer% *} remote-as ${peer#* }"
        done
        echo "address-family l2vpn evpn"
        for peer in "${peers[@]}"; do
            echo "neighbor ${peer% *} activate"
            echo "neighbor ${peer% *} soft-reconfiguration inbound"
        done
        echo end
    } | docker exec -i "$leaf" vtysh
}
for leaf in "$a" "$b"; do
    for i in {1..30}; do
        if docker exec "$leaf" vtysh -d bgpd -c 'show version' >/dev/null 2>&1; then break; fi
        sleep 0.3
    done
    docker exec "$leaf" vtysh -d bgpd -c "show version"
done
leaf_config "$a" 1
leaf_config "$b" 2

vrf() {
    local name=$1 vni=$2
    echo "set vrf $name evpn route-target import 65000:$vni"
    echo "set vrf $name evpn route-target export 65000:$vni"
    echo "set bridge br$vni"
    echo "set vxlan vx$vni vni $vni"
    echo "set vxlan vx$vni local-address $rid"
    echo "set vxlan vx$vni bridge br$vni"
    echo "set interface br$vni vrf $name"
    echo "set router bgp vrf $name rd $asn:$vni"
    echo "set router bgp vrf $name encapsulation vxlan"
    echo "set router bgp vrf $name afi-safi evpn l3vni $vni"
    echo "set router bgp vrf $name afi-safi evpn router-mac 02:00:00:00:$vni:0$index"
    for af in ipv4 ipv6; do
        echo "set router bgp vrf $name afi-safi evpn advertise-$af true"
        if [[ $name = internet ]]; then
            echo "set vrf internet $af route-target export 65535:99"
        else
            echo "set vrf tenant $af route-target import 65535:99"
        fi
    done
    if [[ $ns = "$fw" ]]; then echo "set router bgp vrf $name gateway-pe true"; fi
}
config() {
    local index=$1 asn=$2 rid=192.0.$1.1
    shift 2
    echo "set system hostname $ns"
    echo "set router bgp global as $asn"
    echo "set router bgp global router-id $rid"
    echo "set router bgp timer adv-interval ebgp 0"
    echo "set router bgp afi-safi evpn advertise-all-vni true"
    echo "set router bgp afi-safi evpn kernel-route-exchange true"
    echo "set router bgp afi-safi evpn encapsulation vxlan"
    echo "set router bgp afi-safi evpn vtep-source $rid"
    for pair in "$@"; do
        local neighbor="set router bgp neighbor 192.0.${pair%:*}.2"
        echo "$neighbor remote-as ${pair#*:}"
        echo "$neighbor enabled true"
        echo "$neighbor afi-safi ipv4 enabled false"
        echo "$neighbor afi-safi evpn enabled true"
    done
    vrf internet 99
    if [[ $ns = "$fw" ]]; then
        vrf tenant 54
    else
        echo "set router bgp vrf internet afi-safi ipv4 network 0.0.0.0/0"
        echo "set router bgp vrf internet afi-safi ipv6 network ::/0"
    fi
}
ip netns exec "$fw" tcpdump -U -i any -w - 'tcp port 179' > "$dir/bgp.pcap" &
capture=$!
pids+=("$capture")
sleep 0.3
for ns in "$fw" "$origin"; do
    if [[ $ns = "$fw" ]]; then config 1 65000 1:65011 2:65012; else config 3 65020 3:65011; fi > "$dir/$ns.conf"
    ip netns exec "$ns" "$stage/bin/zebra-rs" --yang-path "$stage/share/zebra-rs/yang" \
        --config-file "$dir/$ns.conf" >"$dir/$ns.log" 2>&1 &
    pids+=("$!")
done
show() { ip netns exec "$1" "$stage/bin/vtyctl" show "show bgp $2"; }
for i in {1..35}; do
    if [[ $(docker exec "$b" vtysh -c 'show bgp l2vpn evpn' |
        grep -c 'Rmac:02:00:00:00:54:01') -eq 2 ]]; then break; fi
    sleep 1
done
for ns in "$origin" "$fw"; do
    tail -10 "$dir/$ns.log"
    show "$ns" summary
    show "$ns" evpn
    show "$ns" 'vrf internet'
done
show "$fw" 'vrf tenant'
sleep 1
kill -INT "$capture"
wait "$capture"
pids=("${pids[@]:1}")
tshark -r "$dir/bgp.pcap" -Y 'bgp.evpn.nlri.prefix_len == 0' -T fields \
    -e ip.src -e ip.dst -e bgp.evpn.nlri.rd -e bgp.update.path_attribute.as_path_segment.as4 \
    -e bgp.evpn.nlri.ip.addr -e bgp.evpn.nlri.ipv6.addr | tee "$dir/wire"
# RD 65000:54 in network byte order. A TCP segment can contain multiple UPDATEs.
for dst in 192.0.1.2 192.0.2.2; do
    awk -F '\t' -v dst="$dst" '
        $2 == dst && $3 ~ /0000fde800000036/ && $4 ~ /65000,65011,65020/ {
            if ($5 ~ /0[.]0[.]0[.]0/) v4=1
            if ($6 ~ /::/) v6=1
        }
        END {exit !(v4 && v6)}' "$dir/wire"
done
for leaf in "$a" "$b"; do
    docker exec "$leaf" vtysh -c 'show bgp l2vpn evpn' | tee "$dir/$leaf.rib"
    grep -q 'Route Distinguisher: 65020:99' "$dir/$leaf.rib"
done
if grep -q 'Route Distinguisher: 65000:54' "$dir/$a.rib"; then
    echo 'Unexpected tenant RD on the leaf whose AS is in the path' >&2
    exit 1
fi
sed -n '/^Route Distinguisher: 65000:54$/,/^Route Distinguisher: 65020:99$/p' "$dir/$b.rib" > "$dir/tenant"
for prefix in 0.0.0.0 ::; do
    grep -Fq "*>  [5]:[0]:[0]:[$prefix]" "$dir/tenant"
done
[[ $(grep -c '65000 65011 65020 i' "$dir/tenant") -eq 2 ]]
echo 'PASS: tenant defaults on both sessions, selected only by AS 65012'

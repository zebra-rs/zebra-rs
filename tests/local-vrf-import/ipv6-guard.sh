#!/usr/bin/env bash
# Compare ways to close the IPv6 table of a VRF while SRv6 keeps working.
#
#   h --lan-- fw (vrf54) --wan1/wan2-- pe (End.DT46 into vrf54) --dummy x
#                 \------up2---------- backup, the default of the main table
set -euo pipefail
fw=g6fw-$$ host=g6h-$$ pe=g6pe-$$ backup=g6b-$$
created=()
cleanup() { for ns in "${created[@]}"; do ip netns del "$ns" || true; done; }
trap cleanup EXIT
trap 'exit 1' INT TERM
f() { ip netns exec "$fw" "$@"; }
h() { ip netns exec "$host" "$@"; }
p() { ip netns exec "$pe" "$@"; }
b() { ip netns exec "$backup" "$@"; }
for ns in "$fw" "$host" "$pe" "$backup"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
    ip netns exec "$ns" sysctl -qw net.ipv6.conf.default.accept_dad=0 \
        net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
        net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.default.seg6_enabled=1 \
        net.ipv6.conf.lo.seg6_enabled=1
done
for n in f p; do
    $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.vrf.strict_mode=1
    $n ip link add vrf54 type vrf table 54
    $n ip link set vrf54 up
done
f ip link add lan type veth peer name eth0 netns "$host"
f ip link add wan1 type veth peer name wan1 netns "$pe"
f ip link add wan2 type veth peer name wan2 netns "$pe"
f ip link add up2 type veth peer name eth0 netns "$backup"
f ip link set lan master vrf54
for i in lan wan1 wan2 up2; do f ip link set $i up; done
for i in 1 2; do
    p ip link set wan$i up
    f ip addr add fd00:$i::1/64 dev wan$i
    p ip addr add fd00:$i::2/64 dev wan$i
done
f ip addr add 10.0.0.1/24 dev lan
f ip addr add 2001:db8:1::1/64 dev lan
h ip link set eth0 up
h ip addr add 10.0.0.2/24 dev eth0
h ip addr add 2001:db8:1::2/64 dev eth0
h ip route add default via 10.0.0.1
h ip -6 route add default via 2001:db8:1::1
# The remote site, in the VRF of the PE.
p ip link add x type dummy
p ip link set x master vrf54 up
p ip addr add 10.9.0.1/32 dev x
p ip addr add 2001:db8:9::1/128 dev x
# The locators: fc00:f::/48 is the firewall's, fc00:e::/48 the PE's.
f ip addr add fc00:f::1/128 dev lo
p ip addr add fc00:e::1/128 dev lo
f ip -6 route add fc00:e::/48 via fd00:1::2
p ip -6 route add fc00:f::/48 via fd00:1::1
f ip sr tunsrc set fc00:f::1
p ip sr tunsrc set fc00:e::1
f ip -6 route add fc00:f::54/128 encap seg6local action End.DT46 vrftable 54 dev vrf54
p ip -6 route add fc00:e::54/128 encap seg6local action End.DT46 vrftable 54 dev vrf54
p ip -6 route add fc00:e::e/128 encap seg6local action End dev wan1
p ip -6 route add fc00:e::d/128 encap seg6local action End.DT6 table main dev wan1
f ip route add 10.9.0.0/24 table 54 encap seg6 mode encap segs fc00:e::54 dev wan1
f ip -6 route add 2001:db8:9::/64 table 54 encap seg6 mode encap segs fc00:e::54 dev wan1
p ip route add 10.0.0.0/24 table 54 encap seg6 mode encap segs fc00:f::54 dev wan1
p ip -6 route add 2001:db8:1::/64 table 54 encap seg6 mode encap segs fc00:f::54 dev wan1
# The host can send from the firewall's encapsulation source.
h ip addr add fc00:f::1/128 dev lo
# The main table's own way out, which the VRF must not use.
b ip link set eth0 up
b ip addr add fd00:b::2/64 dev eth0
b ip addr add 2001:db8:bb::1/128 dev lo
b ip -6 route add default via fd00:b::1
f ip addr add fd00:b::1/64 dev up2
f ip -6 route add default via fd00:b::2
# Packets from the VRF that are on their way to a SID without being
# encapsulated, and those in the clear at the backup.
p nft add table inet probe
p nft 'add chain inet probe in { type filter hook prerouting priority -300; }'
p nft 'add counter inet probe direct'
p nft 'add rule inet probe in ip6 saddr 2001:db8:1::2 ip6 daddr fc00:e::/48 counter name direct'
p nft 'add counter inet probe spoofsid'
p nft 'add rule inet probe in ip6 saddr fc00:f::1 ip6 daddr fc00:e::54 meta l4proto ipv6-icmp counter name spoofsid'
p nft 'add counter inet probe wan2'
p nft 'add rule inet probe in iifname wan2 ip6 daddr fc00:e::54 counter name wan2'
b nft add table inet probe
b nft 'add chain inet probe in { type filter hook prerouting priority -300; }'
b nft 'add counter inet probe leak'
b nft 'add rule inet probe in ip6 saddr 2001:db8:1::/64 counter name leak'
b nft 'add counter inet probe spoof'
b nft 'add rule inet probe in ip6 saddr fc00:f::1 ip6 daddr 2001:db8:bb::1 counter name spoof'
b nft 'add counter inet probe sid'
b nft 'add rule inet probe in ip6 daddr fc00:e::/48 counter name sid'
count() { $1 nft reset counter inet probe "$2" | sed -n 's/.*packets \([0-9]*\) .*/\1/p'; }
ok() { if "$@" >/dev/null 2>&1; then printf yes; else printf no; fi; }

guard() { f ip -6 route "$1" unreachable default table 54 metric 4278198272; }
move() { f ip -6 route replace fc00:e::/48 via "fd00:$1::2"; }
# What is installed beside the guard by each variant, and taken out again.
variant() {
    local do=$1
    case $2 in
    open) ;;
    guard) guard "$do" ;;
    route) guard "$do"; f ip -6 route "$do" fc00:e::54/128 via fd00:1::2 dev wan1 table 54 ;;
    throw) guard "$do"; f ip -6 route "$do" throw fc00:e::54/128 table 54 ;;
    rule-to) guard "$do"; f ip -6 rule "$do" pref 900 to fc00:e::/48 lookup main ;;
    rule-from) guard "$do"; f ip -6 rule "$do" pref 900 from fc00:f::1 lookup main ;;
    rule-both) guard "$do"; f ip -6 rule "$do" pref 900 from fc00:f::1 to fc00:e::/48 iif vrf54 lookup main ;;
    esac
}
uname -r
f ip -6 rule
# Neighbors first, so that no variant pays for resolving them.
for i in 1 2; do f ping -c1 -W2 fd00:$i::2 >/dev/null; done
f ping -c1 -W2 fd00:b::2 >/dev/null
h ping -c1 -W2 2001:db8:1::1 >/dev/null
h ping -c1 -W2 10.0.0.1 >/dev/null
printf '%-10s %-7s %-7s %-8s %-8s %-6s %-6s %-7s %-7s %-9s %s\n' \
    variant srv6-4 srv6-6 local-4 local-6 leak spoof moved on-wan2 direct no-sid-route
for v in open guard route throw rule-to rule-from rule-both; do
    variant add $v
    for c in "p direct" "p wan2" "b leak" "b sid"; do count $c >/dev/null; done
    s4=$(ok h ping -c1 -W1 10.9.0.1) s6=$(ok h ping -c1 -W1 2001:db8:9::1)
    l4=$(ok f ip vrf exec vrf54 ping -c1 -W1 -I 10.0.0.1 10.9.0.1)
    l6=$(ok f ip vrf exec vrf54 ping -c1 -W1 -I 2001:db8:1::1 2001:db8:9::1)
    h ping -c1 -W1 2001:db8:bb::1 >/dev/null 2>&1 || true
    f ip vrf exec vrf54 ping -c1 -W1 -I 2001:db8:1::1 2001:db8:bb::1 >/dev/null 2>&1 || true
    leak=$(count b leak)
    count b spoof >/dev/null
    h ping -c1 -W1 -I fc00:f::1 2001:db8:bb::1 >/dev/null 2>&1 || true
    spoof=$(count b spoof)
    # The underlay takes another way to the PE.
    move 2
    count p wan2 >/dev/null
    m=$(ok h ping -c1 -W1 2001:db8:9::1) w2=$(count p wan2)
    move 1
    h ping -c1 -W1 fc00:e::54 >/dev/null 2>&1 || true
    direct=$(count p direct)
    # The underlay loses the way to the PE.
    f ip -6 route del fc00:e::/48
    count b sid >/dev/null
    h ping -c1 -W1 2001:db8:9::1 >/dev/null 2>&1 || true
    sid=$(count b sid)
    move 1
    printf '%-10s %-7s %-7s %-8s %-8s %-6s %-6s %-7s %-7s %-9s %s\n' \
        $v $s4 $s6 $l4 $l6 "$leak" "$spoof" $m "$w2" "$direct" "$sid"
    variant del $v
done

# A list of segments: the outer destination is the first one.
f ip -6 route replace 2001:db8:9::/64 table 54 encap seg6 mode encap segs fc00:e::e,fc00:e::54 dev wan1
guard add
f ip -6 route add throw fc00:e::54/128 table 54
echo "two segments, throw for the last:  $(ok h ping -c1 -W1 2001:db8:9::1)"
f ip -6 route del throw fc00:e::54/128 table 54
f ip -6 route add throw fc00:e::e/128 table 54
echo "two segments, throw for the first: $(ok h ping -c1 -W1 2001:db8:9::1)"

# A host that sends to the SID itself, from its own address and from the
# firewall's encapsulation source, without and with a filter at the VRF's
# interface. The filter must leave the encapsulated traffic alone.
direct() {
    count p direct >/dev/null
    count p spoofsid >/dev/null
    h ping -c1 -W1 -I 2001:db8:1::2 fc00:e::54 >/dev/null 2>&1 || true
    h ping -c1 -W1 -I fc00:f::1 fc00:e::54 >/dev/null 2>&1 || true
    echo "$1: own-source $(count p direct) spoofed-source $(count p spoofsid) srv6 $(ok h ping -c1 -W1 2001:db8:9::1)"
}
f ip -6 route del throw fc00:e::e/128 table 54
f ip -6 route replace 2001:db8:9::/64 table 54 encap seg6 mode encap segs fc00:e::54 dev wan1
guard del
for v in throw rule-both; do
    variant add $v
    direct "$v"
    f nft add table inet edge
    f nft 'add chain inet edge in { type filter hook prerouting priority -300; }'
    f nft 'add rule inet edge in iifname lan ip6 daddr fc00:e::/48 drop'
    direct "$v, filter"
    f nft delete table inet edge
    variant del $v
done

# The way to the SID in the main table encapsulates in its turn, as a
# TI-LFA repair or a Mirror SID does: one more lookup, by the SID of that
# route, which starts in the VRF's table again.
guard add
f ip -6 route add throw fc00:e::54/128 table 54
for mode in encap:fc00:e::d inline:fc00:e::e; do
    sid=${mode#*:} mode=${mode%%:*}
    f ip -6 route replace fc00:e::54/128 encap seg6 mode $mode segs "$sid" dev wan1
    echo "$mode in the main table, throw for the VRF's SID:     $(ok h ping -c1 -W1 2001:db8:9::1)"
    f ip -6 route add throw "$sid/128" table 54
    echo "$mode in the main table, and for the main table's SID: $(ok h ping -c1 -W1 2001:db8:9::1)"
    f ip -6 route del throw "$sid/128" table 54
done

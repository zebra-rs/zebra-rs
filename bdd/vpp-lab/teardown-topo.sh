#!/bin/bash
# Tear down what setup-topo.sh started. Run as root.
RUN=${VPP_LAB_RUN:-/run/vpp-lab}
for r in r1 r2; do
    for f in zebra.pid vpp.pid; do
        [ -f "$RUN/$r/$f" ] && kill "$(cat "$RUN/$r/$f")" 2>/dev/null
    done
done
sleep 1
for ns in vl-h1 vl-r1 vl-r2 vl-h2; do
    # whatever is still inside
    for p in $(ip netns pids $ns 2>/dev/null); do kill -9 "$p" 2>/dev/null; done
    ip netns del $ns 2>/dev/null
done
rm -rf "$RUN"
rm -f /dev/shm/vl-r1-* /dev/shm/vl-r2-*
echo "topology down"

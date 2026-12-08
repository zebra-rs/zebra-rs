#!/bin/sh
# SIGINT to the zebra-rs of the network namespace this is run in, and a
# wait until it has gone.
#
#   interrupt_daemon.sh
#
# `I stop zebra-rs` kills the daemon, which then cleans up nothing. This
# is for a feature that reads what a daemon leaves behind when it is
# asked to stop: on SIGINT it takes down what it made. The daemon is
# found by its namespace, so that no other run's is touched.
ns=$(ip netns identify $$)
[ -n "$ns" ] || { echo "not in a named network namespace"; exit 1; }
found=0
for pid in $(ip netns pids "$ns"); do
    [ "$(cat "/proc/$pid/comm" 2>/dev/null)" = zebra-rs ] || continue
    found=1
    kill -INT "$pid"
    i=0
    while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 150 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    if kill -0 "$pid" 2>/dev/null; then
        echo "zebra-rs $pid is still there"
        exit 1
    fi
    echo "zebra-rs $pid stopped"
done
[ "$found" = 1 ] || echo "no zebra-rs in $ns"

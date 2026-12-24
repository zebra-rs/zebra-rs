#!/bin/sh
# Send signals to the process a pid file names, one right behind the
# other, and wait until it has gone.
#
#   signal_pidfile.sh PIDFILE SIGNAL...
#
# `signal_pidfile.sh FILE INT` is the unit's ExecStop, and
# `signal_pidfile.sh FILE TERM` a plain `kill`. `signal_pidfile.sh FILE
# INT TERM` is what `systemctl stop zebra-rs` does: the unit's
# `ExecStop=/bin/kill -INT`, and systemd's own SIGTERM as soon as that
# command has returned. zebra-rs then shuts down in order, taking back
# what it would not find again. (`I stop zebra-rs` kills it outright,
# which is the other case: everything stays for the next run to take
# over.)
#
# The wait is for the step that starts zebra-rs again. The VRF devices
# are gone before the process is, and until then it holds the address of
# its vty socket: a daemon started in between finds it in use and exits.
pid=$(cat "$1") || exit 1
shift
first=1
for sig; do
    if [ "$first" = 1 ]; then
        kill -"$sig" "$pid" || exit 1
        first=0
    else
        # The process may be gone by the second one.
        kill -"$sig" "$pid" 2>/dev/null || true
    fi
done
i=0
while kill -0 "$pid" 2>/dev/null; do
    if [ "$i" -ge 150 ]; then
        echo "process $pid is still there 15 s after $*" >&2
        exit 1
    fi
    sleep 0.1
    i=$((i + 1))
done

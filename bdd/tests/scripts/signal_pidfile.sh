#!/bin/sh
# Send signals to the process a pid file names, one right behind the
# other.
#
#   signal_pidfile.sh PIDFILE SIGNAL...
#
# `signal_pidfile.sh FILE TERM` is a plain `kill`. `signal_pidfile.sh
# FILE INT TERM` is what `systemctl stop zebra-rs` does: the unit's
# `ExecStop=/bin/kill -INT`, and systemd's own SIGTERM as soon as that
# command has returned.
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

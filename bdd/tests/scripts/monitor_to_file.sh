#!/bin/sh
# monitor_to_file.sh OUT ARGS…
#
# Run `vtyctl monitor ARGS…` with what it prints appended to OUT, for a
# feature to read with `command "cat OUT" …`, until OUT is removed or is
# another file: then stop the monitor. Removing OUT is how a feature makes
# the client go. A spawned process outlives Teardown (deleting a namespace
# kills nothing), and /tmp is the host's: watching OUT's inode also ends a
# helper left from an earlier run once a later run makes OUT again.
out=$1
shift
rm -f "$out"
: > "$out"
ino=$(stat -c %i "$out")
vtyctl monitor "$@" >> "$out" 2>&1 &
pid=$!
while kill -0 "$pid" 2>/dev/null; do
  if [ ! -e "$out" ] || [ "$(stat -c %i "$out" 2>/dev/null)" != "$ino" ]; then
    kill "$pid"
    exit 0
  fi
  sleep 0.2
done

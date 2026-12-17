#!/usr/bin/env bash
# Run from the workspace root with Net-SNMP tools, snmpd and snmptrapd on PATH.
set -euo pipefail
umask 077
work=$(mktemp -d)
cleanup() {
    local result=$?
    if [[ -n ${master:-} ]]; then kill "$master" 2>/dev/null || true; fi
    if [[ -n ${receiver:-} ]]; then kill "$receiver" 2>/dev/null || true; fi
    wait || true
    if ((result)); then cat "$work"/*.log >&2; fi
    rm -rf "$work"
}
trap cleanup EXIT
export SNMPCONFPATH="$work" SNMP_PERSISTENT_DIR="$work/persistent" MIBS=""
mkdir "$SNMP_PERSISTENT_DIR"
export TEST_AGENTX_SOCKET="$work/master"
read -r TEST_SNMP_TARGET receiver_addr < <(bash "$(dirname "$0")/configure.sh" "$work")
export TEST_SNMP_TARGET
snmptrapd -f -Lo -On -C -c "$work/receiver.conf" "$receiver_addr" >"$work/traps.log" 2>&1 &
receiver=$!
snmpd -f -Lo -C -c "$work/master.conf" -p "$work/master.pid" >"$work/master.log" 2>&1 &
master=$!
if [[ ${1:-} == --scale ]]; then
    cargo test -p zebra-rs bgp::snmp::tests::net_snmp_scale -- --ignored --exact --nocapture
    exit 0
fi
cargo test -p zebra-rs bgp::snmp::tests::net_snmp_interop -- --ignored --exact
for branch in 0 7; do
    for event in 1 2; do
        [[ $(grep -Fc "OID: .1.3.6.1.2.1.15.$branch.$event" "$work/traps.log") == 1 ]]
    done
done
for event in 1 2; do
    [[ $(grep -Fc "OID: .1.3.6.1.4.1.32473.1.0.$event" "$work/traps.log") == 1 ]]
done
[[ $(grep -Fc '.1.3.6.1.4.1.32473.1.2.1.6.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1 = Gauge32: 4200000001' "$work/traps.log") == 2 ]]
for event in 1 2; do
    [[ $(grep -Fc "OID: .1.3.6.1.3.5.1.0.$event" "$work/traps.log") == 1 ]]
done
[[ $(grep -Fc '.1.3.6.1.3.5.1.1.2.1.13.1.2.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1 = INTEGER:' "$work/traps.log") == 2 ]]
grep -Fq '.1.3.6.1.3.5.1.1.3.1.1.1.2.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1 = Gauge32: 6' "$work/traps.log"

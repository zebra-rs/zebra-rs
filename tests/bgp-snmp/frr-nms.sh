#!/usr/bin/env bash
# Optional TEST_FRR_NMS hook for net-snmp.sh. Supply a local copy of the
# LibreNMS VyOS BGP4V2-MIB, BGP4V2-TC-MIB and their imports in MIBDIRS.
set -euo pipefail
: "${MIBDIRS:?Set MIBDIRS to the directory containing the LibreNMS VyOS MIBs}"
: "${TEST_SNMP_TARGET:?Run via tests/bgp-snmp/net-snmp.sh}"
export MIBS=BGP4V2-MIB
base=.1.3.6.1.3.5.1.1
v4=1.1.192.0.2.9
v6=1.2.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1
# LibreNMS/OS/Traits/Bgp4V2Mib.php with the VyOS counters flag disabled,
# plus the local AS fallback in LibreNMS/OS/Vyos.php.
while read -r name suffix; do
    symbol="BGP4V2-MIB::bgp4V2$name"
    oid=$(snmptranslate -On "$symbol")
    [[ $oid == "$base.$suffix" ]]
    result=$(snmpbulkwalk -v3 -On "$TEST_SNMP_TARGET" "$symbol")
    grep -Fq "$oid.$v6 = " <<<"$result"
    # Only the IPv6 fixture peer has a configured description.
    if [[ $name != PeerDescription ]]; then
        grep -Fq "$oid.$v4 = " <<<"$result"
    fi
done <<'COLUMNS'
PeerRemoteAs 2.1.10
PeerState 2.1.13
PeerAdminStatus 2.1.12
PeerLocalAddr 2.1.3
PeerDescription 2.1.14
PeerLastErrorCodeReceived 3.1.1
PeerLastErrorSubCodeReceived 3.1.2
PeerLastErrorReceivedText 3.1.4
PeerFsmEstablishedTime 4.1.1
PeerInUpdatesElapsedTime 4.1.2
PeerLocalAs 2.1.7
COLUMNS

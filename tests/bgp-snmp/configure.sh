#!/usr/bin/env bash
# Create private SNMPv3 profiles for either the unit fixture or the live BDD.
set -euo pipefail
umask 077
work=$1
TEST_AGENTX_SOCKET=$work/master
read -r port traps < <(python3 - <<'PY'
import socket
sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
print(*(sock.getsockname()[1] for sock in sockets))
PY
)
TEST_SNMP_TARGET="udp:127.0.0.1:$port"
secret=$(openssl rand -hex 16)
cat > "$work/snmp.conf" <<CONF
defSecurityName monitor
defSecurityLevel authPriv
defAuthType SHA
defPrivType AES
defAuthPassphrase $secret
defPrivPassphrase $secret
CONF
cat > "$work/master.conf" <<CONF
agentAddress $TEST_SNMP_TARGET
master agentx
agentXSocket $TEST_AGENTX_SOCKET
engineID zebra
createUser monitor SHA "$secret" AES
group bgpReaders usm monitor
view bgpOnly included .1.3.6.1.2.1.15
view bgpOnly included .1.3.6.1.3.5.1
view bgpOnly included .1.3.6.1.4.1.32473.1
access bgpReaders "" usm priv exact bgpOnly none none
access bgpReaders blue usm priv exact bgpOnly none none
trapsess -v 3 -u monitor -l authPriv -a SHA -A $secret -x AES -X $secret udp:127.0.0.1:$traps
CONF
# Net-SNMP enterprise prefix + text format + "zebra" in hex.
cat > "$work/receiver.conf" <<CONF
createUser -e 0x80001f88047a65627261 monitor SHA "$secret" AES
authUser log monitor priv
CONF
echo "$TEST_SNMP_TARGET udp:127.0.0.1:$traps"

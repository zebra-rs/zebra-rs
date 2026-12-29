# IS-IS SRv6 on a LAN with more routers than one IS Reach entry has room for

## Overview

Every router of a broadcast LAN advertises an SRv6 LAN End.X SID for each
of the others under its one IS Reach entry for the LAN. The SIDs of seven
neighbours are more than the 255 octets of a TLV. RFC 9352 section 8.2:
"multiple TLVs for the same DIS neighbor may be required in order to
advertise all the SRv6 SIDs associated with that neighbor."

The entry was cut off instead, and the routers that received it read no
link from its sender to the LAN: no router had a route to another one,
for IPv4 or IPv6.

Eight L2 routers (a1 to a8) share one broadcast LAN (br0), each with a
loopback 10.0.0.X/32 and 2001:db8::X/128 and a locator fcbb:bbbb:X::/48.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| Every router of the LAN reaches every other one | |
| Every LAN End.X SID of a router is received | |
| Teardown topology | |

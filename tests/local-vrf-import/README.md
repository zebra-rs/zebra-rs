# Phase 1 probes for local VRF imports

Run these independent experiments from the repository root on a Linux
development host. Both use sudo, create temporary network namespaces and
remove them on exit. Read the [results and limitations](../../docs/design/bgp-local-vrf-import-plan.md#phase-1-results)
before interpreting a pass. The tests reproduce undesirable behavior too.

```sh
sudo tests/local-vrf-import/forwarding.sh >forwarding.log 2>packets.log
PROFILE=debug make -C bdd stage
sudo tests/local-vrf-import/fabric.sh >fabric.log
```

- `forwarding.sh` needs iproute2, VRF, bridge, VXLAN, nftables, tcpdump,
  sysctl and iputils ping. It programs the routes, FDB and neighbors by
  hand. Both families are tested between the connected host (`h`) and
  remote exit (`e`) in both directions. The exit also pings the firewall's
  own tenant addresses with and without explicit host routes. Inspect
  route lookups and table dumps on stdout and decoded packets on stderr.
  The main-table, stale-copy and unguarded device-removal cases deliberately
  check that traffic escapes. The removal test uses a separate veth pair
  (`up2` and `backup`) that survives deletion of the internet VRF.
- `fabric.sh` uses the staged zebra-rs and schema, tcpdump, tshark and two
  Docker containers with NET_ADMIN and SYS_ADMIN for FRR. It requires
  the local image `quay.io/frrouting/frr:10.4.1` and disables image pulls.
  Each container starts with networking disabled and receives veth links
  to the test namespaces. The probe uses numbered eBGP sessions with
  no import/export route maps. It checks transmitted defaults and the
  FRR EVPN tables, without relaxing AS-loop checks. The capture is
  decoded into the log and the temporary pcap is deleted on exit.

Neither experiment uses the proposed `import-vrf` command. They test
Linux forwarding and the current gateway export behavior separately.

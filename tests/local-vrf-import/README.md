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
  hand. Each probe checks IPv4 and IPv6 in both directions. In the logs
  `h` is the connected host and `e` the remote exit. Inspect the table
  dumps on stdout and decoded packets on stderr. The main-table and
  stale-copy cases deliberately check that the unprotected path leaks.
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

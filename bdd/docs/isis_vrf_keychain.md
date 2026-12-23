# IS-IS authentication on a per-VRF instance

## Overview

`router isis vrf <name>` takes `area-password`, `domain-password` and, on
an interface, `hello-authentication`, as the default instance does. The
keys of a key-chain come from the policy task, which answers the
instance that asks: the one of a VRF has to ask in its own name.

An inline `password` wins over the key-chain next to it, and an
interface without `hello-authentication` signs nothing. Either way the
neighbour, which has the key-chain, refuses the Hellos.

## Test Topology

```
    v1 [vrf-a: v1-v2 192.168.95.1/30] ---p2p--- v2-v1 192.168.95.2/30 [v2, lo 10.0.95.2/32]
       vrf-a instance: HELLO, LSP                 default instance: HELLO, LSP
       static 203.0.113.0/24 redistributed
```

## Config Files

- v1.yaml: the instance of vrf-a with the key-chains HELLO and LSP.
- v1-rekeyed.yaml: v1 with another key in HELLO.
- v2.yaml: the neighbour, with v1's keys in its default instance.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| The VRF instance and its neighbour authenticate each other | |
| Each takes the LSPs the other signed | |
| A new key in the chain reaches the VRF instance | |
| And the old key again | |
| An inline password wins over the key-chain | |
| And the key-chain is used again without it | |
| Hellos without authentication are refused | |
| Teardown topology | |

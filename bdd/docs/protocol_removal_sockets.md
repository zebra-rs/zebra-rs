# A routing protocol taken out of the configuration closes its sockets

## Overview

The loop that reads a protocol's socket is a task of its own, and holds
the socket. Taking the protocol out of the configuration stopped the
instance and not that task: the socket stayed open, and another one was
opened when the protocol came back. IS-IS left one per interface, and
each of them went on receiving every frame of the interface; BFD and
STAMP, which run for as long as a protocol needs them, left their
listeners (ports 3784, 4784 and 862).

Each scenario configures one protocol on d1, a dummy interface, checks
that `ss` lists the sockets, takes the protocol out, and checks that it
lists none of them any more.

## Test Scenarios

| Scenario | Result |
|----------|--------|
| One router with one interface | |
| IS-IS, with BFD and STAMP | |
| OSPFv2 | |
| OSPFv3 | |
| BGP, with BFD | |
| Teardown topology | |

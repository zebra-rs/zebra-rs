@serial
@bgp_unnumbered_neighbor
Feature: BGP IPv6 unnumbered neighbor discovered via Router Advertisements
  As a network operator running BGP over IPv6-only point-to-point links
  I want a peer keyed by its outbound interface (no configured remote
  address) to be discovered from the neighbour's Router Advertisement,
  establish a session over the link-local, carry IPv4 routes via
  RFC 8950 Extended Next Hop Encoding, and forward IPv4 traffic
  through the kernel FIB over the IPv6 link-local next-hop (RFC 5549
  style `via inet6 fe80::.. dev i1`).

  This exercises the full unnumbered path end-to-end through the
  YAML/YANG/CLI stack — ND RA send + receive, NeighborDiscovered →
  interface-keyed Peer materialization, the active-connect over
  fe80::%ifindex AND the passive accept that binds an inbound
  link-local connection back to its interface-keyed peer (both ends
  connect actively and accept passively, so a collision must resolve
  into a single Established session), ENHE-carried IPv4 routes, and
  the v4-over-v6 dataplane: each router owns an IPv4 LAN prefix on a
  dummy interface, learns the other's via ENHE, installs it in the
  kernel with the v6 link-local gateway, and pings across.

  Test Topology (P2P veth, link-local only — no v4/global-v6 addrs on
  i1; the LAN prefixes live on dummy interfaces):
  ```
   10.10.1.0/24 (lan)                      10.10.2.0/24 (lan)
        (i1)                                   (i1)
    ┌────┴────┐                            ┌────┴────┐
    │   z1    │────────── P2P ─────────────│   z2    │
    │ AS65001 │       fe80:: <-> fe80::    │ AS65002 │
    │ id 1.1. │                            │ id 2.2. │
    │   1.1   │                            │   2.2   │
    └─────────┘                            └─────────┘
  ```

  Config files:
  - z1-base.yaml / z2-base.yaml: a bare `router bgp` block — spawns ND
    so it learns i1 before RA is enabled (see the files for the race
    this two-step bring-up avoids).
  - z1-full.yaml / z2-full.yaml: enable `send-advertisements` on i1,
    declare `interface-neighbor i1 remote-as N`, and advertise one
    IPv4 /32 (10.0.0.1/32 from z1, 10.0.0.2/32 from z2) plus the LAN
    /24 that lives on the local dummy (10.10.1.0/24 / 10.10.2.0/24).

  Note: the interface-keyed peer's remote address is a kernel-assigned
  link-local that the scenario can't name, so the session is asserted
  with the address-agnostic "BGP session in namespace … should
  eventually be …" step (it reads `show bgp neighbor`, which lists
  interface-keyed peers), and the FIB assertion pins the substring
  `via inet6 fe80::` rather than a full next-hop.

  Scenario: Setup topology
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I connect namespace "z1" interface "i1" to namespace "z2" interface "i1"
    And I create dummy interface "lan" with address "10.10.1.1/24" in namespace "z1"
    And I create dummy interface "lan" with address "10.10.2.1/24" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1-base.yaml" to namespace "z1"
    And I apply config "z2-base.yaml" to namespace "z2"
    And I wait 2 seconds

  Scenario: RA discovery establishes the unnumbered session and exchanges IPv4 routes
    Given the test topology exists
    When I apply config "z1-full.yaml" to namespace "z1"
    And I apply config "z2-full.yaml" to namespace "z2"
    Then BGP session in namespace "z1" should eventually be "Established"
    And BGP session in namespace "z2" should eventually be "Established"
    And I wait 5 seconds
    And BGP route in "z2" has "10.0.0.1/32"
    And BGP route in "z1" has "10.0.0.2/32"
    # The next hop shown is the neighbor's link-local, the one it sent.
    And show command "show bgp" in namespace "z1" should eventually contain "10.0.0.2/32        fe80::"

  Scenario: BFD comes up over the unnumbered link and transmits both ways
    Given the test topology exists
    # Regression for #2324. `bfd { enabled true }` attaches a single-hop
    # BFD session to the interface-keyed peer. The session must key on
    # the RA-learned link-local (not `::`) and pin i1's ifindex — a v6
    # link-local destination is unroutable without a pinned egress
    # interface, so an ifindex-0 session transmits zero control packets
    # and never leaves Down. Each end reaching Up therefore proves the
    # *other* end is transmitting: this fails flat on the pre-fix build,
    # where zebra1 ends up with no BFD session at all.
    Then bfd session in namespace "z1" on interface "i1" should be up
    And bfd session in namespace "z2" on interface "i1" should be up

  Scenario: IPv4 LAN prefixes forward over the IPv6 link-local next-hop
    Given the test topology exists
    # The ENHE-learned LAN prefix must make it past the BGP table:
    # into the zebra-rs RIB with the v6 link-local as its gateway, and
    # into the kernel FIB as an RFC 5549 `via inet6 fe80::.. dev i1`
    # route. The pings then prove the dataplane end-to-end — the
    # ICMP echo sources from the only global IPv4 address (the LAN
    # dummy), so the reply transits the v6-next-hop route on the
    # remote side too.
    Then BGP route in "z2" has "10.10.1.0/24"
    And BGP route in "z1" has "10.10.2.0/24"
    And kernel route "10.10.2.0/24" in namespace "z1" should eventually contain "via inet6 fe80::"
    And kernel route "10.10.1.0/24" in namespace "z2" should eventually contain "via inet6 fe80::"
    And show command "show ip route" in namespace "z1" should contain "via fe80::"
    And ping from "z1" to "10.10.2.1" should succeed
    And ping from "z2" to "10.10.1.1" should succeed

  Scenario: The unnumbered peer is listed in summaries and addressable by interface name
    Given the test topology exists
    # The summary identifies an interface-keyed peer by its interface
    # name (the trailing space pins the fixed-width Neighbor column),
    # and `show bgp neighbor <ifname>` resolves the peer the
    # dynamic completion offers, rendering the FRR-style
    # `BGP neighbor on <ifname>: <link-local>` identity.
    Then show command "show bgp summary" in namespace "z1" should contain "i1 "
    And show command "show bgp ipv4 summary" in namespace "z1" should contain "i1 "
    And show command "show bgp neighbor i1" in namespace "z1" should contain "BGP neighbor on i1: fe80::"
    # So do the views of its routes, each with the next hop on the wire.
    And show command "show bgp neighbor i1 received-routes" in namespace "z1" should contain "10.0.0.2/32        fe80::"
    And show command "show bgp neighbor i1 advertised-routes" in namespace "z1" should contain "10.0.0.1/32        fe80::"

  Scenario: BFD going Down tears the unnumbered session down and withdraws its routes
    Given the test topology exists
    # Regression for #2343. Drop inbound BFD control packets on z2 only:
    # the link stays up and BGP's own TCP session keeps flowing, so the
    # teardown can only come from BFD. z2's detect timer expires first;
    # it then signals Down to z1 (z1 still receives z2's packets), so
    # both ends see an Up→Down transition. Pre-fix, `process_bfd_event`
    # looked the peer up by the link-local in the session key — an
    # interface-keyed peer's map key is its ifindex, so the lookup
    # missed, the event was dropped as "unknown peer", and the session
    # stayed Established with its ENHE routes still in the kernel FIB
    # (a blackhole under ECMP). The FIB assertions come right after the
    # state checks: the idle-hold pacer restarts the session ~5 s after
    # the teardown, so they must land inside that window. Both ends log
    # the BFD-initiated teardown, but only z2's `Last reset` is
    # deterministically "BFD down": z2 detects first and its NOTIFICATION
    # / TCP close usually reaches z1 before z1's own BFD Down event, so
    # z1 records the TCP failure and its parked BFD cause is discarded.
    When I drop bfd control packets in namespace "z2"
    Then bfd session in namespace "z1" on interface "i1" should be down
    And daemon log in namespace "z2" should eventually contain "tearing down peer on bfd-down"
    And daemon log in namespace "z1" should eventually contain "tearing down peer on bfd-down"
    And BGP session in namespace "z1" should eventually not be "Established"
    And BGP session in namespace "z2" should eventually not be "Established"
    And kernel route "10.10.2.0/24" in namespace "z1" should eventually be gone
    And kernel route "10.10.1.0/24" in namespace "z2" should eventually be gone
    And show command "show bgp neighbor i1" in namespace "z2" should eventually contain "due to BFD down"
    # Recovery: with BFD packets flowing again the session comes back
    # (BFD Up on both ends proves both are transmitting) and the
    # v4-over-v6 routes return to the kernel, so the removal scenario
    # below still has a live session to tear down.
    When I restore bfd control packets in namespace "z2"
    Then bfd session in namespace "z1" on interface "i1" should be up
    And bfd session in namespace "z2" on interface "i1" should be up
    And BGP session in namespace "z1" should eventually be "Established"
    And BGP session in namespace "z2" should eventually be "Established"
    And kernel route "10.10.2.0/24" in namespace "z1" should eventually contain "via inet6 fe80::"
    And kernel route "10.10.1.0/24" in namespace "z2" should eventually contain "via inet6 fe80::"

  Scenario: Removing the interface-neighbor tears the session down
    Given the test topology exists
    When I apply config "z1-base.yaml" to namespace "z1"
    Then BGP session in namespace "z1" should eventually not be "Established"
    And BGP session in namespace "z2" should eventually not be "Established"
    And show command "show bgp summary" in namespace "z1" should not contain "i1 "
    # The v4-over-v6 routes must leave the kernel FIB with the
    # session, and the LAN-to-LAN path must actually stop forwarding.
    And kernel route "10.10.2.0/24" in namespace "z1" should eventually be gone
    And kernel route "10.10.1.0/24" in namespace "z2" should eventually be gone
    And ping from "z1" to "10.10.2.1" should fail

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    Then the test environment should be clean

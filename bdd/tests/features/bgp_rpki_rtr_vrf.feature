@serial
@bgp_rpki_rtr_vrf
Feature: An RPKI cache reached through a VRF, from a source address, under TCP-AO
  As a network operator
  I want to say how the router reaches an RPKI cache: in which VRF, from
  which of its addresses, and under which TCP-AO key
  So that a cache on the management network is spoken to there and
  nowhere else, and a cache that asks for TCP-AO is spoken to under its
  key or not at all.

  `rpki cache NAME vrf V` makes the connection in the routing table of
  VRF V. The VRPs it brings are the daemon's: every VRF validates with
  them, as with those of any other cache. `source-address A` is the
  address the connection is made from, and `tcp-ao key-chain K` the key
  chain whose key it is made under (RFC 5925), as on a BGP neighbor.

  A cache has its session while there is a way to make one: its VRF is
  in the kernel, and its key chain has a key to use. Until then it waits,
  and `show rpki cache` says for what. What it sent before stays in use
  meanwhile, until the Expire interval. A cache with `tcp-ao` is never
  spoken to without the key.

  A connection the kernel refuses to attempt (no route to the cache, no
  address to send from) is not a query that failed: nothing went to the
  cache. It is tried again in five seconds, not after the Retry interval,
  which is ten minutes until the cache has sent its own. No config file
  here sets `retry-interval`, so the scenarios that follow such a refusal
  pass only by the five seconds.

  Nor is a connection the kernel would make from a link-local address
  to a cache that is not link-local. It does while the interface's own
  address is still checked for a duplicate: the route is there, that
  address is not ready, the link-local one is. The router's side of the
  link checks for nine seconds here, so the second attempt falls inside
  that time on every run.

  The caches are tests/scripts/rtr_cache.py on h1. rtr2 is started with a
  TCP-AO key: its kernel drops what comes from 10.0.10.0/24 without that
  key, and the cache logs nothing of it.

  Test Topology:
  ```
  ┌────────────────────────┐            ┌───────────────────────────────┐
  │           z1           │            │              h1               │
  │                        │            │                               │
  │  VRF mgmt              │            │  rtr1  10.0.10.10:3323        │
  │   h1  10.0.10.1/24 ────┼────────────┼─ rtr2  10.0.10.10:3324 TCP-AO │
  │       10.0.10.9/24     │            │  rtr3  [2001:db8:10::10]:3325 │
  │       2001:db8:10::1/64│            │                               │
  │                        │            │                               │
  │  global table: empty   │            │                               │
  └────────────────────────┘            └───────────────────────────────┘
  ```

  Config files:
  - z1-wait.yaml: rtr1 in VRF mgmt, and no VRF mgmt; h1 in the global
    table.
  - z1-noroute.yaml: VRF mgmt with h1 in it, h1 without an address.
  - z1-vrf.yaml: h1 in VRF mgmt with its addresses; rtr1 and rtr3 in the
    VRF.
  - z1-global.yaml: z1-vrf.yaml with no `vrf` on rtr1.
  - z1-source.yaml: z1-vrf.yaml with 10.0.10.9 on h1 and
    `source-address 10.0.10.9` on rtr1.
  - z1-ao-nochain.yaml: z1-source.yaml with rtr2 under
    `tcp-ao key-chain RTR`, and no key chain.
  - z1-ao-wrong.yaml: the key chain, with a key that is not the cache's.
  - z1-ao.yaml: the key chain, with the cache's key.
  - z1-novrf.yaml: z1-ao.yaml with no VRF mgmt.
  - c1-*.vrps, c2-a.vrps, c3-a.vrps: what the caches serve.

  Scenario: Setup topology and start the caches
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "h1"
    And I connect namespace "z1" interface "h1" to namespace "h1" interface "z1"
    # Duplicate address detection on the router's side takes eight to
    # nine seconds, not one to two: an attempt made five seconds after
    # the address is configured finds it not ready.
    And I execute "sysctl -q -w net.ipv6.conf.h1.dad_transmits=8" in namespace "z1"
    And I add address "10.0.10.10/24" to interface "z1" in namespace "h1"
    And I add address "2001:db8:10::10/64" to interface "z1" in namespace "h1"
    And I execute "cp tests/configs/bgp_rpki_rtr_vrf/c1-a.vrps /tmp/bgp_rpki_rtr_vrf.c1.vrps" in namespace "h1"
    And I execute "cp tests/configs/bgp_rpki_rtr_vrf/c2-a.vrps /tmp/bgp_rpki_rtr_vrf.c2.vrps" in namespace "h1"
    And I execute "cp tests/configs/bgp_rpki_rtr_vrf/c3-a.vrps /tmp/bgp_rpki_rtr_vrf.c3.vrps" in namespace "h1"
    And I spawn "timeout 900 python3 tests/scripts/rtr_cache.py 10.0.10.10 3323 /tmp/bgp_rpki_rtr_vrf.c1.vrps /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1"
    And I spawn "timeout 900 python3 tests/scripts/rtr_cache.py 10.0.10.10 3324 /tmp/bgp_rpki_rtr_vrf.c2.vrps /tmp/bgp_rpki_rtr_vrf.c2.log tcp-ao=10.0.10.0/24,6,5,rtr-ao-secret" in namespace "h1"
    And I spawn "timeout 900 python3 tests/scripts/rtr_cache.py 2001:db8:10::10 3325 /tmp/bgp_rpki_rtr_vrf.c3.vrps /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1"
    And I start zebra-rs in namespace "z1"
    Then command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "state session=7 serial=1 vrps=2"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c2.log" in namespace "h1" should eventually contain "state session=9 serial=1 vrps=1"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1" should eventually contain "state session=11 serial=1 vrps=1"

  # The cache answers through the global table, where h1 is. The router
  # is told to reach it in VRF mgmt, which does not exist: it waits for
  # the VRF, and does not take the way there is.
  Scenario: A cache in a VRF that is not there is not spoken to
    Given the test topology exists
    When I apply config "z1-wait.yaml" to namespace "z1"
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "State: idle (vrf mgmt not ready)"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "VRF: mgmt"
    And show command "show rpki" in namespace "z1" should contain "rtr1: 0, idle (vrf mgmt not ready)"
    And command "ping -c 1 -W 2 10.0.10.10" in namespace "z1" should eventually contain "1 received"
    And I wait 3 seconds
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should not contain "open"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Connections: 0, Reset Queries: 0, Serial Queries: 0"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Failures: 0, flushes: 0"

  # The VRF is made, and h1 put in it without an address: the session
  # starts, and the VRF's table has no route to the cache. It ends in an
  # unreachable default, so the kernel refuses the connect at once.
  # Nothing is sent, and this is not counted against the cache's Retry
  # interval.
  #
  # Then the global table is given a route to the cache's network. A
  # lookup that went on from the VRF's table to the main table would
  # take it: the connect would not fail, a SYN would leave by the global
  # table, and thirty seconds without an answer and the Retry interval
  # would follow. The lookup ends in the VRF's table, and the attempts
  # go on failing at once, every five seconds.
  Scenario: With no route to the cache in its VRF the connection is not attempted
    Given the test topology exists
    When I apply config "z1-noroute.yaml" to namespace "z1"
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "connect failed: No route to host"
    And show command "show rpki cache rtr1" in namespace "z1" should eventually contain "State: retry"
    And command "ip -d link show mgmt" in namespace "z1" should eventually contain "vrf table"
    And command "ip route show vrf mgmt" in namespace "z1" should eventually contain "unreachable default metric 4278198272"
    When I execute "ip route add 10.0.10.0/24 dev lo" in namespace "z1"
    And I wait 8 seconds
    Then show command "show rpki cache rtr1" in namespace "z1" should contain "connect failed: No route to host"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "State: retry"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should not contain "open"
    When I execute "ip route del 10.0.10.0/24 dev lo" in namespace "z1"
    Then command "ip route show" in namespace "z1" should eventually not contain "10.0.10."

  # The address is configured. Nothing tells the RPKI task of it: the
  # connection is there because it is tried again every five seconds. The
  # global table has no route to the cache now, so the VRF's is the one
  # the connection takes.
  Scenario: The cache is reached through its VRF as soon as there is a route
    Given the test topology exists
    When I apply config "z1-vrf.yaml" to namespace "z1"
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "State: synced"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Address: 10.0.10.10, port 3323"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "VRF: mgmt"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Session ID: 7, serial: 1"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "VRPs: 2 (IPv4 2, IPv6 0)"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Connections: 1, Reset Queries: 1, Serial Queries: 0"
    And show command "show rpki cache rtr1" in namespace "z1" should not contain "Source address"
    And show command "show rpki cache rtr1" in namespace "z1" should not contain "TCP-AO"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=1 open from=10.0.10.1"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=1 recv v1 reset_query"
    And command "ip route show vrf mgmt" in namespace "z1" should eventually contain "10.0.10.0/24 dev h1"
    And command "ip route show" in namespace "z1" should not contain "10.0.10."
    And show command "show rpki table" in namespace "z1" should contain "10.1.0.0/24"
    And show command "show rpki table" in namespace "z1" should contain "10.1.1.0/24"

  # The IPv6 cache of the same VRF, from the address the VRF's
  # interface was given. That address was configured with the cache and
  # is checked for a duplicate for eight seconds. The attempt of the
  # fifth second has a route and the interface's link-local address to
  # go from, and is not made; the next one goes from the address the
  # interface was given. A connection from the link-local address would
  # have been taken by this cache, which is on the link, and would be
  # `conn=1` in its log.
  Scenario: A cache at an IPv6 address is reached through the VRF
    Given the test topology exists
    Then show command "show rpki cache rtr3" in namespace "z1" should eventually contain "connect failed: no address to send from but the link-local fe80::"
    And show command "show rpki cache rtr3" in namespace "z1" should eventually contain "State: synced"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1" should not contain "from=fe80"
    And show command "show rpki cache rtr3" in namespace "z1" should contain "Address: 2001:db8:10::10, port 3325"
    And show command "show rpki cache rtr3" in namespace "z1" should contain "VRF: mgmt"
    And show command "show rpki cache rtr3" in namespace "z1" should contain "Session ID: 11, serial: 1"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1" should eventually contain "conn=1 open from=2001:db8:10::1"
    And show command "show rpki table" in namespace "z1" should contain "2001:db8:3::/48"
    And show command "show rpki" in namespace "z1" should contain "VRPs: 3 (IPv4 2, IPv6 1)"

  # The detection is as short as a host's from here on.
  Scenario: Duplicate address detection takes its usual time again
    Given the test topology exists
    When I execute "sysctl -q -w net.ipv6.conf.h1.dad_transmits=1" in namespace "z1"
    Then command "sysctl -n net.ipv6.conf.h1.dad_transmits" in namespace "z1" should eventually contain "1"

  # The same address without `vrf` is a cache of the global table, and
  # another cache: the session starts over there, where no route leads to
  # it. What the cache of the VRF sent stays in use meanwhile. Back in the
  # VRF the cache is asked for everything.
  Scenario: Without vrf the cache is looked for in the global table
    Given the test topology exists
    When I apply config "z1-global.yaml" to namespace "z1"
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "connect failed: Network is unreachable"
    And show command "show rpki cache rtr1" in namespace "z1" should not contain "VRF:"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=1 closed"
    And show command "show rpki table" in namespace "z1" should contain "10.1.0.0/24"
    And show command "show rpki cache rtr3" in namespace "z1" should contain "State: synced"
    When I apply config "z1-vrf.yaml" to namespace "z1"
    Then command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=2 open from=10.0.10.1"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=2 recv v1 reset_query"
    And show command "show rpki cache rtr1" in namespace "z1" should eventually contain "State: synced"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1" should not contain "conn=2"

  # Another source address is another way to the same cache: a new
  # connection, from that address, which asks for what changed since the
  # serial the router holds.
  Scenario: The connection is made from the source address
    Given the test topology exists
    When I apply config "z1-source.yaml" to namespace "z1"
    Then command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=3 open from=10.0.10.9"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=3 recv v1 serial_query session=7 serial=1"
    And show command "show rpki cache rtr1" in namespace "z1" should eventually contain "State: synced"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Source address: 10.0.10.9"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Reset Queries: 2, Serial Queries: 1"
    And show command "show rpki table" in namespace "z1" should contain "10.1.0.0/24"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1" should not contain "conn=2"

  # rtr2 is configured under a key chain that does not exist. The router
  # has no key, and the cache is not spoken to.
  Scenario: A cache under TCP-AO waits for a key of its key chain
    Given the test topology exists
    When I apply config "z1-ao-nochain.yaml" to namespace "z1"
    Then show command "show rpki cache rtr2" in namespace "z1" should eventually contain "State: idle (key-chain RTR has no usable key)"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "TCP-AO: key-chain RTR, no usable key"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Connections: 0, Reset Queries: 0, Serial Queries: 0"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "State: synced"

  # The chain is made with a key that is not the cache's: the connection
  # is attempted under it, and the cache's kernel drops it. The cache
  # hears nothing.
  Scenario: A cache under TCP-AO does not hear another key
    Given the test topology exists
    When I apply config "z1-ao-wrong.yaml" to namespace "z1"
    Then show command "show rpki cache rtr2" in namespace "z1" should eventually contain "State: connecting"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "TCP-AO: key-chain RTR, send-id 5, recv-id 6"
    And show command "show rpki cache rtr2" in namespace "z1" should not contain "not-the-secret"
    And I wait 5 seconds
    And show command "show rpki cache rtr2" in namespace "z1" should contain "State: connecting"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c2.log" in namespace "h1" should not contain "open"

  # The key of the chain is changed to the cache's. The attempt under the
  # old key is given up and one is made under the new key at once: left
  # alone it would end after thirty seconds, and the next would come
  # after the Retry interval.
  Scenario: A changed key makes the connection again at once
    Given the test topology exists
    When I apply config "z1-ao.yaml" to namespace "z1"
    Then show command "show rpki cache rtr2" in namespace "z1" should eventually contain "State: synced"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "VRF: mgmt"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Source address: 10.0.10.9"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "TCP-AO: key-chain RTR, send-id 5, recv-id 6"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Session ID: 9, serial: 1"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Failures: 0, flushes: 0"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c2.log" in namespace "h1" should eventually contain "conn=1 open from=10.0.10.9"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c2.log" in namespace "h1" should eventually contain "conn=1 recv v1 reset_query"
    And show command "show rpki table" in namespace "z1" should contain "10.2.0.0/24"
    And show command "show rpki" in namespace "z1" should contain "VRPs: 4 (IPv4 3, IPv6 1)"
    And show command "show running-config" in namespace "z1" should contain "key-chain RTR;"

  # The chain is deleted: the session ends, and the cache is not spoken
  # to without the key. Its VRPs stay. With the chain back the router
  # asks for what changed since.
  Scenario: Without its key chain a cache keeps its VRPs and has no session
    Given the test topology exists
    When I apply config "z1-ao-nochain.yaml" to namespace "z1"
    Then show command "show rpki cache rtr2" in namespace "z1" should eventually contain "State: idle (key-chain RTR has no usable key)"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c2.log" in namespace "h1" should eventually contain "conn=1 closed"
    And show command "show rpki table" in namespace "z1" should contain "10.2.0.0/24"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Session ID: 9, serial: 1"
    When I apply config "z1-ao.yaml" to namespace "z1"
    Then command "cat /tmp/bgp_rpki_rtr_vrf.c2.log" in namespace "h1" should eventually contain "conn=2 recv v1 serial_query session=9 serial=1"
    And show command "show rpki cache rtr2" in namespace "z1" should eventually contain "State: synced"

  # The VRF is deleted, and h1 is in the global table again, through
  # which the caches answer. The caches are still configured in the VRF:
  # they wait for it, and what they sent stays in use.
  #
  # The router closes its connections in the VRF before the VRF's device
  # goes, and each cache sees its connection closed. A connection closed
  # after the device is gone has no way out to say so, and the cache
  # would hold it until its own keepalive found out.
  Scenario: When the VRF is deleted its caches wait and their VRPs stay
    Given the test topology exists
    Then command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=3 recv v1 serial_query"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should not contain "conn=3 closed"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c2.log" in namespace "h1" should not contain "conn=2 closed"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1" should not contain "conn=1 closed"
    When I apply config "z1-novrf.yaml" to namespace "z1"
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "State: idle (vrf mgmt not ready)"
    And show command "show rpki cache rtr2" in namespace "z1" should eventually contain "State: idle (vrf mgmt not ready)"
    And show command "show rpki cache rtr3" in namespace "z1" should eventually contain "State: idle (vrf mgmt not ready)"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Session ID: 7, serial: 1"
    And show command "show rpki" in namespace "z1" should contain "VRPs: 4 (IPv4 3, IPv6 1)"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=3 closed"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c2.log" in namespace "h1" should eventually contain "conn=2 closed"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1" should eventually contain "conn=1 closed"
    And command "ping -c 1 -W 2 10.0.10.10" in namespace "z1" should eventually contain "1 received"
    And I wait 3 seconds
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should not contain "conn=4"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1" should not contain "conn=2"

  # rtr1 has a new VRP while the router is away. With the VRF back each
  # cache is asked for what changed since the serial the router holds,
  # and rtr1 answers with the one VRP.
  Scenario: When the VRF is back its caches are asked for what changed
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_rtr_vrf/c1-b.vrps /tmp/bgp_rpki_rtr_vrf.c1.vrps" in namespace "h1"
    Then command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "state session=7 serial=2 vrps=3"
    When I apply config "z1-ao.yaml" to namespace "z1"
    Then command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=4 recv v1 serial_query session=7 serial=1"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c1.log" in namespace "h1" should eventually contain "conn=4 send v1 cache_response session=7 announce=1 withdraw=0 serial=2"
    And show command "show rpki cache rtr1" in namespace "z1" should eventually contain "Session ID: 7, serial: 2"
    And show command "show rpki cache rtr2" in namespace "z1" should eventually contain "State: synced"
    And show command "show rpki cache rtr3" in namespace "z1" should eventually contain "State: synced"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c2.log" in namespace "h1" should eventually contain "conn=3 recv v1 serial_query session=9 serial=1"
    And command "cat /tmp/bgp_rpki_rtr_vrf.c3.log" in namespace "h1" should eventually contain "conn=2 recv v1 serial_query session=11 serial=1"
    And show command "show rpki table" in namespace "z1" should contain "10.1.2.0/24"
    And show command "show rpki" in namespace "z1" should contain "VRPs: 5 (IPv4 4, IPv6 1)"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_rpki_rtr_vrf.c1.vrps /tmp/bgp_rpki_rtr_vrf.c2.vrps /tmp/bgp_rpki_rtr_vrf.c3.vrps" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I delete namespace "z1"
    And I delete namespace "h1"
    Then the test environment should be clean

@serial
@bgp_rpki_rtr
Feature: VRPs learned from RPKI caches over RTR (RFC 8210, RFC 6810, 8210bis)
  As a network operator
  I want the router to learn its VRPs from RPKI caches, follow each
  change a cache announces, and keep validating with what it has when a
  cache is away
  So that the routes are validated against the current ROAs without the
  VRPs being configured by hand.

  `rpki cache NAME address A [port P]` names a cache. The router opens a
  TCP connection to it and speaks RTR, in version 2
  (draft-ietf-sidrops-8210bis) with a cache that speaks it: a Reset Query
  for everything the cache has, then, at each Serial Notify and at the Refresh interval, a
  Serial Query for what changed. What a cache sends between Cache
  Response and End of Data is installed in one step at End of Data, and
  the routes the changed VRPs cover are looked at again where they are
  (no Route Refresh). The database is the union of the caches and of
  `rpki static`: a VRP is in effect while one source has it.

  The data of a cache outlives its connection. It goes when the cache is
  removed from the configuration, when the Session ID turns out not to
  be the one the data came under (RFC 8210 section 5.1), on a fatal
  error of a version 2 session (bgp_rpki_aspa.feature has that), and
  when the Expire interval passes with no End of Data. The Expire
  interval cannot be under 600 seconds, by RFC 8210 and by the
  configuration's range, so this feature does not wait for it: the unit
  tests do, on a clock of their own.

  The caches are tests/scripts/rtr_cache.py on h1. Each serves the VRPs
  of a file under /tmp and is steered by copying another file over it:
  the VRPs, the Session ID, whether it answers a Serial Query with Cache
  Reset, whether it is down, whether it speaks version 0 only. It logs
  every PDU it receives and sends, and exits when its file is removed.

  Test Topology:
  ```
  ┌──────────────────────────────────────────────────┐
  │                        br0                        │
  └───────┬───────────────┬───────────────┬───────────┘
          │               │               │
     ┌────┴────┐     ┌────┴────┐     ┌────┴──────────────┐
     │   z1    │────▶│   z2    │────▶│        h1         │
     │ AS65001 │ BGP │ AS65002 │ RTR │ rtr1 .0.10:3323   │
     │ .0.1/24 │     │ .0.2/24 │     │ rtr2 [60::10]:3324│
     │ 60::1/64│     │ 60::2/64│     │                   │
     └─────────┘     └─────────┘     └───────────────────┘
      originates      validates       two stub caches
  ```

  z1 originates 10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24 and
  2001:db8:1::/48 in AS 65001.

  Config files:
  - z1.yaml: AS 65001, originates the four prefixes.
  - z2.yaml: AS 65002, `rpki cache rtr1` at 192.168.0.10 port 3323.
  - z2-two-caches.yaml: z2.yaml with `rpki cache rtr2` at
    2001:db8:60::10 port 3324.
  - c1-*.vrps, c2-*.vrps: what the two caches serve, step by step.

  Scenario: Setup topology, start the cache and establish the sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.0.10/24" on bridge "br0"
    And I add address "2001:db8:60::1/64" to interface "vz1ns" in namespace "z1"
    And I add address "2001:db8:60::2/64" to interface "vz2ns" in namespace "z2"
    And I add address "2001:db8:60::10/64" to interface "vh1ns" in namespace "h1"
    And I execute "cp tests/configs/bgp_rpki_rtr/c1-a.vrps /tmp/bgp_rpki_rtr.c1.vrps" in namespace "h1"
    And I spawn "timeout 900 python3 tests/scripts/rtr_cache.py 192.168.0.10 3323 /tmp/bgp_rpki_rtr.c1.vrps /tmp/bgp_rpki_rtr.c1.log" in namespace "h1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z2" to "192.168.0.1" should eventually be "Established"
    And BGP session in "z2" to "2001:db8:60::1" should eventually be "Established"

  # A Reset Query, and the whole answer installed at its End of Data.
  # The intervals are the cache's, but for Retry, which is configured.
  Scenario: The router asks the cache for everything and validates with it
    Given the test topology exists
    Then show command "show rpki cache rtr1" in namespace "z2" should eventually contain "State: synced"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Address: 192.168.0.10, port 3323"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Protocol version: 2"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Session ID: 7, serial: 1"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "VRPs: 3 (IPv4 2, IPv6 1)"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Refresh            -      1800    1800"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Retry              2        30       2"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Expire             -      3600    3600"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Connections: 1, Reset Queries: 1, Serial Queries: 0"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Failures: 0, flushes: 0"
    And show command "show rpki" in namespace "z2" should contain "VRPs: 3 (IPv4 2, IPv6 1)"
    And show command "show rpki" in namespace "z2" should contain "rtr1: 3, synced"
    And show command "show rpki prefix 10.1.0.0/24" in namespace "z2" should contain "rtr1"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "conn=1 recv v2 reset_query"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "conn=1 send v2 cache_response session=7 announce=3 withdraw=0 serial=1"
    And show command "show bgp" in namespace "z2" should eventually contain "V *>  10.1.0.0/24"
    And show command "show bgp" in namespace "z2" should eventually contain "I *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z2" should eventually contain "N *>  10.3.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "V *>  2001:db8:1::/48"

  # The cache has a new serial: a Serial Notify, a Serial Query from the
  # serial the router holds, and the two changes in the answer.
  Scenario: A change at the cache is fetched as a delta
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_rtr/c1-b.vrps /tmp/bgp_rpki_rtr.c1.vrps" in namespace "h1"
    Then show command "show bgp" in namespace "z2" should eventually contain "V *>  10.3.0.0/24"
    And show command "show bgp" in namespace "z2" should eventually contain "N *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z2" should contain "V *>  10.1.0.0/24"
    And show command "show rpki cache rtr1" in namespace "z2" should eventually contain "Session ID: 7, serial: 2"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Connections: 1, Reset Queries: 1, Serial Queries: 1"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "VRPs: 3 (IPv4 2, IPv6 1)"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "conn=1 send v2 serial_notify session=7 serial=2"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "conn=1 recv v2 serial_query session=7 serial=1"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "conn=1 send v2 cache_response session=7 announce=1 withdraw=1 serial=2"
    And show command "show rpki" in namespace "z2" should contain "1 added, 1 removed"

  # RFC 8210 section 8.3: the cache cannot say what changed since the
  # serial asked from. The router asks for everything, on the same
  # connection.
  Scenario: A Cache Reset is answered with a Reset Query
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_rtr/c1-c.vrps /tmp/bgp_rpki_rtr.c1.vrps" in namespace "h1"
    Then show command "show bgp" in namespace "z2" should eventually contain "V *>  10.2.0.0/24"
    And show command "show rpki cache rtr1" in namespace "z2" should eventually contain "Session ID: 7, serial: 3"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Connections: 1, Reset Queries: 2, Serial Queries: 2"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "VRPs: 4 (IPv4 3, IPv6 1)"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Failures: 0, flushes: 0"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "conn=1 recv v2 serial_query session=7 serial=2"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "conn=1 send v2 cache_reset"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "conn=1 send v2 cache_response session=7 announce=4 withdraw=0 serial=3"
    And show command "show bgp" in namespace "z2" should contain "V *>  10.3.0.0/24"

  # The cache restarts under Session ID 8 and closes its connections. The
  # router comes back after the Retry interval with a Serial Query under
  # Session ID 7; the answer is under 8. RFC 8210 section 5.1: Error
  # Report 0, everything learned under 7 goes at once, and a Reset Query
  # follows on a new connection without waiting.
  Scenario: Another Session ID drops what was learned under the old one
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_rtr/c1-d.vrps /tmp/bgp_rpki_rtr.c1.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z2" should eventually contain "Session ID: 8, serial: 1"
    And show command "show rpki cache rtr1" in namespace "z2" should eventually contain "State: synced"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "flushes: 1"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Session ID 8, not 7: the cache's data is dropped"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "recv v2 serial_query session=7 serial=3"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "recv v2 error code=0 text=Session_ID_8,_not_7"
    And show command "show bgp" in namespace "z2" should eventually contain "N *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z2" should eventually contain "I *>  10.3.0.0/24"
    And show command "show bgp" in namespace "z2" should contain "V *>  10.1.0.0/24"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "VRPs: 3 (IPv4 2, IPv6 1)"

  # The other way round: the cache restarts under Session ID 9 and is
  # the one to find that the Serial Query is under another. It ends the
  # session with Error Report 0, and the router drops the data as well.
  Scenario: The cache refusing the Session ID drops the data too
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_rtr/c1-e.vrps /tmp/bgp_rpki_rtr.c1.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z2" should eventually contain "Session ID: 9, serial: 1"
    And show command "show rpki cache rtr1" in namespace "z2" should eventually contain "State: synced"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "flushes: 2"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "the cache reported Corrupt Data (0)"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "recv v2 serial_query session=8 serial=1"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "send v2 error code=0"
    And show command "show bgp" in namespace "z2" should eventually contain "N *>  10.3.0.0/24"
    And show command "show bgp" in namespace "z2" should contain "V *>  10.1.0.0/24"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "VRPs: 2 (IPv4 1, IPv6 1)"

  # A cache that is away takes nothing with it: its VRPs stay in use,
  # here across several Retry intervals, and when it is back the router
  # asks from the serial it holds.
  Scenario: A cache that is down keeps its VRPs in use
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_rtr/c1-f.vrps /tmp/bgp_rpki_rtr.c1.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z2" should eventually contain "State: retry"
    And show command "show rpki cache rtr1" in namespace "z2" should eventually contain "connect failed"
    When I wait 7 seconds
    Then show command "show rpki cache rtr1" in namespace "z2" should contain "Session ID: 9, serial: 1"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "VRPs: 2 (IPv4 1, IPv6 1)"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "flushes: 2"
    And show command "show rpki" in namespace "z2" should contain "rtr1: 2, "
    And show command "show rpki prefix 10.1.0.0/24" in namespace "z2" should contain "rtr1"
    And show command "show bgp" in namespace "z2" should contain "V *>  10.1.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should contain "V *>  2001:db8:1::/48"
    When I execute "cp tests/configs/bgp_rpki_rtr/c1-e.vrps /tmp/bgp_rpki_rtr.c1.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z2" should eventually contain "State: synced"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "recv v2 serial_query session=9 serial=1"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "send v2 cache_response session=9 announce=0 withdraw=0 serial=1"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "flushes: 2"
    And show command "show bgp" in namespace "z2" should contain "V *>  10.1.0.0/24"

  # A second cache, reached over IPv6. It has the VRP of 10.1.0.0/24 as
  # well, and one for 10.2.0.0/24 that the first has not.
  Scenario: The VRPs of two caches are one database
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_rtr/c2-a.vrps /tmp/bgp_rpki_rtr.c2.vrps" in namespace "h1"
    And I spawn "timeout 900 python3 tests/scripts/rtr_cache.py 2001:db8:60::10 3324 /tmp/bgp_rpki_rtr.c2.vrps /tmp/bgp_rpki_rtr.c2.log" in namespace "h1"
    And I apply config "z2-two-caches.yaml" to namespace "z2"
    Then show command "show rpki cache rtr2" in namespace "z2" should eventually contain "State: synced"
    And show command "show rpki cache rtr2" in namespace "z2" should contain "Address: 2001:db8:60::10, port 3324"
    And show command "show rpki cache rtr2" in namespace "z2" should contain "Session ID: 21, serial: 1"
    And show command "show rpki cache rtr2" in namespace "z2" should contain "VRPs: 2 (IPv4 2, IPv6 0)"
    And show command "show rpki" in namespace "z2" should contain "VRPs: 3 (IPv4 2, IPv6 1)"
    And show command "show rpki" in namespace "z2" should contain "rtr1: 2, synced"
    And show command "show rpki" in namespace "z2" should contain "rtr2: 2, synced"
    And show command "show rpki prefix 10.1.0.0/24" in namespace "z2" should contain "rtr1,rtr2"
    And show command "show bgp" in namespace "z2" should eventually contain "V *>  10.2.0.0/24"
    # The first cache was not touched by the commit.
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Session ID: 9, serial: 1"

  # The first cache withdraws the VRP both have: it stays in effect, the
  # second still has it. Then the second withdraws it too.
  Scenario: A VRP stays in effect until the last cache withdraws it
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_rtr/c1-g.vrps /tmp/bgp_rpki_rtr.c1.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z2" should eventually contain "Session ID: 9, serial: 2"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "VRPs: 1 (IPv4 0, IPv6 1)"
    And show command "show rpki prefix 10.1.0.0/24" in namespace "z2" should contain "rtr2"
    And show command "show rpki prefix 10.1.0.0/24" in namespace "z2" should not contain "rtr1"
    And show command "show bgp" in namespace "z2" should contain "V *>  10.1.0.0/24"
    When I execute "cp tests/configs/bgp_rpki_rtr/c2-b.vrps /tmp/bgp_rpki_rtr.c2.vrps" in namespace "h1"
    Then show command "show bgp" in namespace "z2" should eventually contain "N *>  10.1.0.0/24"
    And show command "show rpki cache rtr2" in namespace "z2" should eventually contain "Session ID: 21, serial: 2"
    And show command "show bgp" in namespace "z2" should contain "V *>  10.2.0.0/24"

  # The second cache is replaced by one that speaks version 0 only. It
  # answers the router's version 2 query with Error Report 4 in version
  # 0; the router comes back in version 0, at once, and asks for
  # everything: a serial of the version 2 session means nothing in
  # version 0. A version 0 End of Data carries no intervals. The step
  # down is no failure of the session, and `show rpki cache` says why
  # the session is in the version it is in.
  Scenario: The router falls back to version 0 for a cache that speaks no other
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_rtr/c2-v0.vrps /tmp/bgp_rpki_rtr.c2.vrps" in namespace "h1"
    Then show command "show rpki cache rtr2" in namespace "z2" should eventually contain "Protocol version: 0 (the cache speaks version 0, not 2: Unsupported Protocol Version (4): no version above 0)"
    And show command "show rpki cache rtr2" in namespace "z2" should eventually contain "State: synced"
    And command "cat /tmp/bgp_rpki_rtr.c2.log" in namespace "h1" should eventually contain "recv v2 serial_query session=21 serial=2"
    And command "cat /tmp/bgp_rpki_rtr.c2.log" in namespace "h1" should eventually contain "send v0 error code=4"
    And command "cat /tmp/bgp_rpki_rtr.c2.log" in namespace "h1" should eventually contain "recv v0 reset_query"
    And show command "show rpki cache rtr2" in namespace "z2" should contain "Refresh            -         -    3600"
    And show command "show rpki cache rtr2" in namespace "z2" should contain "Retry              2         -       2"
    And show command "show rpki cache rtr2" in namespace "z2" should contain "VRPs: 1 (IPv4 1, IPv6 0)"
    And show command "show bgp" in namespace "z2" should eventually contain "V *>  10.1.0.0/24"
    And show command "show bgp" in namespace "z2" should eventually contain "N *>  10.2.0.0/24"
    # The first cache is still in version 2.
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Protocol version: 2"

  # `clear rpki cache NAME` starts over with that cache: a new connection,
  # the seventh the first cache sees, and a Reset Query on it, where a
  # Serial Query from serial 2 would have been enough. The other cache is
  # left alone: its third connection stays its last.
  #
  # One clear is one new connection. `vtyctl clear` sent each clear to the
  # daemon twice, and the cache saw an eighth connection behind the seventh.
  Scenario: clear rpki cache asks the cache for everything again
    Given the test topology exists
    Then command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should not contain "conn=7"
    When I run "clear rpki cache rtr1" in namespace "z2"
    Then command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should eventually contain "conn=7 recv v2 reset_query"
    And show command "show rpki cache rtr1" in namespace "z2" should eventually contain "State: synced"
    And command "cat /tmp/bgp_rpki_rtr.c2.log" in namespace "h1" should not contain "conn=4"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "Session ID: 9, serial: 2"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "flushes: 2"
    And show command "show rpki cache rtr2" in namespace "z2" should contain "Protocol version: 0"
    And show command "show bgp ipv6" in namespace "z2" should contain "V *>  2001:db8:1::/48"
    And command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should not contain "conn=8"

  # A clear the daemon does not have is refused, and clears nothing.
  # `vtyctl clear` sent on the part of such a line that had parsed, here
  # `clear rpki cache rtr1`, and said nothing: the cache saw one more
  # connection. Two seconds on there is none.
  Scenario: A clear that is refused clears nothing
    Given the test topology exists
    Then running "clear rpki cache rtr1 again" in namespace "z2" should be rejected with "command rejected"
    When I wait 2 seconds
    Then command "cat /tmp/bgp_rpki_rtr.c1.log" in namespace "h1" should not contain "conn=8"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "State: synced"

  # What the schema cannot say is refused by the commit.
  Scenario: A cache the configuration cannot take is refused
    Given the test topology exists
    Then applying command "set rpki cache static address 192.168.0.10" in namespace "z2" should be rejected with "names the local configuration"
    And applying command "set rpki cache rtr1 expire-interval 600" in namespace "z2" should be rejected with "must be greater than refresh-interval 3600 (the default)"
    And show command "show rpki cache rtr1" in namespace "z2" should contain "State: synced"

  # A cache that is removed takes its VRPs with it, at once.
  Scenario: Removing a cache removes its VRPs
    Given the test topology exists
    When I apply command "delete rpki cache rtr2" in namespace "z2"
    Then show command "show bgp" in namespace "z2" should eventually contain "N *>  10.1.0.0/24"
    And show command "show rpki" in namespace "z2" should not contain "rtr2"
    And show command "show rpki" in namespace "z2" should contain "VRPs: 1 (IPv4 0, IPv6 1)"
    And show command "show rpki cache rtr2" in namespace "z2" should contain "is not configured"
    And show command "show bgp ipv6" in namespace "z2" should contain "V *>  2001:db8:1::/48"
    And command "cat /tmp/bgp_rpki_rtr.c2.log" in namespace "h1" should eventually contain "conn=3 closed"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_rpki_rtr.c1.vrps /tmp/bgp_rpki_rtr.c2.vrps" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

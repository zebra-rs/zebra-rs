@serial
@bgp_rpki_aspa
Feature: ASPA records learned over RTR version 2 and from the configuration
  As a network operator
  I want the router to learn the ASPA records of its RPKI caches, to
  add records of my own to them, and to see what is in effect for a
  customer AS
  So that the records are there, and can be looked at, before AS_PATH
  verification is turned on.

  The router opens each session with a cache in version 2 of RTR
  (draft-ietf-sidrops-8210bis). A version 2 cache sends its ASPA
  records with its VRPs: one ASPA PDU for a customer AS, with the ASes
  it names as its providers. An ASPA PDU in the answer to a Serial
  Query takes the place of the record the router has for that customer
  AS, or withdraws it. `rpki aspa customer N provider M` is a record of
  the configuration. What is in effect for a customer AS is what the
  caches and the configuration name between them, and AS 0 ("no
  provider") from one source gives way to a provider from another
  (draft-ietf-sidrops-aspa-verification section 5.3).

  A cache that does not speak version 2 says so, and is asked again at
  once in the version it speaks. Its answers have no ASPA record. That
  step is no failure of the session.

  An error that version 2 calls fatal ends a version 2 session and takes
  the cache's data with it, at once (8210bis section 12). A session of
  version 1 keeps the data until the Expire interval, as RFC 8210 has
  it.

  No route is looked at against the records: this feature has no BGP.

  The caches are tests/scripts/rtr_cache.py on h1.

  Test Topology:
  ```
  ┌──────────────────────────────────┐
  │               br0                │
  └───────┬──────────────────┬───────┘
          │                  │
     ┌────┴────┐        ┌────┴────────────────────┐
     │   z1    │───────▶│           h1            │
     │ .0.1/24 │  RTR   │ rtr1 .0.10:3323 (v2)    │
     │         │        │ rtr2 .0.10:3324 (v1)    │
     └─────────┘        └─────────────────────────┘
  ```

  Config files:
  - z1.yaml: `rpki cache rtr1` at 192.168.0.10 port 3323.
  - z1-static.yaml: z1.yaml with three `rpki aspa customer` records.
  - z1-two-caches.yaml: z1-static.yaml with `rpki cache rtr2` at port
    3324.
  - c1-*.vrps, c2-*.vrps: what the two caches serve, step by step.

  Scenario: Setup topology, start the cache and the router
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.0.10/24" on bridge "br0"
    And I execute "cp tests/configs/bgp_rpki_aspa/c1-a.vrps /tmp/bgp_rpki_aspa.c1.vrps" in namespace "h1"
    And I spawn "timeout 900 python3 tests/scripts/rtr_cache.py 192.168.0.10 3323 /tmp/bgp_rpki_aspa.c1.vrps /tmp/bgp_rpki_aspa.c1.log" in namespace "h1"
    Then command "cat /tmp/bgp_rpki_aspa.c1.log" in namespace "h1" should eventually contain "state session=7 serial=1 vrps=1 aspas=3"
    When I start zebra-rs in namespace "z1"
    And I apply config "z1.yaml" to namespace "z1"
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "State: synced"

  # A Reset Query in version 2, and the ASPA records in its answer with
  # the VRP. A provider that names none itself has no record.
  Scenario: The ASPA records of a version 2 cache are in the table
    Given the test topology exists
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "ASPA records: 3 (provider ASes 4)"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Protocol version: 2"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "VRPs: 1 (IPv4 1, IPv6 0)"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Connections: 1, Reset Queries: 1, Serial Queries: 0"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Failures: 0, flushes: 0"
    And command "cat /tmp/bgp_rpki_aspa.c1.log" in namespace "h1" should eventually contain "conn=1 recv v2 reset_query"
    And command "cat /tmp/bgp_rpki_aspa.c1.log" in namespace "h1" should eventually contain "conn=1 send v2 cache_response session=7 announce=1 withdraw=0 serial=1 aspa_announce=3 aspa_withdraw=0"
    And show command "show rpki" in namespace "z1" should contain "ASPA records: 3"
    And show command "show rpki aspa" in namespace "z1" should contain "Customer AS  Providers    Source"
    And show command "show rpki aspa" in namespace "z1" should contain "64496        64497 64498  rtr1"
    And show command "show rpki aspa" in namespace "z1" should contain "64499        none (AS 0)  rtr1"
    And show command "show rpki aspa" in namespace "z1" should contain "64501        64497        rtr1"
    And show command "show rpki aspa customer 64496" in namespace "z1" should contain "Providers in effect: 64497 64498"
    And show command "show rpki aspa customer 64496" in namespace "z1" should contain "From rtr1: 64497 64498"
    And show command "show rpki aspa customer 64497" in namespace "z1" should contain "No ASPA record for AS 64497"

  # The cache has a new serial: a Serial Notify, a Serial Query, and in
  # the answer an ASPA PDU for each customer AS whose record is not what
  # it was. The one for AS 64496 takes the place of the record the
  # router has; the one for AS 64499 is a withdrawal.
  Scenario: A change of the records is fetched as a delta
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_aspa/c1-b.vrps /tmp/bgp_rpki_aspa.c1.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "Session ID: 7, serial: 2"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "ASPA records: 3 (provider ASes 5)"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Connections: 1, Reset Queries: 1, Serial Queries: 1"
    And command "cat /tmp/bgp_rpki_aspa.c1.log" in namespace "h1" should eventually contain "conn=1 recv v2 serial_query session=7 serial=1"
    And command "cat /tmp/bgp_rpki_aspa.c1.log" in namespace "h1" should eventually contain "conn=1 send v2 cache_response session=7 announce=0 withdraw=0 serial=2 aspa_announce=2 aspa_withdraw=1"
    And show command "show rpki aspa" in namespace "z1" should contain "64496        64497              rtr1"
    And show command "show rpki aspa" in namespace "z1" should contain "64501        64497              rtr1"
    And show command "show rpki aspa" in namespace "z1" should contain "64502        64503 64504 64505  rtr1"
    And show command "show rpki aspa customer 64499" in namespace "z1" should contain "No ASPA record for AS 64499"
    And show command "show rpki" in namespace "z1" should contain "ASPA records: 3"

  # The configuration is one more source. AS 64496 has the provider the
  # cache names and the one the configuration names. For AS 64501 the
  # configuration says "no provider" and the cache names one: the
  # provider stands. AS 64510 is the configuration's alone.
  Scenario: A configured record and the records of a cache are one
    Given the test topology exists
    When I apply config "z1-static.yaml" to namespace "z1"
    Then show command "show rpki" in namespace "z1" should eventually contain "ASPA records: 4"
    And show command "show rpki aspa" in namespace "z1" should contain "64496        64497 64500        rtr1,static"
    And show command "show rpki aspa" in namespace "z1" should contain "64501        64497              rtr1,static"
    And show command "show rpki aspa" in namespace "z1" should contain "64502        64503 64504 64505  rtr1"
    And show command "show rpki aspa" in namespace "z1" should contain "64510        64511              static"
    And show command "show rpki aspa customer 64501" in namespace "z1" should contain "Providers in effect: 64497"
    And show command "show rpki aspa customer 64501" in namespace "z1" should contain "From rtr1: 64497"
    And show command "show rpki aspa customer 64501" in namespace "z1" should contain "From static: none (AS 0)"
    # The cache's count is of its own records, and its session was not
    # touched by the commit.
    And show command "show rpki cache rtr1" in namespace "z1" should contain "ASPA records: 3 (provider ASes 5)"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Connections: 1, Reset Queries: 1, Serial Queries: 1"

  # What draft-ietf-sidrops-aspa-profile section 3 does not let an ASPA
  # be is refused by the commit.
  Scenario: A record that is no ASPA is refused
    Given the test topology exists
    Then applying command "set rpki aspa customer 64496 provider 0" in namespace "z1" should be rejected with "it does not go with provider 64500"
    And applying command "set rpki aspa customer 64520" in namespace "z1" should be rejected with "no provider"
    And applying command "set rpki aspa customer 64520 provider 64520" in namespace "z1" should be rejected with "AS 64520 is not its own provider"
    And applying command "set rpki aspa customer 0 provider 64497" in namespace "z1" should be rejected with "AS 0 is no customer AS"
    And show command "show rpki" in namespace "z1" should contain "ASPA records: 4"
    And show command "show rpki aspa customer 64496" in namespace "z1" should contain "Providers in effect: 64497 64500"

  # The second cache speaks no version above 1. It answers the version 2
  # Reset Query with Error Report 4 in version 1, and the router asks
  # again in version 1 on a second connection, at once. The cache has an
  # ASPA record; a version 1 answer has no place for it.
  Scenario: A cache that speaks version 1 is asked in version 1 and has no ASPA record
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_aspa/c2-v1.vrps /tmp/bgp_rpki_aspa.c2.vrps" in namespace "h1"
    And I spawn "timeout 900 python3 tests/scripts/rtr_cache.py 192.168.0.10 3324 /tmp/bgp_rpki_aspa.c2.vrps /tmp/bgp_rpki_aspa.c2.log" in namespace "h1"
    Then command "cat /tmp/bgp_rpki_aspa.c2.log" in namespace "h1" should eventually contain "state session=21 serial=1 vrps=1 aspas=1"
    When I apply config "z1-two-caches.yaml" to namespace "z1"
    Then show command "show rpki cache rtr2" in namespace "z1" should eventually contain "State: synced"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Protocol version: 1 (the cache speaks version 1, not 2: Unsupported Protocol Version (4): no version above 1)"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Session ID: 21, serial: 1"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "VRPs: 1 (IPv4 1, IPv6 0)"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "ASPA records: 0 (provider ASes 0)"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Connections: 2, Reset Queries: 2, Serial Queries: 0"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Failures: 0, flushes: 0"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Last error: none"
    And command "cat /tmp/bgp_rpki_aspa.c2.log" in namespace "h1" should eventually contain "conn=1 recv v2 reset_query"
    And command "cat /tmp/bgp_rpki_aspa.c2.log" in namespace "h1" should eventually contain "conn=1 send v1 error code=4"
    And command "cat /tmp/bgp_rpki_aspa.c2.log" in namespace "h1" should eventually contain "conn=2 recv v1 reset_query"
    And command "cat /tmp/bgp_rpki_aspa.c2.log" in namespace "h1" should eventually contain "conn=2 send v1 cache_response session=21 announce=1 withdraw=0 serial=1"
    And show command "show rpki aspa customer 64530" in namespace "z1" should contain "No ASPA record for AS 64530"
    And show command "show rpki" in namespace "z1" should contain "ASPA records: 4"
    # The first cache is still in version 2, on its first connection.
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Protocol version: 2"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Connections: 1, Reset Queries: 1, Serial Queries: 1"

  # The version 1 cache closes its connections and answers every query
  # with Error Report 1. Each attempt of the router starts in version 2
  # and comes down to version 1, where the Serial Query from the serial
  # it holds meets the error. RFC 8210 has no rule that takes the data:
  # it stays in use, here across several Retry intervals.
  Scenario: A fatal error leaves the data of a version 1 session in use
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_aspa/c2-v1-error.vrps /tmp/bgp_rpki_aspa.c2.vrps" in namespace "h1"
    Then show command "show rpki cache rtr2" in namespace "z1" should eventually contain "the cache reported Internal Error (1): error 1, as told"
    And command "cat /tmp/bgp_rpki_aspa.c2.log" in namespace "h1" should eventually contain "recv v1 serial_query session=21 serial=1"
    And command "cat /tmp/bgp_rpki_aspa.c2.log" in namespace "h1" should eventually contain "send v1 error code=1"
    When I wait 5 seconds
    Then show command "show rpki cache rtr2" in namespace "z1" should contain "VRPs: 1 (IPv4 1, IPv6 0)"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "flushes: 0"
    And show command "show rpki" in namespace "z1" should contain "VRPs: 2 (IPv4 2, IPv6 0)"
    And show command "show rpki prefix 10.2.0.0/24" in namespace "z1" should contain "rtr2"

  # The version 2 cache does the same. 8210bis section 12: "the router
  # MUST flush all data learned from that cache". Its VRP and its ASPA
  # records go at once; the records of the configuration stay, and AS 0
  # for AS 64501 is in effect now that no source names a provider.
  Scenario: A fatal error drops the data of a version 2 session at once
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_aspa/c1-error.vrps /tmp/bgp_rpki_aspa.c1.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "the cache reported Internal Error (1): error 1, as told: the cache's data is dropped"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "flushes: 1"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "VRPs: 0 (IPv4 0, IPv6 0)"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "ASPA records: 0 (provider ASes 0)"
    And command "cat /tmp/bgp_rpki_aspa.c1.log" in namespace "h1" should eventually contain "recv v2 serial_query session=7 serial=2"
    And command "cat /tmp/bgp_rpki_aspa.c1.log" in namespace "h1" should eventually contain "send v2 error code=1"
    And show command "show rpki" in namespace "z1" should contain "ASPA records: 3"
    And show command "show rpki aspa" in namespace "z1" should contain "64496        64500        static"
    And show command "show rpki aspa" in namespace "z1" should contain "64501        none (AS 0)  static"
    And show command "show rpki aspa" in namespace "z1" should contain "64510        64511        static"
    And show command "show rpki aspa customer 64502" in namespace "z1" should contain "No ASPA record for AS 64502"
    And show command "show rpki prefix 10.1.0.0/24" in namespace "z1" should contain "No VRP covers 10.1.0.0/24"
    # The version 1 cache still answers with the error, and still has
    # its VRP in use.
    And show command "show rpki cache rtr2" in namespace "z1" should contain "VRPs: 1 (IPv4 1, IPv6 0)"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "flushes: 0"

  # Both caches answer again. The first is asked for everything: the
  # router holds nothing of it. The second is asked from the serial the
  # router holds, in version 1.
  Scenario: The caches answer again
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_aspa/c1-b.vrps /tmp/bgp_rpki_aspa.c1.vrps" in namespace "h1"
    And I execute "cp tests/configs/bgp_rpki_aspa/c2-v1.vrps /tmp/bgp_rpki_aspa.c2.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z1" should eventually contain "State: synced"
    And show command "show rpki cache rtr1" in namespace "z1" should eventually contain "ASPA records: 3 (provider ASes 5)"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "Protocol version: 2"
    And show command "show rpki cache rtr1" in namespace "z1" should contain "flushes: 1"
    And show command "show rpki cache rtr2" in namespace "z1" should eventually contain "State: synced"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "Protocol version: 1 (the cache speaks version 1, not 2"
    And show command "show rpki cache rtr2" in namespace "z1" should contain "flushes: 0"
    And show command "show rpki" in namespace "z1" should contain "ASPA records: 4"
    And show command "show rpki aspa customer 64496" in namespace "z1" should contain "Providers in effect: 64497 64500"
    And show command "show rpki aspa customer 64501" in namespace "z1" should contain "Providers in effect: 64497"

  # A cache that is removed takes its ASPA records with it, at once.
  Scenario: Removing a cache removes its ASPA records
    Given the test topology exists
    When I apply command "delete rpki cache rtr1" in namespace "z1"
    Then show command "show rpki aspa customer 64502" in namespace "z1" should eventually contain "No ASPA record for AS 64502"
    And show command "show rpki" in namespace "z1" should contain "ASPA records: 3"
    And show command "show rpki aspa customer 64496" in namespace "z1" should contain "Providers in effect: 64500"
    And show command "show rpki aspa customer 64501" in namespace "z1" should contain "Providers in effect: none (AS 0)"

  Scenario: Removing the configured records empties the table
    Given the test topology exists
    When I apply command "delete rpki aspa" in namespace "z1"
    Then show command "show rpki aspa" in namespace "z1" should eventually contain "No ASPA records"
    And show command "show rpki" in namespace "z1" should contain "ASPA records: 0"
    # The VRP of the version 1 cache is not an ASPA record's business.
    And show command "show rpki" in namespace "z1" should contain "VRPs: 1 (IPv4 1, IPv6 0)"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_rpki_aspa.c1.vrps /tmp/bgp_rpki_aspa.c2.vrps" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I delete namespace "z1"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

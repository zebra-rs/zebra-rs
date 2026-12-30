@serial
@bgp_rpki_aspa_verify
Feature: BGP AS_PATH verification against the ASPA records
  As a network operator
  I want the AS_PATH of every route a neighbor sends to be verified
  against the ASPA records, a policy to be able to match on the outcome,
  and a change of the records to be followed without asking the neighbor
  for its routes again
  So that I can drop a route that went where the records say it should
  not have, and get it back the moment they say otherwise.

  An ASPA record is a customer AS and the ASes it names as its
  providers. The AS_PATH of an IPv4 or IPv6 unicast route received on an
  eBGP session is verified against the records
  (draft-ietf-sidrops-aspa-verification) when the neighbor has an
  `otc-local-role` (RFC 9234): the role says whether the route comes
  from a customer, a peer or a provider, and with it which procedure
  applies. The outcome is:

  - valid: every hop of the path is from a customer to a provider it
    names, as far as the path may go up (from a provider: up, then
    down);
  - invalid: a hop the path needs is one the records rule out;
  - unknown: nothing rules the path out, and an AS on it has no record.

  A route of a neighbor without a role is not verified, and neither is a
  route while nothing feeds the ASPA table.

  Nothing acts on the outcome but a policy: without one an invalid route
  is selected, installed and advertised like any other. `match aspa
  invalid` with `action deny` on the inbound policy drops it.

  The received route is kept either way, so when a record changes the
  routes with its customer AS on their path are verified again where
  they are, and no Route Refresh goes to the neighbor. The feature reads
  the neighbor's Route Refresh counters on both ends for this. Binding
  the inbound policy does send one (RFC 2918), which shows that the
  counter would have moved; the changes of the records after it must
  leave it where it is.

  Test Topology (eBGP chain on one segment; between each pair an IPv4
  session for IPv4 unicast and an IPv6 session for IPv6 unicast):
  ```
  ┌────────────────────────────────────────────────────────────────────────────────┐
  │                                      br0                                       │
  └───────┬───────────────┬───────────────┬───────────────┬───────────────┬────────┘
          │               │               │               │               │
     ┌────┴────┐     ┌────┴────┐     ┌────┴────┐     ┌────┴────┐     ┌────┴─────┐
     │   z1    │────▶│   z2    │────▶│   z3    │◀───▶│   z4    │     │    h1    │
     │ AS65001 │     │ AS65002 │     │ AS65003 │     │ AS65004 │     │ rtr1     │
     │ .0.1/24 │     │ .0.2/24 │     │ .0.3/24 │     │ .0.4/24 │     │ .0.10    │
     │ 60::1/64│     │ 60::2/64│     │ 60::3/64│     │ 60::4/64│     │ :3323    │
     └─────────┘     └─────────┘     └─────────┘     └─────────┘     └──────────┘
      originates      customer of     verifies        no role,        the cache
                      z3 (role)       what z2 sends   shows what      of z3, from
                                                      z3 passes on    its ninth
                                                                      scenario on
  ```

  What z3 receives, and what its records say at the start (AS 65001
  names AS 65002 and AS 65009; AS 65009 has no record):

  ```
  prefix            from  AS_PATH            outcome
  10.1.0.0/24       z2    65002 65001        valid
  10.9.0.0/24       z2    65002 65009 65001  unknown: AS 65009 has no record
  10.2.0.0/24       z2    65002              valid
  2001:db8:1::/48   z2    65002 65001        valid
  2001:db8:9::/48   z2    65002 65009 65001  unknown
  10.4.0.0/24       z4    65004              not verified: no role toward z4
  ```

  z2 puts AS 65009 in front of z1's AS on the two prefixes with a 9, as
  it takes them in, as if AS 65009 had passed them on. A record of
  AS 65009 that does not name AS 65002 then makes their path invalid for
  a route that comes from a customer: AS 65009 did not send it up to AS
  65002.

  Config files:
  - z1.yaml: AS 65001, originates the four prefixes.
  - z2.yaml: AS 65002, `otc-local-role customer` toward z3.
  - z2-provider.yaml: z2.yaml with `otc-local-role provider` toward z3.
  - z3.yaml: AS 65003, `otc-local-role provider` toward z2, `rpki aspa`
    with the record of AS 65001.
  - z3-policy.yaml: z3.yaml with a record of AS 65009 that names AS
    65099, and the policy DROP-ASPA-INVALID, defined and not bound.
  - z3-drop-invalid.yaml: z3-policy.yaml with DROP-ASPA-INVALID as the
    inbound policy of both sessions to z2.
  - z3-cache.yaml: z3-drop-invalid.yaml with the record of AS 65009 left
    to `rpki cache rtr1`.
  - z3-customer.yaml: z3-cache.yaml with `otc-local-role customer`
    toward z2.
  - z4.yaml: AS 65004, no `rpki`, originates 10.4.0.0/24.
  - c1-a.vrps, c1-b.vrps: what the cache serves, step by step.

  Scenario: Setup topology and establish the sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.0.3/24" on bridge "br0"
    And I create namespace "z4" with IP "192.168.0.4/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.0.10/24" on bridge "br0"
    And I add address "2001:db8:60::1/64" to interface "vz1ns" in namespace "z1"
    And I add address "2001:db8:60::2/64" to interface "vz2ns" in namespace "z2"
    And I add address "2001:db8:60::3/64" to interface "vz3ns" in namespace "z3"
    And I add address "2001:db8:60::4/64" to interface "vz4ns" in namespace "z4"
    And I execute "cp tests/configs/bgp_rpki_aspa_verify/c1-a.vrps /tmp/bgp_rpki_aspa_verify.c1.vrps" in namespace "h1"
    And I spawn "timeout 900 python3 tests/scripts/rtr_cache.py 192.168.0.10 3323 /tmp/bgp_rpki_aspa_verify.c1.vrps /tmp/bgp_rpki_aspa_verify.c1.log" in namespace "h1"
    Then command "cat /tmp/bgp_rpki_aspa_verify.c1.log" in namespace "h1" should eventually contain "state session=7 serial=1 vrps=0 aspas=1"
    When I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I start zebra-rs in namespace "z4"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    And I apply config "z4.yaml" to namespace "z4"
    Then BGP session in "z2" to "192.168.0.1" should eventually be "Established"
    And BGP session in "z2" to "2001:db8:60::1" should eventually be "Established"
    And BGP session in "z3" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z3" to "2001:db8:60::2" should eventually be "Established"
    And BGP session in "z3" to "192.168.0.4" should eventually be "Established"
    And BGP session in "z3" to "2001:db8:60::4" should eventually be "Established"

  # z2 is a customer of z3, so its routes may only have gone up: each
  # hop from the origin on has to be one from a customer to a provider.
  # AS 65001 names AS 65002 and AS 65009. AS 65009 has no record: what
  # it may do is not known.
  Scenario: The routes of a neighbor with a role are verified
    Given the test topology exists
    Then show command "show bgp aspa valid" in namespace "z3" should eventually contain "10.1.0.0/24"
    And show command "show bgp aspa valid" in namespace "z3" should eventually contain "10.2.0.0/24"
    And show command "show bgp aspa unknown" in namespace "z3" should eventually contain "10.9.0.0/24"
    And show command "show bgp aspa valid ipv6" in namespace "z3" should eventually contain "2001:db8:1::/48"
    And show command "show bgp aspa unknown ipv6" in namespace "z3" should eventually contain "2001:db8:9::/48"
    And show command "show bgp ipv4 10.9.0.0/24" in namespace "z3" should contain "AS path: 65002 65009 65001"
    And show command "show bgp ipv4 10.9.0.0/24" in namespace "z3" should contain "ASPA verification state: unknown"
    And show command "show bgp ipv4 10.1.0.0/24" in namespace "z3" should contain "ASPA verification state: valid"
    And show command "show bgp ipv6 2001:db8:9::/48" in namespace "z3" should contain "ASPA verification state: unknown"
    And BGP route in "z3" has "10.1.0.0/24" with "aspa_verification_state" value "valid"
    And BGP route in "z3" has "10.2.0.0/24" with "aspa_verification_state" value "valid"
    And BGP route in "z3" has "10.9.0.0/24" with "aspa_verification_state" value "unknown"
    And BGP route in "z3" has "2001:db8:1::/48" with "aspa_verification_state" value "valid"
    And BGP route in "z3" has "2001:db8:9::/48" with "aspa_verification_state" value "unknown"
    # Each listing has the routes of its outcome and no other.
    And show command "show bgp aspa valid ipv4" in namespace "z3" should contain "10.1.0.0/24"
    And show command "show bgp aspa valid" in namespace "z3" should not contain "10.9.0.0/24"
    And show command "show bgp aspa unknown" in namespace "z3" should not contain "10.1.0.0/24"
    And show command "show bgp aspa invalid" in namespace "z3" should not contain "10.9.0.0/24"
    And show command "show bgp aspa valid ipv6" in namespace "z3" should not contain "2001:db8:9::/48"

  # Nothing says what z4 is to z3, so there is no procedure to apply to
  # its route. The route says so, and is in none of the three listings.
  # z4 has no `rpki`: its routes have no outcome to show.
  Scenario: A route of a neighbor without a role is not verified
    Given the test topology exists
    Then show command "show bgp ipv4 10.4.0.0/24" in namespace "z3" should eventually contain "ASPA verification state: unverified"
    And BGP route in "z3" has "10.4.0.0/24" without "aspa_verification_state"
    And show command "show bgp aspa valid" in namespace "z3" should not contain "10.4.0.0/24"
    And show command "show bgp aspa unknown" in namespace "z3" should not contain "10.4.0.0/24"
    And show command "show bgp aspa invalid" in namespace "z3" should not contain "10.4.0.0/24"
    And show command "show bgp ipv4 10.1.0.0/24" in namespace "z4" should eventually contain "AS path: 65003 65002 65001"
    And show command "show bgp ipv4 10.1.0.0/24" in namespace "z4" should not contain "ASPA verification state"
    And show command "show bgp" as JSON in namespace "z4" should not contain "aspa_verification_state"

  # AS 65009 gets a record, and it names another AS than the one it
  # sent the route to. Only the paths with AS 65009 on them change. The
  # policy that drops an invalid route is defined and bound to nothing:
  # no policy looks at the outcome, and the route is used and passed on.
  Scenario: Without a policy an invalid route is used like any other
    Given the test topology exists
    When I apply config "z3-policy.yaml" to namespace "z3"
    Then show command "show bgp aspa invalid" in namespace "z3" should eventually contain "10.9.0.0/24"
    And show command "show bgp aspa invalid ipv6" in namespace "z3" should eventually contain "2001:db8:9::/48"
    And show command "show bgp ipv4 10.9.0.0/24" in namespace "z3" should contain "ASPA verification state: invalid"
    And BGP route in "z3" has "10.9.0.0/24" with "aspa_verification_state" value "invalid"
    And BGP route in "z3" has "2001:db8:9::/48" with "aspa_verification_state" value "invalid"
    And show command "show bgp aspa unknown" in namespace "z3" should not contain "10.9.0.0/24"
    And show command "show rpki aspa customer 65009" in namespace "z3" should contain "Providers in effect: 65099"
    And BGP route in "z3" has "10.1.0.0/24" with "aspa_verification_state" value "valid"
    And BGP route in "z3" has "2001:db8:1::/48" with "aspa_verification_state" value "valid"
    And kernel route "10.9.0.0/24" in namespace "z3" should eventually contain "via 192.168.0."
    And BGP route in "z4" should eventually have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z4" should eventually contain "2001:db8:9::/48"

  # Binding the policy makes z3 ask z2 for its routes again: one Route
  # Refresh on each session, counted on both ends. The route of z4 is
  # not verified, and `match aspa invalid` does not hold for it.
  Scenario: match aspa invalid with action deny drops the invalid routes
    Given the test topology exists
    When I apply config "z3-drop-invalid.yaml" to namespace "z3"
    Then BGP route in "z3" should eventually not have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should eventually not contain "2001:db8:9::/48"
    And BGP route in "z4" should eventually not have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z4" should eventually not contain "2001:db8:9::/48"
    And kernel route "10.9.0.0/24" in namespace "z3" should eventually be gone
    # The valid routes and the one that is not verified are let in.
    And BGP route in "z3" has "10.1.0.0/24"
    And BGP route in "z3" has "10.2.0.0/24"
    And BGP route in "z3" has "10.4.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should contain "2001:db8:1::/48"
    And BGP route in "z4" has "10.1.0.0/24"
    # The route z2 sent is kept.
    And show command "show bgp neighbor 192.168.0.2 received-routes" in namespace "z3" should eventually contain "10.9.0.0/24"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z3" should eventually contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 2001:db8:60::2" in namespace "z3" should eventually contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 192.168.0.3" in namespace "z2" should eventually contain "Route Refresh:               0             1"
    And show command "show bgp neighbor 2001:db8:60::3" in namespace "z2" should eventually contain "Route Refresh:               0             1"

  # AS 65009 names AS 65002 as well: the hop is one to a provider, the
  # path is valid, and the policy lets the route in, from what z3 holds.
  Scenario: A provider added to the record brings the route back without a Route Refresh
    Given the test topology exists
    When I apply command "set rpki aspa customer 65009 provider 65002" in namespace "z3"
    Then show command "show bgp aspa valid" in namespace "z3" should eventually contain "10.9.0.0/24"
    And show command "show bgp aspa valid ipv6" in namespace "z3" should eventually contain "2001:db8:9::/48"
    And show command "show rpki aspa customer 65009" in namespace "z3" should contain "Providers in effect: 65002 65099"
    And kernel route "10.9.0.0/24" in namespace "z3" should eventually contain "via 192.168.0."
    And BGP route in "z4" should eventually have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z4" should eventually contain "2001:db8:9::/48"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z3" should contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 2001:db8:60::2" in namespace "z3" should contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 192.168.0.3" in namespace "z2" should contain "Route Refresh:               0             1"
    And show command "show bgp neighbor 2001:db8:60::3" in namespace "z2" should contain "Route Refresh:               0             1"

  Scenario: The provider taken out of the record takes the route out again
    Given the test topology exists
    When I apply command "delete rpki aspa customer 65009 provider 65002" in namespace "z3"
    Then BGP route in "z3" should eventually not have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should eventually not contain "2001:db8:9::/48"
    And BGP route in "z4" should eventually not have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z4" should eventually not contain "2001:db8:9::/48"
    And show command "show bgp neighbor 192.168.0.2 received-routes" in namespace "z3" should contain "10.9.0.0/24"
    And BGP route in "z3" has "10.1.0.0/24" with "aspa_verification_state" value "valid"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z3" should contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 192.168.0.3" in namespace "z2" should contain "Route Refresh:               0             1"

  # With no record of AS 65009 nothing rules the path out. Unknown is
  # not invalid: the policy lets the route in.
  Scenario: Without the record the path is unknown and the route is back
    Given the test topology exists
    When I apply command "delete rpki aspa customer 65009" in namespace "z3"
    Then show command "show bgp aspa unknown" in namespace "z3" should eventually contain "10.9.0.0/24"
    And show command "show bgp aspa unknown ipv6" in namespace "z3" should eventually contain "2001:db8:9::/48"
    And show command "show rpki aspa customer 65009" in namespace "z3" should contain "No ASPA record for AS 65009"
    And BGP route in "z4" should eventually have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z4" should eventually contain "2001:db8:9::/48"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z3" should contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 2001:db8:60::2" in namespace "z3" should contain "Route Refresh:               1             0"

  # The record of AS 65009 now comes from the cache, with the answer to
  # the first query: AS 65099, and not AS 65002.
  Scenario: A record of a cache is followed as one of the configuration is
    Given the test topology exists
    When I apply config "z3-cache.yaml" to namespace "z3"
    Then show command "show rpki cache rtr1" in namespace "z3" should eventually contain "State: synced"
    And show command "show rpki aspa customer 65009" in namespace "z3" should eventually contain "From rtr1: 65099"
    And BGP route in "z3" should eventually not have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should eventually not contain "2001:db8:9::/48"
    And BGP route in "z4" should eventually not have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z4" should eventually not contain "2001:db8:9::/48"
    And show command "show bgp neighbor 192.168.0.2 received-routes" in namespace "z3" should contain "10.9.0.0/24"
    And BGP route in "z3" has "10.1.0.0/24" with "aspa_verification_state" value "valid"
    And BGP route in "z3" has "10.1.0.0/24" with "rpki_validation_state" value "not-found"

  # One answer of the cache changes the record of AS 65009 and brings a
  # VRP for the prefix: the route has both of its states from it, and is
  # let in.
  Scenario: A delta of the cache changes the outcome and the origin state at once
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_aspa_verify/c1-b.vrps /tmp/bgp_rpki_aspa_verify.c1.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z3" should eventually contain "Session ID: 7, serial: 2"
    And command "cat /tmp/bgp_rpki_aspa_verify.c1.log" in namespace "h1" should eventually contain "conn=1 send v2 cache_response session=7 announce=1 withdraw=0 serial=2 aspa_announce=1 aspa_withdraw=0"
    And show command "show bgp aspa valid" in namespace "z3" should eventually contain "10.9.0.0/24"
    And show command "show bgp aspa valid ipv6" in namespace "z3" should eventually contain "2001:db8:9::/48"
    And BGP route in "z3" has "10.9.0.0/24" with "aspa_verification_state" value "valid"
    And BGP route in "z3" has "10.9.0.0/24" with "rpki_validation_state" value "valid"
    And show command "show bgp ipv4 10.9.0.0/24" in namespace "z3" should contain "RPKI validation state: valid"
    And show command "show bgp ipv4 10.9.0.0/24" in namespace "z3" should contain "ASPA verification state: valid"
    And BGP route in "z3" has "10.1.0.0/24" with "rpki_validation_state" value "not-found"
    And BGP route in "z4" should eventually have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z4" should eventually contain "2001:db8:9::/48"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z3" should contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 192.168.0.3" in namespace "z2" should contain "Route Refresh:               0             1"

  # The cache goes back to what it had: the VRP is withdrawn, and the
  # record names AS 65099 alone again.
  Scenario: The cache takes the provider out and the route with it
    Given the test topology exists
    When I execute "cp tests/configs/bgp_rpki_aspa_verify/c1-a.vrps /tmp/bgp_rpki_aspa_verify.c1.vrps" in namespace "h1"
    Then show command "show rpki cache rtr1" in namespace "z3" should eventually contain "Session ID: 7, serial: 3"
    And BGP route in "z3" should eventually not have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should eventually not contain "2001:db8:9::/48"
    And BGP route in "z4" should eventually not have "10.9.0.0/24"
    And show command "show bgp neighbor 192.168.0.2 received-routes" in namespace "z3" should contain "10.9.0.0/24"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z3" should contain "Route Refresh:               1             0"

  # The roles change places: z2 is the provider of z3 now, and the
  # sessions start over. A route from a provider may have gone up and
  # then down, and "65002 65009 65001" can be that: up from AS 65001 to
  # AS 65009, which the record of AS 65001 says, then down to AS 65002
  # and to z3. The records are what they were, and the path that is
  # invalid from a customer is valid from a provider.
  Scenario: The role decides how a path is verified
    Given the test topology exists
    When I apply config "z2-provider.yaml" to namespace "z2"
    And I apply config "z3-customer.yaml" to namespace "z3"
    Then BGP session in "z3" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z3" to "2001:db8:60::2" should eventually be "Established"
    And show command "show bgp aspa valid" in namespace "z3" should eventually contain "10.9.0.0/24"
    And show command "show bgp aspa valid ipv6" in namespace "z3" should eventually contain "2001:db8:9::/48"
    And show command "show bgp ipv4 10.9.0.0/24" in namespace "z3" should contain "AS path: 65002 65009 65001"
    And show command "show rpki aspa customer 65009" in namespace "z3" should contain "Providers in effect: 65099"
    And BGP route in "z3" has "10.1.0.0/24" with "aspa_verification_state" value "valid"
    And BGP route in "z4" should eventually have "10.9.0.0/24"
    And show command "show bgp ipv6" in namespace "z4" should eventually contain "2001:db8:9::/48"

  # With nothing left to feed the ASPA table no route is verified, and
  # the output is what it is on a router that never had `rpki`.
  Scenario: Without rpki no route is verified
    Given the test topology exists
    When I apply command "delete rpki" in namespace "z3"
    Then show command "show bgp ipv4 10.1.0.0/24" in namespace "z3" should eventually not contain "ASPA verification state"
    And show command "show bgp" as JSON in namespace "z3" should not contain "aspa_verification_state"
    And show command "show bgp ipv6" as JSON in namespace "z3" should not contain "aspa_verification_state"
    And show command "show bgp aspa valid" in namespace "z3" should not contain "10.1.0.0/24"
    And show command "show bgp aspa valid ipv6" in namespace "z3" should not contain "2001:db8:1::/48"
    # The route is there as before, and so is the rest of what is shown
    # of it.
    And show command "show bgp ipv4 10.1.0.0/24" in namespace "z3" should contain "AS path: 65002 65001"
    And BGP route in "z3" has "10.1.0.0/24"
    And BGP route in "z3" has "10.9.0.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_rpki_aspa_verify.c1.vrps" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I stop zebra-rs in namespace "z4"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete namespace "z4"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

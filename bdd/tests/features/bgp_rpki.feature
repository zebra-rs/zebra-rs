@serial
@bgp_rpki
Feature: BGP prefix origin validation against static VRPs (RFC 6811)
  As a network operator
  I want every route a neighbor sends to carry its RPKI origin validation
  state, a policy to be able to match on it, and a change of the VRPs to
  be followed without asking the neighbor for its routes again
  So that I can drop routes whose origin no ROA authorizes, and get them
  back the moment one does.

  A route's state is computed when it is received, before the neighbor's
  inbound policy, from the VRPs under `rpki` (here: `rpki static`, the
  locally configured ones) and the origin AS of its AS_PATH:

  - valid: a VRP that covers the prefix names the origin AS and a
    max-length the prefix is within;
  - invalid: VRPs cover the prefix and none of them does;
  - not-found: no VRP covers the prefix.

  Nothing acts on the state but a policy (RFC 8481): without one an
  invalid route is selected, installed and advertised like any other.
  `match rpki invalid` with `action deny` on the inbound policy drops it.

  The received route is kept either way, so when a VRP changes the routes
  it covers are looked at again where they are — no Route Refresh goes to
  the neighbor (RFC 9324). The feature reads the neighbor's Route Refresh
  counters on both ends for this. Binding the inbound policy does send
  one (RFC 2918, there is no `soft-reconfiguration inbound` here), which
  shows that the counter would have moved; the changes of VRPs after it
  must leave it where it is.

  Test Topology (eBGP chain on one segment; between each pair an IPv4
  session for IPv4 unicast and an IPv6 session for IPv6 unicast):
  ```
  ┌──────────────────────────────────────────────────┐
  │                        br0                        │
  └───────┬───────────────┬───────────────┬───────────┘
          │               │               │
     ┌────┴────┐     ┌────┴────┐     ┌────┴────┐
     │   z1    │────▶│   z2    │────▶│   z3    │
     │ AS65001 │     │ AS65002 │     │ AS65003 │
     │ .0.1/24 │     │ .0.2/24 │     │ .0.3/24 │
     │ 60::1/64│     │ 60::2/64│     │ 60::3/64│
     └─────────┘     └─────────┘     └─────────┘
      originates      validates       shows what
                     `rpki static`    z2 passes on
  ```

  z1 originates, z2's static VRPs say:

  ```
  prefix            VRP on z2                      state
  10.1.0.0/24       10.1.0.0/24 AS 65001           valid
  10.2.0.0/24       10.2.0.0/24 AS 65009           invalid
  10.3.0.0/24       none                           not-found
  10.4.0.128/25     10.4.0.0/24 AS 65001, to /24   invalid
  2001:db8:1::/48   2001:db8:1::/48 AS 65001       valid
  2001:db8:2::/48   2001:db8:2::/48 AS 65009       invalid
  2001:db8:3::/48   none                           not-found
  ```

  Config files:
  - z1.yaml: AS 65001, originates the seven prefixes.
  - z2.yaml: AS 65002, the VRPs above; policy DROP-INVALID defined, unused.
  - z2-drop-invalid.yaml: z2.yaml with DROP-INVALID as the inbound policy
    of both sessions to z1.
  - z3.yaml: AS 65003, no `rpki`.

  Scenario: Setup topology and establish the sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.0.3/24" on bridge "br0"
    And I add address "2001:db8:60::1/64" to interface "vz1ns" in namespace "z1"
    And I add address "2001:db8:60::2/64" to interface "vz2ns" in namespace "z2"
    And I add address "2001:db8:60::3/64" to interface "vz3ns" in namespace "z3"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    Then BGP session in "z2" to "192.168.0.1" should eventually be "Established"
    And BGP session in "z2" to "2001:db8:60::1" should eventually be "Established"
    And BGP session in "z2" to "192.168.0.3" should eventually be "Established"
    And BGP session in "z2" to "2001:db8:60::3" should eventually be "Established"

  # The table of a router with `rpki` starts each row with the route's
  # code. `V *>` is that code, no stale mark, valid, best.
  Scenario: Every received route is given its validation state
    Given the test topology exists
    Then show command "show bgp" in namespace "z2" should eventually contain "V *>  10.1.0.0/24"
    And show command "show bgp" in namespace "z2" should eventually contain "I *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z2" should eventually contain "N *>  10.3.0.0/24"
    And show command "show bgp" in namespace "z2" should eventually contain "I *>  10.4.0.128/25"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "V *>  2001:db8:1::/48"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "I *>  2001:db8:2::/48"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "N *>  2001:db8:3::/48"
    And BGP route in "z2" has "10.1.0.0/24" with "rpki_validation_state" value "valid"
    And BGP route in "z2" has "10.2.0.0/24" with "rpki_validation_state" value "invalid"
    And BGP route in "z2" has "10.3.0.0/24" with "rpki_validation_state" value "not-found"
    And BGP route in "z2" has "2001:db8:2::/48" with "rpki_validation_state" value "invalid"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z2" should contain "RPKI validation state: invalid"
    And show command "show bgp ipv4 10.4.0.128/25" in namespace "z2" should contain "RPKI validation state: invalid"
    And show command "show bgp ipv6 2001:db8:1::/48" in namespace "z2" should contain "RPKI validation state: valid"
    And show command "show bgp neighbor 192.168.0.1 received-routes" in namespace "z2" should contain "I *   10.2.0.0/24"

  Scenario: The routes in one state are listed by `show bgp rpki`
    Given the test topology exists
    Then show command "show bgp rpki invalid" in namespace "z2" should contain "10.2.0.0/24"
    And show command "show bgp rpki invalid" in namespace "z2" should contain "10.4.0.128/25"
    And show command "show bgp rpki invalid" in namespace "z2" should not contain "10.1.0.0/24"
    And show command "show bgp rpki invalid" in namespace "z2" should not contain "10.3.0.0/24"
    And show command "show bgp rpki valid ipv4" in namespace "z2" should contain "10.1.0.0/24"
    And show command "show bgp rpki valid ipv4" in namespace "z2" should not contain "10.2.0.0/24"
    And show command "show bgp rpki not-found ipv6" in namespace "z2" should contain "2001:db8:3::/48"
    And show command "show bgp rpki not-found ipv6" in namespace "z2" should not contain "2001:db8:1::/48"
    And show command "show bgp rpki invalid ipv6" in namespace "z2" should contain "2001:db8:2::/48"

  # RFC 8481 section 5: no policy, no effect. z3 has no `rpki`, and its
  # routes have no state to show.
  Scenario: Without a policy an invalid route is used like any other
    Given the test topology exists
    Then kernel route "10.2.0.0/24" in namespace "z2" should eventually contain "192.168.0.1"
    And kernel route "2001:db8:2::/48" in namespace "z2" should eventually contain "2001:db8:60::1"
    And BGP route in "z3" should eventually have "10.2.0.0/24"
    And BGP route in "z3" should eventually have "10.4.0.128/25"
    And show command "show bgp ipv6" in namespace "z3" should eventually contain "2001:db8:2::/48"
    And show command "show bgp" as JSON in namespace "z3" should not contain "rpki_validation_state"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z3" should not contain "RPKI validation state"

  # Binding the policy makes z2 ask z1 for its routes again: one Route
  # Refresh on each session, counted on both ends.
  Scenario: match rpki invalid with action deny drops the invalid routes
    Given the test topology exists
    When I apply config "z2-drop-invalid.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually not have "10.2.0.0/24"
    And BGP route in "z2" should eventually not have "10.4.0.128/25"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:2::/48"
    And BGP route in "z3" should eventually not have "10.2.0.0/24"
    And BGP route in "z3" should eventually not have "10.4.0.128/25"
    And show command "show bgp ipv6" in namespace "z3" should eventually not contain "2001:db8:2::/48"
    And kernel route "10.2.0.0/24" in namespace "z2" should eventually not contain "192.168.0.1"
    # The valid and the not-found routes are let in.
    And show command "show bgp" in namespace "z2" should contain "V *>  10.1.0.0/24"
    And show command "show bgp" in namespace "z2" should contain "N *>  10.3.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should contain "V *>  2001:db8:1::/48"
    And show command "show bgp ipv6" in namespace "z2" should contain "N *>  2001:db8:3::/48"
    And BGP route in "z3" has "10.1.0.0/24"
    And BGP route in "z3" has "10.3.0.0/24"
    # The route z1 sent is kept, with its state.
    And show command "show bgp neighbor 192.168.0.1 received-routes" in namespace "z2" should eventually contain "I *   10.2.0.0/24"
    And show command "show bgp neighbor 192.168.0.1" in namespace "z2" should eventually contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 2001:db8:60::1" in namespace "z2" should eventually contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z1" should eventually contain "Route Refresh:               0             1"

  # The VRPs that made the two routes invalid go: both are not-found now,
  # and the policy lets them in — from what z2 holds, with no Route
  # Refresh. 10.4.0.128/25 is still longer than its VRP allows.
  Scenario: Removing a VRP brings the route back without a Route Refresh
    Given the test topology exists
    When I apply command "delete rpki static 10.2.0.0/24" in namespace "z2"
    And I apply command "delete rpki static 2001:db8:2::/48" in namespace "z2"
    Then show command "show bgp" in namespace "z2" should eventually contain "N *>  10.2.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "N *>  2001:db8:2::/48"
    And kernel route "10.2.0.0/24" in namespace "z2" should eventually contain "192.168.0.1"
    And kernel route "2001:db8:2::/48" in namespace "z2" should eventually contain "2001:db8:60::1"
    And BGP route in "z3" should eventually have "10.2.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should eventually contain "2001:db8:2::/48"
    And BGP route in "z2" does not have "10.4.0.128/25"
    And show command "show bgp neighbor 192.168.0.1" in namespace "z2" should contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 2001:db8:60::1" in namespace "z2" should contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z1" should contain "Route Refresh:               0             1"
    And show command "show bgp neighbor 2001:db8:60::2" in namespace "z1" should contain "Route Refresh:               0             1"

  Scenario: Adding a VRP for another AS takes the route out again
    Given the test topology exists
    When I apply command "set rpki static 10.2.0.0/24 origin-as 65009" in namespace "z2"
    And I apply command "set rpki static 2001:db8:2::/48 origin-as 65009" in namespace "z2"
    Then BGP route in "z2" should eventually not have "10.2.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:2::/48"
    And BGP route in "z3" should eventually not have "10.2.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should eventually not contain "2001:db8:2::/48"
    And kernel route "10.2.0.0/24" in namespace "z2" should eventually not contain "192.168.0.1"
    And show command "show bgp neighbor 192.168.0.1 received-routes" in namespace "z2" should contain "I *   10.2.0.0/24"

  # A second VRP for 10.2.0.0/24, naming z1's AS: one VRP that matches is
  # enough. And the max-length of the VRP over 10.4.0.128/25 grows to
  # take the /25 in.
  Scenario: A VRP that authorizes the origin makes the route valid
    Given the test topology exists
    When I apply command "set rpki static 10.2.0.0/24 origin-as 65001" in namespace "z2"
    And I apply command "set rpki static 10.4.0.0/24 origin-as 65001 max-length 25" in namespace "z2"
    Then show command "show bgp" in namespace "z2" should eventually contain "V *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z2" should eventually contain "V *>  10.4.0.128/25"
    And BGP route in "z3" should eventually have "10.2.0.0/24"
    And BGP route in "z3" should eventually have "10.4.0.128/25"
    # 2001:db8:2::/48 still has only the VRP for the other AS.
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:2::/48"
    And show command "show bgp neighbor 192.168.0.1" in namespace "z2" should contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 2001:db8:60::1" in namespace "z2" should contain "Route Refresh:               1             0"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z1" should contain "Route Refresh:               0             1"
    And show command "show bgp neighbor 2001:db8:60::2" in namespace "z1" should contain "Route Refresh:               0             1"

  # With no VRP left `rpki` is not in use: every route is not-found, the
  # policy that drops invalid routes drops none, and the tables are what
  # they are on a router that never had it.
  Scenario: Without rpki every route is not-found
    Given the test topology exists
    When I apply command "delete rpki" in namespace "z2"
    Then show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:2::/48"
    And show command "show bgp ipv6" in namespace "z3" should eventually contain "2001:db8:2::/48"
    And show command "show bgp" as JSON in namespace "z2" should not contain "rpki_validation_state"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z2" should not contain "RPKI validation state"
    And show command "show bgp" in namespace "z2" should not contain "V *>"
    And show command "show bgp rpki not-found" in namespace "z2" should contain "10.1.0.0/24"
    And show command "show bgp rpki not-found" in namespace "z2" should contain "10.2.0.0/24"
    And show command "show bgp rpki not-found" in namespace "z2" should contain "10.4.0.128/25"
    And show command "show bgp rpki valid" in namespace "z2" should not contain "10.1.0.0/24"
    And show command "show bgp neighbor 192.168.0.1" in namespace "z2" should contain "Route Refresh:               1             0"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete bridge "br0"
    Then the test environment should be clean

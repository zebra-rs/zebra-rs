@serial
@bgp_rpki_originated
Feature: BGP origin validation of the routes a router originates (RFC 8481)
  As a network operator
  I want the routes my router originates itself to carry their RPKI
  origin validation state, as the routes it receives do
  So that I see on the router that announces a prefix whether the ROAs
  let its AS do so, and can keep a route they do not authorize from
  going out.

  A route the router originates — a `network`, a redistributed route —
  has no AS_PATH: its origin is the router's own AS (RFC 8481 section
  4). It is given its state as it is put into the BGP table, from the
  VRPs under `rpki` (here: `rpki static`):

  - valid: a VRP that covers the prefix names the router's AS and a
    max-length the prefix is within;
  - invalid: VRPs cover the prefix and none of them does;
  - not-found: no VRP covers the prefix.

  Nothing acts on the state but a policy: without one an invalid route
  is advertised like any other. The policy that reads the state of an
  originated route is a neighbor's outbound one. `match rpki invalid`
  with `action deny` there keeps the route from that neighbor, and when
  the VRPs change the route is withdrawn from it or sent to it by what
  they say now. The other neighbors are sent the route throughout.

  Test Topology (z1 has an eBGP session for IPv4 unicast and one for
  IPv6 unicast to each of z2 and z3):
  ```
  ┌──────────────────────────────────────────────────┐
  │                        br0                        │
  └───────┬───────────────┬───────────────┬───────────┘
          │               │               │
     ┌────┴────┐     ┌────┴────┐     ┌────┴────┐
     │   z1    │     │   z2    │     │   z3    │
     │ AS65001 │     │ AS65002 │     │ AS65003 │
     │ .0.1/24 │     │ .0.2/24 │     │ .0.3/24 │
     │ 60::1/64│     │ 60::2/64│     │ 60::3/64│
     └─────────┘     └─────────┘     └─────────┘
      originates,     z1's policy     is sent
      `rpki static`   out to it       everything
  ```

  z1 originates, and its own static VRPs say:

  ```
  prefix            from                 VRP on z1                      state
  10.1.0.0/24       network              10.1.0.0/24 AS 65001           valid
  10.2.0.0/24       network              10.2.0.0/24 AS 65009           invalid
  10.3.0.0/24       network              none                           not-found
  10.4.0.128/25     network              10.4.0.0/24 AS 65001, to /24   invalid
  10.5.0.0/24       redistribute static  10.5.0.0/24 AS 65009           invalid
  2001:db8:1::/48   network              2001:db8:1::/48 AS 65001       valid
  2001:db8:2::/48   network              2001:db8:2::/48 AS 65009       invalid
  2001:db8:3::/48   network              none                           not-found
  ```

  Config files:
  - z1.yaml: AS 65001, the eight prefixes and the VRPs above; policy
    DROP-INVALID defined, unused.
  - z1-drop-invalid.yaml: z1.yaml with DROP-INVALID as the outbound
    policy of both sessions to z2.
  - z2.yaml: AS 65002, no `rpki`.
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
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::2" should eventually be "Established"
    And BGP session in "z1" to "192.168.0.3" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::3" should eventually be "Established"

  # The table of a router with `rpki` starts each row with the route's
  # code. `V *>` is that code, no stale mark, valid, best.
  Scenario: Every originated route is given its validation state
    Given the test topology exists
    Then show command "show bgp" in namespace "z1" should eventually contain "V *>  10.1.0.0/24"
    And show command "show bgp" in namespace "z1" should eventually contain "I *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z1" should eventually contain "N *>  10.3.0.0/24"
    And show command "show bgp" in namespace "z1" should eventually contain "I *>  10.4.0.128/25"
    And show command "show bgp" in namespace "z1" should eventually contain "I *>  10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "V *>  2001:db8:1::/48"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "I *>  2001:db8:2::/48"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "N *>  2001:db8:3::/48"
    And BGP route in "z1" has "10.1.0.0/24" with "rpki_validation_state" value "valid"
    And BGP route in "z1" has "10.2.0.0/24" with "rpki_validation_state" value "invalid"
    And BGP route in "z1" has "10.3.0.0/24" with "rpki_validation_state" value "not-found"
    And BGP route in "z1" has "10.5.0.0/24" with "rpki_validation_state" value "invalid"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z1" should contain "RPKI validation state: invalid"
    And show command "show bgp ipv6 2001:db8:1::/48" in namespace "z1" should contain "RPKI validation state: valid"
    And show command "show bgp rpki invalid" in namespace "z1" should contain "10.2.0.0/24"
    And show command "show bgp rpki invalid" in namespace "z1" should contain "10.5.0.0/24"
    And show command "show bgp rpki invalid" in namespace "z1" should not contain "10.1.0.0/24"
    And show command "show bgp rpki valid ipv4" in namespace "z1" should contain "10.1.0.0/24"
    And show command "show bgp rpki not-found ipv6" in namespace "z1" should contain "2001:db8:3::/48"
    And show command "show bgp rpki invalid ipv6" in namespace "z1" should contain "2001:db8:2::/48"

  # RFC 8481 section 5: no policy, no effect.
  Scenario: Without a policy an invalid originated route is advertised like any other
    Given the test topology exists
    Then BGP route in "z2" should eventually have "10.1.0.0/24"
    And BGP route in "z2" should eventually have "10.2.0.0/24"
    And BGP route in "z2" should eventually have "10.3.0.0/24"
    And BGP route in "z2" should eventually have "10.4.0.128/25"
    And BGP route in "z2" should eventually have "10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:1::/48"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:2::/48"
    And BGP route in "z3" should eventually have "10.2.0.0/24"
    And BGP route in "z3" should eventually have "10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should eventually contain "2001:db8:2::/48"

  Scenario: match rpki invalid with action deny on the way out keeps the invalid routes from that neighbor
    Given the test topology exists
    When I apply config "z1-drop-invalid.yaml" to namespace "z1"
    Then BGP route in "z2" should eventually not have "10.2.0.0/24"
    And BGP route in "z2" should eventually not have "10.4.0.128/25"
    And BGP route in "z2" should eventually not have "10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:2::/48"
    # The valid and the not-found routes go out.
    And BGP route in "z2" has "10.1.0.0/24"
    And BGP route in "z2" has "10.3.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should contain "2001:db8:1::/48"
    And show command "show bgp ipv6" in namespace "z2" should contain "2001:db8:3::/48"
    # z1 still has the routes, and z3 is still sent them.
    And show command "show bgp" in namespace "z1" should contain "I *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z1" should contain "I *>  10.5.0.0/24"
    And BGP route in "z3" has "10.2.0.0/24"
    And BGP route in "z3" has "10.4.0.128/25"
    And BGP route in "z3" has "10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should contain "2001:db8:2::/48"

  # The VRPs that made three of the routes invalid go: they are
  # not-found now, and the policy lets them out. 10.4.0.128/25 is still
  # longer than its VRP allows.
  Scenario: Removing a VRP sends the route to the neighbor
    Given the test topology exists
    When I apply command "delete rpki static 10.2.0.0/24" in namespace "z1"
    And I apply command "delete rpki static 10.5.0.0/24" in namespace "z1"
    And I apply command "delete rpki static 2001:db8:2::/48" in namespace "z1"
    Then show command "show bgp" in namespace "z1" should eventually contain "N *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z1" should eventually contain "N *>  10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "N *>  2001:db8:2::/48"
    And BGP route in "z2" should eventually have "10.2.0.0/24"
    And BGP route in "z2" should eventually have "10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:2::/48"
    And BGP route in "z2" does not have "10.4.0.128/25"
    And BGP route in "z3" has "10.2.0.0/24"
    And BGP route in "z3" has "10.5.0.0/24"

  Scenario: Adding a VRP for another AS withdraws the route from the neighbor
    Given the test topology exists
    When I apply command "set rpki static 10.2.0.0/24 origin-as 65009" in namespace "z1"
    And I apply command "set rpki static 10.5.0.0/24 origin-as 65009" in namespace "z1"
    And I apply command "set rpki static 2001:db8:2::/48 origin-as 65009" in namespace "z1"
    Then show command "show bgp" in namespace "z1" should eventually contain "I *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z1" should eventually contain "I *>  10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "I *>  2001:db8:2::/48"
    And BGP route in "z2" should eventually not have "10.2.0.0/24"
    And BGP route in "z2" should eventually not have "10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:2::/48"
    And BGP route in "z3" has "10.2.0.0/24"
    And BGP route in "z3" has "10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should contain "2001:db8:2::/48"

  # A second VRP for 10.2.0.0/24, naming z1's own AS: one VRP that
  # matches is enough. And the max-length of the VRP over 10.4.0.128/25
  # grows to take the /25 in.
  Scenario: A VRP that authorizes the router's own AS makes the route valid
    Given the test topology exists
    When I apply command "set rpki static 10.2.0.0/24 origin-as 65001" in namespace "z1"
    And I apply command "set rpki static 10.4.0.0/24 origin-as 65001 max-length 25" in namespace "z1"
    Then show command "show bgp" in namespace "z1" should eventually contain "V *>  10.2.0.0/24"
    And show command "show bgp" in namespace "z1" should eventually contain "V *>  10.4.0.128/25"
    And BGP route in "z2" should eventually have "10.2.0.0/24"
    And BGP route in "z2" should eventually have "10.4.0.128/25"
    # 10.5.0.0/24 and 2001:db8:2::/48 still have only the VRP for the
    # other AS.
    And BGP route in "z2" does not have "10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:2::/48"

  # No change of the VRPs and no change of z1's policy made anybody ask
  # for routes again, or made a session start over.
  Scenario: The sessions were not disturbed
    Given the test topology exists
    Then show command "show bgp neighbor 192.168.0.1" in namespace "z2" should contain "Route Refresh:               0             0"
    And show command "show bgp neighbor 2001:db8:60::1" in namespace "z2" should contain "Route Refresh:               0             0"
    And show command "show bgp neighbor 192.168.0.1" in namespace "z3" should contain "Route Refresh:               0             0"
    And BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::2" should eventually be "Established"

  # With no VRP left `rpki` is not in use: every route is not-found, the
  # policy that turns invalid routes away turns none away, and the table
  # is what it is on a router that never had it.
  Scenario: Without rpki every originated route is not-found and goes out
    Given the test topology exists
    When I apply command "delete rpki" in namespace "z1"
    Then BGP route in "z2" should eventually have "10.5.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:2::/48"
    And show command "show bgp" as JSON in namespace "z1" should not contain "rpki_validation_state"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z1" should not contain "RPKI validation state"
    And show command "show bgp" in namespace "z1" should not contain "V *>"
    And show command "show bgp rpki not-found" in namespace "z1" should contain "10.1.0.0/24"
    And show command "show bgp rpki not-found" in namespace "z1" should contain "10.5.0.0/24"
    And show command "show bgp rpki valid" in namespace "z1" should not contain "10.1.0.0/24"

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

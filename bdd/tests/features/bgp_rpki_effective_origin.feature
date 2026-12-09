@serial
@bgp_rpki_effective_origin
Feature: BGP outbound policy reads the state of the route as it is sent (RFC 8893)
  As a network operator
  I want a neighbor's outbound `match rpki` to judge a route by the AS
  that originates it in the UPDATE that neighbor gets
  So that a neighbor I present another AS to — or whose path I rewrite —
  is not sent a route the ROAs do not authorize as it receives it, and
  is sent the routes they do.

  The origin AS a route is validated by as it is stored is the last AS
  of its AS_PATH, or the router's own AS for a route it originates.
  Toward an eBGP neighbor the AS_PATH can end in another AS (RFC 8893
  calls it the effective origin AS):

  - `local-as <AS> replace-as`: the substitute alone is prepended; a
    route the router originates goes out with the substitute as its
    origin;
  - `remove-private-as`: an all-private path loses its private ASes;
  - `as-override`: the neighbor's own AS is replaced by the router's.

  Toward such a neighbor, and where its outbound policy of the family
  has a `match rpki`, that policy reads the state of the route's prefix
  and its effective origin. A change of the VRPs is sent again to that
  neighbor — the routes inside the prefixes it changed — even where the
  stored state did not change.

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
      originates,     is sent         is sent
      `rpki static`,  "65100"         "65001"
      DROP-INVALID
      out to both
  ```

  z1 presents `local-as 65100 replace-as` to z2. Its own static VRPs
  say:

  ```
  prefix            VRP on z1    stored    as z2 is sent it   as z3 is
  10.1.0.0/24       AS 65001     valid     invalid            valid
  10.2.0.0/24       AS 65100     invalid   valid              invalid
  2001:db8:1::/48   AS 65001     valid     invalid            valid
  2001:db8:2::/48   AS 65100     invalid   valid              invalid
  ```

  Config files:
  - z1.yaml: AS 65001, the four prefixes and the VRPs above; DROP-INVALID
    as the outbound policy of every session; `local-as 65100 replace-as`
    on the sessions to z2.
  - z2.yaml: AS 65002, no `rpki`; peers with AS 65100.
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

  # The table shows the stored state: of the router's own AS.
  Scenario: The stored state is that of the router's own AS
    Given the test topology exists
    Then show command "show bgp" in namespace "z1" should eventually contain "V *>  10.1.0.0/24"
    And show command "show bgp" in namespace "z1" should eventually contain "I *>  10.2.0.0/24"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "V *>  2001:db8:1::/48"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "I *>  2001:db8:2::/48"

  # Each positive step comes first: the negative ones after it are read
  # once z1 has sent what it sends.
  Scenario: Each neighbor is sent what the state of the route as it gets it lets out
    Given the test topology exists
    Then BGP route in "z2" should eventually have "10.2.0.0/24"
    And BGP route in "z2" has "10.2.0.0/24" with "as_path" value "65100"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:2::/48"
    And BGP route in "z3" should eventually have "10.1.0.0/24"
    And BGP route in "z3" has "10.1.0.0/24" with "as_path" value "65001"
    And show command "show bgp ipv6" in namespace "z3" should eventually contain "2001:db8:1::/48"
    And BGP route in "z2" does not have "10.1.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:1::/48"
    And BGP route in "z3" does not have "10.2.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should not contain "2001:db8:2::/48"

  # A VRP for the substitute as well: one that matches is enough. The
  # stored state of 10.1.0.0/24 stays valid; as z2 is sent it, it turns
  # valid, and z2 is sent the route.
  Scenario: A VRP for the substitute sends the route to that neighbor
    Given the test topology exists
    When I apply command "set rpki static 10.1.0.0/24 origin-as 65100" in namespace "z1"
    And I apply command "set rpki static 2001:db8:1::/48 origin-as 65100" in namespace "z1"
    Then BGP route in "z2" should eventually have "10.1.0.0/24"
    And BGP route in "z2" has "10.1.0.0/24" with "as_path" value "65100"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:1::/48"
    And show command "show bgp" in namespace "z1" should contain "V *>  10.1.0.0/24"
    And show command "show bgp ipv6" in namespace "z1" should contain "V *>  2001:db8:1::/48"
    And BGP route in "z3" has "10.1.0.0/24"
    And BGP route in "z2" has "10.2.0.0/24"
    And BGP route in "z3" does not have "10.2.0.0/24"

  Scenario: Taking that VRP away withdraws the route from that neighbor
    Given the test topology exists
    When I apply command "delete rpki static 10.1.0.0/24 origin-as 65100" in namespace "z1"
    And I apply command "delete rpki static 2001:db8:1::/48 origin-as 65100" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.1.0.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:1::/48"
    And show command "show bgp" in namespace "z1" should contain "V *>  10.1.0.0/24"
    And BGP route in "z3" has "10.1.0.0/24"
    And show command "show bgp ipv6" in namespace "z3" should contain "2001:db8:1::/48"
    And BGP route in "z2" has "10.2.0.0/24"

  # No change of the VRPs made anybody ask for routes again, or made a
  # session start over.
  Scenario: The sessions were not disturbed
    Given the test topology exists
    Then show command "show bgp neighbor 192.168.0.1" in namespace "z2" should contain "Route Refresh:               0             0"
    And show command "show bgp neighbor 2001:db8:60::1" in namespace "z2" should contain "Route Refresh:               0             0"
    And BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::2" should eventually be "Established"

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

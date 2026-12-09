@serial
@bgp_rpki_labeled
Feature: BGP origin validation of labeled-unicast routes (RFC 6811)
  As a network operator
  I want the labeled-unicast routes (`label-v4`, `label-v6`) my router
  receives and originates to carry their RPKI origin validation state,
  as its unicast routes do
  So that `match rpki` keeps a route the ROAs do not authorize out of
  the labeled tables, and out of what my router sends on.

  A labeled-unicast route is validated like a unicast one: against the
  VRPs under `rpki` (here: `rpki static`), from the last AS of its
  AS_PATH — the router's own AS for a route it originates (RFC 8481
  section 4). `show bgp labeled-unicast` starts each row with the
  route's code, V / I / N, while `rpki` is in use.

  A policy of the labeled family reads the state: `match rpki invalid`
  with `action deny` as the inbound policy keeps an invalid route out
  of the table, and as the outbound policy keeps it from that
  neighbor. When the VRPs change, the routes are looked at again — the
  received ones from the Adj-RIB-In, without a Route Refresh.

  Test Topology (each pair has an IPv4 session for `label-v4` and an
  IPv6 one for `label-v6`; IPv4 unicast is off):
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
      originates      validates,      is sent what
                      DROP-INVALID    DROP-INVALID
                      in from z1,     lets out
                      out to z3
  ```

  The routes, and what z2's static VRPs say of them at first:

  ```
  prefix            from   VRP on z2                    state
  10.1.0.0/24       z1     10.1.0.0/24 AS 65001         valid
  10.2.0.0/24       z1     10.2.0.0/24 AS 65009         invalid
  10.3.0.0/24       z1     none                         not-found
  2001:db8:1::/48   z1     2001:db8:1::/48 AS 65001     valid
  2001:db8:2::/48   z1     2001:db8:2::/48 AS 65009     invalid
  2001:db8:3::/48   z1     none                         not-found
  10.4.0.0/24       z2     10.4.0.0/24 AS 65009         invalid
  2001:db8:4::/48   z2     2001:db8:4::/48 AS 65002     valid
  ```

  Config files:
  - z1.yaml: AS 65001, originates the six prefixes of z1; no `rpki`.
  - z2.yaml: AS 65002, the VRPs above, originates its two prefixes,
    DROP-INVALID in from z1 and out to z3 in both labeled families.
  - z3.yaml: AS 65003, no `rpki`, no policy.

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

  # `V *>` is the code, no stale mark, valid, best. The invalid routes
  # of z1 were received and kept out by the inbound policy.
  Scenario: Each labeled route is given its state, and the inbound policy reads it
    Given the test topology exists
    Then show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "V *>  10.1.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "N *>  10.3.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "V *>  2001:db8:1::/48"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "N *>  2001:db8:3::/48"
    And show command "show bgp labeled-unicast" in namespace "z2" should contain "I *>  10.4.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should contain "V *>  2001:db8:4::/48"
    And show command "show bgp labeled-unicast" in namespace "z2" should not contain "10.2.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should not contain "2001:db8:2::/48"

  Scenario: The neighbor is sent what the outbound policy lets out
    Given the test topology exists
    Then show command "show bgp labeled-unicast" in namespace "z3" should eventually contain "10.1.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually contain "10.3.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually contain "2001:db8:1::/48"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually contain "2001:db8:3::/48"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually contain "2001:db8:4::/48"
    And show command "show bgp labeled-unicast" in namespace "z3" should not contain "10.4.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z3" should not contain "10.2.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z3" should not contain "2001:db8:2::/48"

  # The VRPs turn every state over: z1's valid routes become invalid and
  # its invalid ones valid; z2's own the same.
  Scenario: A change of VRPs is followed by both policies
    Given the test topology exists
    When I apply command "set rpki static 10.2.0.0/24 origin-as 65001" in namespace "z2"
    And I apply command "set rpki static 2001:db8:2::/48 origin-as 65001" in namespace "z2"
    And I apply command "set rpki static 10.1.0.0/24 origin-as 65009" in namespace "z2"
    And I apply command "delete rpki static 10.1.0.0/24 origin-as 65001" in namespace "z2"
    And I apply command "set rpki static 2001:db8:1::/48 origin-as 65009" in namespace "z2"
    And I apply command "delete rpki static 2001:db8:1::/48 origin-as 65001" in namespace "z2"
    And I apply command "set rpki static 10.4.0.0/24 origin-as 65002" in namespace "z2"
    And I apply command "set rpki static 2001:db8:4::/48 origin-as 65009" in namespace "z2"
    And I apply command "delete rpki static 2001:db8:4::/48 origin-as 65002" in namespace "z2"
    Then show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "V *>  10.2.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "V *>  2001:db8:2::/48"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "V *>  10.4.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "I *>  2001:db8:4::/48"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually not contain "10.1.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually not contain "2001:db8:1::/48"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually contain "10.2.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually contain "2001:db8:2::/48"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually contain "10.4.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually not contain "10.1.0.0/24"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually not contain "2001:db8:1::/48"
    And show command "show bgp labeled-unicast" in namespace "z3" should eventually not contain "2001:db8:4::/48"
    And show command "show bgp labeled-unicast" in namespace "z3" should contain "10.3.0.0/24"

  # No change of the VRPs made z2 ask z1 for its routes again, or made a
  # session start over.
  Scenario: The sessions were not disturbed
    Given the test topology exists
    Then show command "show bgp neighbor 192.168.0.1" in namespace "z2" should contain "Route Refresh:               0             0"
    And show command "show bgp neighbor 2001:db8:60::1" in namespace "z2" should contain "Route Refresh:               0             0"
    And BGP session in "z2" to "192.168.0.1" should eventually be "Established"
    And BGP session in "z2" to "2001:db8:60::1" should eventually be "Established"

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

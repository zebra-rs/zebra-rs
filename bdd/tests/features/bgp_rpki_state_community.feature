@serial
@bgp_rpki_state_community
Feature: BGP origin validation state community (RFC 8097)
  As a network operator
  I want a router that validates routes to tell the routers of my AS
  what it found, in the origin validation state community
  So that a router without a cache of its own can act on the state,
  and the community does not cross an AS boundary unless I say so.

  `rpki send-state-community` on a neighbor attaches the community, with
  the state of each IPv4 and IPv6 unicast route, to what it is sent.
  `rpki accept-state-community` on a neighbor takes the state of its
  routes from the community while the router has no VRPs, and keeps the
  community from an eBGP neighbor. Without them: the community is
  dropped from an eBGP neighbor and not sent to one.

  Test Topology (z1 has a session for IPv4 unicast and one for IPv6
  unicast to each of the others):
  ```
  ┌─────────────────────────────────────────────────────────────┐
  │                             br0                             │
  └──────┬──────────────┬──────────────┬──────────────┬─────────┘
         │              │              │              │
    ┌────┴────┐    ┌────┴────┐    ┌────┴────┐    ┌────┴────┐
    │   z1    │    │   z2    │    │   z3    │    │   z4    │
    │ AS65001 │    │ AS65001 │    │ AS65003 │    │ AS65004 │
    │ .0.1/24 │    │ .0.2/24 │    │ .0.3/24 │    │ .0.4/24 │
    │ 60::1/64│    │ 60::2/64│    │ 60::3/64│    │ 60::4/64│
    └─────────┘    └─────────┘    └─────────┘    └─────────┘
     VRPs,          iBGP,          eBGP,          eBGP,
     originates     accepts        nothing        accepts;
                    (no VRPs)                     z1 sends nothing
  ```

  z1's static VRPs:

  ```
  prefix            VRP on z1    state
  10.1.0.0/24       AS 65001     valid
  10.2.0.0/24       AS 65999     invalid
  10.3.0.0/24       none         not-found
  2001:db8:1::/48   AS 65001     valid
  2001:db8:2::/48   AS 65999     invalid
  2001:db8:3::/48   none         not-found
  ```

  Config files:
  - z1.yaml: AS 65001, the six prefixes and the VRPs above;
    `send-state-community` toward z2 and z3.
  - z2.yaml: AS 65001, no `rpki`; `accept-state-community` from z1.
  - z3.yaml: AS 65003, no setting.
  - z4.yaml: AS 65004, `accept-state-community` from z1.

  Scenario: Setup topology and establish the sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.0.3/24" on bridge "br0"
    And I create namespace "z4" with IP "192.168.0.4/24" on bridge "br0"
    And I add address "2001:db8:60::1/64" to interface "vz1ns" in namespace "z1"
    And I add address "2001:db8:60::2/64" to interface "vz2ns" in namespace "z2"
    And I add address "2001:db8:60::3/64" to interface "vz3ns" in namespace "z3"
    And I add address "2001:db8:60::4/64" to interface "vz4ns" in namespace "z4"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I start zebra-rs in namespace "z4"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    And I apply config "z4.yaml" to namespace "z4"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::2" should eventually be "Established"
    And BGP session in "z1" to "192.168.0.3" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::3" should eventually be "Established"
    And BGP session in "z1" to "192.168.0.4" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::4" should eventually be "Established"

  # z2 has no VRPs: each state is the one z1 sent.
  Scenario: An iBGP neighbor that accepts takes the state z1 sends
    Given the test topology exists
    Then show command "show bgp ipv4 10.1.0.0/24" in namespace "z2" should eventually contain "RPKI validation state: valid"
    And show command "show bgp ipv4 10.1.0.0/24" in namespace "z2" should contain "Extended community: rpki-state:valid"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z2" should eventually contain "RPKI validation state: invalid"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z2" should contain "Extended community: rpki-state:invalid"
    And show command "show bgp ipv4 10.3.0.0/24" in namespace "z2" should eventually contain "RPKI validation state: not-found"
    And show command "show bgp ipv4 10.3.0.0/24" in namespace "z2" should contain "Extended community: rpki-state:not-found"
    And show command "show bgp ipv6 2001:db8:1::/48" in namespace "z2" should eventually contain "RPKI validation state: valid"
    And show command "show bgp ipv6 2001:db8:1::/48" in namespace "z2" should contain "Extended community: rpki-state:valid"
    And show command "show bgp ipv6 2001:db8:2::/48" in namespace "z2" should eventually contain "RPKI validation state: invalid"
    And show command "show bgp ipv6 2001:db8:3::/48" in namespace "z2" should eventually contain "RPKI validation state: not-found"
    And show command "show bgp neighbor 192.168.0.1" in namespace "z2" should contain "RPKI state community: accepted"
    And show command "show bgp neighbor 192.168.0.2" in namespace "z1" should contain "RPKI state community: sent"

  # Each negative step follows a positive one on the same neighbor: the
  # route is there, without the community. Both are turned around in
  # the scenarios below.
  Scenario: Without a setting the community does not cross the AS boundary
    Given the test topology exists
    Then show command "show bgp ipv4 10.2.0.0/24" in namespace "z3" should eventually contain "AS path: 65001"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z3" should not contain "rpki-state"
    And show command "show bgp ipv6 2001:db8:2::/48" in namespace "z3" should eventually contain "AS path: 65001"
    And show command "show bgp ipv6 2001:db8:2::/48" in namespace "z3" should not contain "rpki-state"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z4" should eventually contain "AS path: 65001"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z4" should not contain "rpki-state"
    And show command "show bgp ipv6 2001:db8:2::/48" in namespace "z4" should eventually contain "AS path: 65001"
    And show command "show bgp ipv6 2001:db8:2::/48" in namespace "z4" should not contain "rpki-state"

  Scenario: A change of z1's VRPs reaches z2 in the community
    Given the test topology exists
    When I apply command "set rpki static 10.3.0.0/24 origin-as 65001" in namespace "z1"
    And I apply command "set rpki static 2001:db8:3::/48 origin-as 65999" in namespace "z1"
    Then show command "show bgp ipv4 10.3.0.0/24" in namespace "z2" should eventually contain "RPKI validation state: valid"
    And show command "show bgp ipv4 10.3.0.0/24" in namespace "z2" should contain "Extended community: rpki-state:valid"
    And show command "show bgp ipv6 2001:db8:3::/48" in namespace "z2" should eventually contain "RPKI validation state: invalid"

  # z3 takes the community from z1 now: z1 has been sending it all along.
  # The change asks z1 for the routes again; the session stays up.
  Scenario: An eBGP neighbor that starts to accept keeps the community
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.0.1 rpki accept-state-community" in namespace "z3"
    And I apply command "set router bgp neighbor 2001:db8:60::1 rpki accept-state-community" in namespace "z3"
    Then show command "show bgp ipv4 10.2.0.0/24" in namespace "z3" should eventually contain "Extended community: rpki-state:invalid"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z3" should contain "RPKI validation state: invalid"
    And show command "show bgp ipv6 2001:db8:2::/48" in namespace "z3" should eventually contain "Extended community: rpki-state:invalid"
    And BGP session in "z1" to "192.168.0.3" should eventually be "Established"

  # z4 has accepted all along: it gets the community once z1 sends it.
  Scenario: Sending to an eBGP neighbor is a setting
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.0.4 rpki send-state-community" in namespace "z1"
    And I apply command "set router bgp neighbor 2001:db8:60::4 rpki send-state-community" in namespace "z1"
    Then show command "show bgp ipv4 10.2.0.0/24" in namespace "z4" should eventually contain "Extended community: rpki-state:invalid"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z4" should contain "RPKI validation state: invalid"
    And show command "show bgp ipv6 2001:db8:1::/48" in namespace "z4" should eventually contain "Extended community: rpki-state:valid"

  # z1 sends the routes to z2 again without the community: z2, with no
  # VRPs, has no state for them any more.
  Scenario: When z1 stops sending, z2 has no state from it
    Given the test topology exists
    When I apply command "delete router bgp neighbor 192.168.0.2 rpki send-state-community" in namespace "z1"
    And I apply command "delete router bgp neighbor 2001:db8:60::2 rpki send-state-community" in namespace "z1"
    Then show command "show bgp ipv4 10.2.0.0/24" in namespace "z2" should eventually contain "RPKI validation state: not-found"
    And show command "show bgp ipv4 10.2.0.0/24" in namespace "z2" should not contain "rpki-state"
    And show command "show bgp ipv6 2001:db8:2::/48" in namespace "z2" should eventually contain "RPKI validation state: not-found"
    And BGP session in "z1" to "192.168.0.2" should eventually be "Established"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I stop zebra-rs in namespace "z4"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete namespace "z4"
    And I delete bridge "br0"
    Then the test environment should be clean

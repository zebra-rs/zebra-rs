@serial
@bgp_rpki_vrf
Feature: BGP prefix origin validation in a VRF (RFC 6811)
  As an operator of an L3VPN PE
  I want the routes a CE sends in a VRF to carry their RPKI origin
  validation state, a policy on the CE's session to be able to match on
  it, and a change of the VRPs to be followed in every VRF
  So that a customer's routes are checked against the same ROAs as
  everyone else's, whichever table they are learned in.

  Whether an AS may originate a prefix does not depend on the VRF a
  route is learned in. `rpki` is configured once, for the daemon; there
  is nothing to configure under `router bgp vrf`, and every VRF reads
  the same VRPs. A route is validated where a neighbor sends it: the
  routes of a VRF's own neighbors are, the routes it imports from the
  VPN tables are not.

  As in the default instance, nothing acts on the state but a policy
  (RFC 8481), and a change of the VRPs is followed from the routes the
  PE holds, with no Route Refresh to the CE (RFC 9324). When a route of
  a VRF comes in or goes out that way, the VRF's table and the VPN route
  the PE exports for it follow.

  Test Topology (one CE in each of two VRFs of pe1; on each link an IPv4
  session for IPv4 unicast and an IPv6 session for IPv6 unicast):
  ```
     ┌─────────┐        ┌───────────────────┐        ┌─────────┐
     │   ce1   │────────│ red    pe1   blue │────────│   ce2   │
     │ AS65001 │        │      AS65000      │        │ AS65002 │
     └─────────┘        └───────────────────┘        └─────────┘
      192.168.1.2      .1.1               .2.1      192.168.2.2
      2001:db8:61::2   61::1             62::1      2001:db8:62::2
      originates       `rpki static`, DROP-INVALID  originates
                       on red's neighbor only
  ```

  The CEs originate, pe1's static VRPs say:

  ```
  VRF   prefix             VRP on pe1                   state
  red   10.1.1.0/24        10.1.1.0/24 AS 65001         valid
  red   10.1.2.0/24        10.1.2.0/24 AS 65009         invalid
  red   10.1.3.0/24        none                         not-found
  red   2001:db8:11::/48   2001:db8:11::/48 AS 65001    valid
  red   2001:db8:12::/48   2001:db8:12::/48 AS 65009    invalid
  red   2001:db8:13::/48   none                         not-found
  blue  10.2.1.0/24        10.2.1.0/24 AS 65002         valid
  blue  10.2.2.0/24        10.2.2.0/24 AS 65009         invalid
  blue  10.2.3.0/24        none                         not-found
  blue  2001:db8:21::/48   2001:db8:21::/48 AS 65002    valid
  blue  2001:db8:22::/48   2001:db8:22::/48 AS 65009    invalid
  blue  2001:db8:23::/48   none                         not-found
  ```

  Config files:
  - ce1.yaml: AS 65001, originates red's six prefixes.
  - ce2.yaml: AS 65002, originates blue's six prefixes.
  - pe1.yaml: AS 65000, VRFs red (RD 65000:1) and blue (RD 65000:2), the
    VRPs above, and DROP-INVALID as the inbound policy of both sessions
    to ce1. The sessions to ce2 have no policy.

  # A session inside a VRF is read from the CE's end.
  Scenario: Setup topology and establish the sessions
    Given a clean test environment
    When I create namespace "ce1"
    And I create namespace "pe1"
    And I create namespace "ce2"
    And I connect namespace "ce1" interface "pe1" to namespace "pe1" interface "ce1"
    And I connect namespace "pe1" interface "ce2" to namespace "ce2" interface "pe1"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "ce2"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "ce2.yaml" to namespace "ce2"
    Then BGP session in "ce1" to "192.168.1.1" should eventually be "Established"
    And BGP session in "ce1" to "2001:db8:61::1" should eventually be "Established"
    And BGP session in "ce2" to "192.168.2.1" should eventually be "Established"
    And BGP session in "ce2" to "2001:db8:62::1" should eventually be "Established"

  # blue has no policy: all of ce2's routes are in its table, each row
  # starting with the route's code. `I *>` is invalid, valid, best.
  Scenario: Every route received in a VRF is given its validation state
    Given the test topology exists
    Then show command "show bgp vrf blue" in namespace "pe1" should eventually contain "V *>  10.2.1.0/24"
    And show command "show bgp vrf blue" in namespace "pe1" should eventually contain "I *>  10.2.2.0/24"
    And show command "show bgp vrf blue" in namespace "pe1" should eventually contain "N *>  10.2.3.0/24"
    And show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually contain "V *>  2001:db8:21::/48"
    And show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually contain "I *>  2001:db8:22::/48"
    And show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually contain "N *>  2001:db8:23::/48"
    And show command "show bgp vrf blue ipv4 10.2.2.0/24" in namespace "pe1" should contain "RPKI validation state: invalid"
    And show command "show bgp vrf blue ipv6 2001:db8:21::/48" in namespace "pe1" should contain "RPKI validation state: valid"
    And show command "show bgp vrf red" in namespace "pe1" should eventually contain "V *>  10.1.1.0/24"
    And show command "show bgp vrf red" in namespace "pe1" should eventually contain "N *>  10.1.3.0/24"
    And show command "show bgp vrf red ipv6" in namespace "pe1" should eventually contain "V *>  2001:db8:11::/48"
    And show command "show bgp vrf red ipv6" in namespace "pe1" should eventually contain "N *>  2001:db8:13::/48"

  # RFC 8481 section 5: no policy, no effect. blue's invalid routes are
  # in the VRF's kernel table and exported to the VPN tables like the
  # others.
  Scenario: Without a policy an invalid route of a VRF is used like any other
    Given the test topology exists
    Then command "ip route show vrf blue" in namespace "pe1" should eventually contain "10.2.2.0/24"
    And command "ip -6 route show vrf blue" in namespace "pe1" should eventually contain "2001:db8:22::/48"
    And show command "show bgp vpnv4" in namespace "pe1" should eventually contain "10.2.2.0/24"
    And show command "show bgp vpnv6" in namespace "pe1" should eventually contain "2001:db8:22::/48"

  # red's neighbor has the policy: what ce1 sends that is invalid is in
  # no table of red's and is not exported. The valid and the not-found
  # routes, first in each list, are.
  Scenario: match rpki invalid on a VRF neighbor drops its invalid routes
    Given the test topology exists
    Then command "ip route show vrf red" in namespace "pe1" should eventually contain "10.1.1.0/24"
    And command "ip route show vrf red" in namespace "pe1" should eventually contain "10.1.3.0/24"
    And command "ip -6 route show vrf red" in namespace "pe1" should eventually contain "2001:db8:13::/48"
    And show command "show bgp vpnv4" in namespace "pe1" should eventually contain "10.1.3.0/24"
    And show command "show bgp vpnv6" in namespace "pe1" should eventually contain "2001:db8:13::/48"
    And show command "show bgp vrf red" in namespace "pe1" should not contain "10.1.2.0/24"
    And show command "show bgp vrf red ipv6" in namespace "pe1" should not contain "2001:db8:12::/48"
    And command "ip route show vrf red" in namespace "pe1" should not contain "10.1.2.0/24"
    And command "ip -6 route show vrf red" in namespace "pe1" should not contain "2001:db8:12::/48"
    And show command "show bgp vpnv4" in namespace "pe1" should not contain "10.1.2.0/24"
    And show command "show bgp vpnv6" in namespace "pe1" should not contain "2001:db8:12::/48"

  # `show bgp vrf <name> rpki <state> [ipv4|ipv6]` reads the VRF's own
  # routes. A VRF with no BGP is told so.
  Scenario: The routes of a VRF in one state are listed by `show bgp vrf rpki`
    Given the test topology exists
    Then show command "show bgp vrf blue rpki invalid" in namespace "pe1" should contain "10.2.2.0/24"
    And show command "show bgp vrf blue rpki invalid" in namespace "pe1" should not contain "10.2.1.0/24"
    And show command "show bgp vrf blue rpki invalid" in namespace "pe1" should not contain "10.2.3.0/24"
    And show command "show bgp vrf blue rpki valid ipv4" in namespace "pe1" should contain "10.2.1.0/24"
    And show command "show bgp vrf blue rpki valid ipv4" in namespace "pe1" should not contain "10.2.2.0/24"
    And show command "show bgp vrf blue rpki not-found ipv6" in namespace "pe1" should contain "2001:db8:23::/48"
    And show command "show bgp vrf blue rpki not-found ipv6" in namespace "pe1" should not contain "2001:db8:21::/48"
    And show command "show bgp vrf blue rpki invalid ipv6" in namespace "pe1" should contain "2001:db8:22::/48"
    # red's routes are red's, and its invalid ones were kept out.
    And show command "show bgp vrf red rpki valid" in namespace "pe1" should contain "10.1.1.0/24"
    And show command "show bgp vrf red rpki valid" in namespace "pe1" should not contain "10.2.1.0/24"
    And show command "show bgp vrf red rpki invalid" in namespace "pe1" should not contain "10.1.2.0/24"
    # The default instance has no route of its own.
    And show command "show bgp rpki valid" in namespace "pe1" should not contain "10.1.1.0/24"
    And show command "show bgp vrf green rpki invalid" in namespace "pe1" should contain "BGP VRF green is not running"

  # The VRPs that made red's two routes invalid go: both are not-found
  # now and the policy lets them in — from what pe1 holds, with no Route
  # Refresh to ce1. They are installed in red's table and exported.
  # blue's VRPs were not touched.
  Scenario: Removing a VRP brings a VRF's route back without a Route Refresh
    Given the test topology exists
    When I apply command "delete rpki static 10.1.2.0/24" in namespace "pe1"
    And I apply command "delete rpki static 2001:db8:12::/48" in namespace "pe1"
    Then show command "show bgp vrf red" in namespace "pe1" should eventually contain "N *>  10.1.2.0/24"
    And show command "show bgp vrf red ipv6" in namespace "pe1" should eventually contain "N *>  2001:db8:12::/48"
    And command "ip route show vrf red" in namespace "pe1" should eventually contain "10.1.2.0/24"
    And command "ip -6 route show vrf red" in namespace "pe1" should eventually contain "2001:db8:12::/48"
    And show command "show bgp vpnv4" in namespace "pe1" should eventually contain "10.1.2.0/24"
    And show command "show bgp vpnv6" in namespace "pe1" should eventually contain "2001:db8:12::/48"
    And show command "show bgp vrf blue" in namespace "pe1" should contain "I *>  10.2.2.0/24"
    And show command "show bgp vrf blue ipv6" in namespace "pe1" should contain "I *>  2001:db8:22::/48"
    And show command "show bgp neighbor 192.168.1.1" in namespace "ce1" should contain "Route Refresh:               0             0"
    And show command "show bgp neighbor 2001:db8:61::1" in namespace "ce1" should contain "Route Refresh:               0             0"

  Scenario: Adding a VRP for another AS takes the VRF's route out again
    Given the test topology exists
    When I apply command "set rpki static 10.1.2.0/24 origin-as 65009" in namespace "pe1"
    And I apply command "set rpki static 2001:db8:12::/48 origin-as 65009" in namespace "pe1"
    Then show command "show bgp vrf red" in namespace "pe1" should eventually not contain "10.1.2.0/24"
    And show command "show bgp vrf red ipv6" in namespace "pe1" should eventually not contain "2001:db8:12::/48"
    And command "ip route show vrf red" in namespace "pe1" should eventually not contain "10.1.2.0/24"
    And command "ip -6 route show vrf red" in namespace "pe1" should eventually not contain "2001:db8:12::/48"
    And show command "show bgp vpnv4" in namespace "pe1" should eventually not contain "10.1.2.0/24"
    And show command "show bgp vpnv6" in namespace "pe1" should eventually not contain "2001:db8:12::/48"
    # The other routes of red, and blue, stay.
    And show command "show bgp vrf red" in namespace "pe1" should contain "V *>  10.1.1.0/24"
    And show command "show bgp vrf blue" in namespace "pe1" should contain "I *>  10.2.2.0/24"
    And show command "show bgp vpnv4" in namespace "pe1" should contain "10.2.2.0/24"

  # A second VRP for each invalid prefix, naming the CE's AS: one VRP
  # that matches is enough. red's route comes in as valid; blue's, which
  # no policy looks at, has its state changed where it is.
  Scenario: A VRP that authorizes the origin makes the route valid in each VRF
    Given the test topology exists
    When I apply command "set rpki static 10.1.2.0/24 origin-as 65001" in namespace "pe1"
    And I apply command "set rpki static 10.2.2.0/24 origin-as 65002" in namespace "pe1"
    And I apply command "set rpki static 2001:db8:22::/48 origin-as 65002" in namespace "pe1"
    Then show command "show bgp vrf red" in namespace "pe1" should eventually contain "V *>  10.1.2.0/24"
    And show command "show bgp vrf blue" in namespace "pe1" should eventually contain "V *>  10.2.2.0/24"
    And show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually contain "V *>  2001:db8:22::/48"
    And command "ip route show vrf red" in namespace "pe1" should eventually contain "10.1.2.0/24"
    And show command "show bgp vpnv4" in namespace "pe1" should eventually contain "10.1.2.0/24"
    # 2001:db8:12::/48 still has only the VRP for the other AS.
    And show command "show bgp vrf red ipv6" in namespace "pe1" should not contain "2001:db8:12::/48"
    And show command "show bgp neighbor 192.168.1.1" in namespace "ce1" should contain "Route Refresh:               0             0"
    And show command "show bgp neighbor 2001:db8:61::1" in namespace "ce1" should contain "Route Refresh:               0             0"
    And show command "show bgp neighbor 192.168.2.1" in namespace "ce2" should contain "Route Refresh:               0             0"

  # With no VRP left `rpki` is not in use: every route is not-found in
  # every VRF, the policy that drops invalid routes drops none, and the
  # tables are what they are on a router that never had it.
  Scenario: Without rpki every route of a VRF is not-found
    Given the test topology exists
    When I apply command "delete rpki" in namespace "pe1"
    Then show command "show bgp vrf red ipv6" in namespace "pe1" should eventually contain "2001:db8:12::/48"
    And command "ip -6 route show vrf red" in namespace "pe1" should eventually contain "2001:db8:12::/48"
    And show command "show bgp vrf blue" in namespace "pe1" should eventually not contain "V *>"
    And show command "show bgp vrf red" in namespace "pe1" should eventually not contain "V *>"
    And show command "show bgp vrf blue ipv4 10.2.2.0/24" in namespace "pe1" should not contain "RPKI validation state"
    And show command "show bgp vrf blue rpki not-found" in namespace "pe1" should contain "10.2.1.0/24"
    And show command "show bgp vrf blue rpki not-found" in namespace "pe1" should contain "10.2.2.0/24"
    And show command "show bgp vrf red rpki not-found" in namespace "pe1" should contain "10.1.2.0/24"
    And show command "show bgp vrf red rpki valid" in namespace "pe1" should not contain "10.1.1.0/24"
    And show command "show bgp neighbor 192.168.1.1" in namespace "ce1" should contain "Route Refresh:               0             0"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "ce2"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    And I delete namespace "ce2"
    Then the test environment should be clean

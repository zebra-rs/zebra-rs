@serial
@bgp_loopback_igp_move
Feature: A BGP route to its own next hop moves with the IGP
  As a network operator
  I want the loopback a peer announces over a session between the
  loopbacks to leave by the path the IGP has for it
  So that it, and every route through it, does not stay on a detour once
  the IGP is back on the short path.

  r1 has the loopback of r3 twice: by IS-IS, and by eBGP with that same
  loopback as next hop. BGP is preferred (distance 20), so it is also the
  route the next hop resolves through. The BGP route is installed with
  the attached next hop its own next hop resolved to, and the RIB used to
  answer from that route itself afterwards: when IS-IS moved, the answer
  stayed the same, BGP was not told, and the route kept the old egress.

  The RIB now also tells BGP the egress of the IS-IS route under the BGP
  one, and attaches the BGP route to the loopback to that.

  Test Topology:
  ```
              to-r2      to-r1        to-r3      to-r2
       ┌─────────────────────┐ r2 ┌─────────────────────┐
       │   10.0.12.0/30      └────┘      10.0.23.0/30   │
     ┌─┴──┐  metric 10                                ┌─┴──┐
     │ r1 │ AS 65001                         AS 65003 │ r3 ├── lan0
     └─┬──┘  metric 100                               └─┬──┘   10.99.3.1/24
       │   10.0.14.0/30      ┌────┐      10.0.34.0/30   │      2001:db8:99::1/64
       └─────────────────────┘ r4 └─────────────────────┘
              to-r4      to-r1        to-r3      to-r4

     lo: 192.168.3.N/32, 2001:db8:3::N/128        IPv6 links: 2001:db8:<xy>::/64
  ```

  - IS-IS (level 2, point-to-point) on every link and loopback, both
    families. `lan0` of r3 is not in it.
  - eBGP between the loopbacks of r1 and r3, one session for each family.
    r3 announces its loopbacks and the subnets of `lan0`.
  - r2 and r4 run no BGP.

  Config files: r1.yaml (the router under test), r2.yaml, r3.yaml, r4.yaml.

  Scenario: Setup topology and establish eBGP between the loopbacks
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r3"
    And I create namespace "r4"
    And I connect namespace "r1" interface "to-r2" to namespace "r2" interface "to-r1"
    And I connect namespace "r2" interface "to-r3" to namespace "r3" interface "to-r2"
    And I connect namespace "r1" interface "to-r4" to namespace "r4" interface "to-r1"
    And I connect namespace "r4" interface "to-r3" to namespace "r3" interface "to-r4"
    And I execute "ip link add lan0 type dummy" in namespace "r3"
    And I execute "ip link set lan0 up" in namespace "r3"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I start zebra-rs in namespace "r3"
    And I start zebra-rs in namespace "r4"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r3.yaml" to namespace "r3"
    And I apply config "r4.yaml" to namespace "r4"
    Then BGP session in "r1" to "192.168.3.3" should eventually be "Established"
    And BGP session in "r1" to "2001:db8:3::3" should eventually be "Established"

  Scenario: The loopback of the peer is a BGP route on the short path
    Given the test topology exists
    Then show command "show ip route" in namespace "r1" should eventually contain "via 192.168.3.3 (recursive)"
    And kernel route "192.168.3.3" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2 proto bgp"
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2 proto bgp"
    And kernel route "2001:db8:3::3" in namespace "r1" should eventually contain "dev to-r2 proto bgp"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r2 proto bgp"
    And ping from "r1" to "192.168.3.3" should eventually succeed
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:3::3" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed

  Scenario: The routes follow the IGP to another path
    Given the test topology exists
    # The link to r2 stays up; IS-IS just prefers the way through r4 now.
    When I apply command "set router isis interface to-r2 metric 500" in namespace "r1"
    Then kernel route "192.168.3.3" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4 proto bgp"
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4 proto bgp"
    And kernel route "2001:db8:3::3" in namespace "r1" should eventually contain "dev to-r4 proto bgp"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r4 proto bgp"
    And ping from "r1" to "192.168.3.3" should eventually succeed
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:3::3" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed

  Scenario: The routes follow the IGP back
    Given the test topology exists
    When I apply command "set router isis interface to-r2 metric 10" in namespace "r1"
    Then kernel route "192.168.3.3" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2 proto bgp"
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2 proto bgp"
    And kernel route "2001:db8:3::3" in namespace "r1" should eventually contain "dev to-r2 proto bgp"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r2 proto bgp"
    And ping from "r1" to "192.168.3.3" should eventually succeed
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:3::3" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed
    And BGP session in "r1" to "192.168.3.3" should be "Established"

  Scenario: The routes move when the short path goes down
    Given the test topology exists
    When I make namespace "r1" interface "to-r2" down
    Then kernel route "192.168.3.3" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4 proto bgp"
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4 proto bgp"
    And kernel route "2001:db8:3::3" in namespace "r1" should eventually contain "dev to-r4 proto bgp"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r4 proto bgp"
    And ping from "r1" to "192.168.3.3" should eventually succeed
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:3::3" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed

  # The session stays up through the outage, so BGP sends nothing on its
  # own account.
  Scenario: The routes move back when the short path is up again
    Given the test topology exists
    When I make namespace "r1" interface "to-r2" up
    Then kernel route "192.168.3.3" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2 proto bgp"
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2 proto bgp"
    And kernel route "2001:db8:3::3" in namespace "r1" should eventually contain "dev to-r2 proto bgp"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r2 proto bgp"
    And ping from "r1" to "192.168.3.3" should eventually succeed
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:3::3" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed
    And BGP session in "r1" to "192.168.3.3" should be "Established"

  Scenario: The BGP route does not hold itself up without the IGP route
    Given the test topology exists
    When I apply command "delete router isis interface lo" in namespace "r3"
    Then kernel route "192.168.3.3" in namespace "r1" should eventually be gone
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually be gone
    And kernel route "2001:db8:3::3" in namespace "r1" should eventually be gone
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually be gone

  Scenario: The BGP route comes back with the IGP route
    Given the test topology exists
    When I apply command "set router isis interface lo ipv4 enabled true" in namespace "r3"
    And I apply command "set router isis interface lo ipv6 enabled true" in namespace "r3"
    Then BGP session in "r1" to "192.168.3.3" should eventually be "Established"
    And BGP session in "r1" to "2001:db8:3::3" should eventually be "Established"
    And kernel route "192.168.3.3" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2 proto bgp"
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2 proto bgp"
    And kernel route "2001:db8:3::3" in namespace "r1" should eventually contain "dev to-r2 proto bgp"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r2 proto bgp"
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r3"
    And I stop zebra-rs in namespace "r4"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r3"
    And I delete namespace "r4"
    Then the test environment should be clean

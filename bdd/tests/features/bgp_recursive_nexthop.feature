@serial
@bgp_recursive_nexthop
Feature: A BGP route whose next hop is more than one hop away
  As a network operator
  I want an iBGP route between loopbacks installed with the neighbour
  that reaches its next hop
  So that it forwards whatever the neighbour is, and however far away
  the next hop.

  The next hop of a BGP path is the address the peer gave, which for iBGP
  between loopbacks is on no link of this router. Installed as it is, with
  only the interface it resolves to, the kernel asks for it on that link:
  `10.99.3.0/24 via 192.168.3.3 dev to-r2 onlink`. A Linux neighbour that
  owns the address answers, so one hop away it worked; past the first hop
  nobody answers, and a neighbour that answers only for the addresses of
  the link (VPP, most routers) does not either.

  The RIB installs the route with the attached next hop the BGP next hop
  resolves to, `10.99.3.0/24 via 10.0.12.2 dev to-r2`, and when the IGP
  moves to another path the route moves with it.

  Test Topology:
  ```
              to-r2      to-r1        to-r3      to-r2
       ┌─────────────────────┐ r2 ┌─────────────────────┐
       │   10.0.12.0/30      └────┘      10.0.23.0/30   │
     ┌─┴──┐  metric 10                                ┌─┴──┐
     │ r1 │                                           │ r3 ├── lan0
     └─┬──┘  metric 100                               └─┬──┘   10.99.3.1/24
       │   10.0.14.0/30      ┌────┐      10.0.34.0/30   │      2001:db8:99::1/64
       └─────────────────────┘ r4 └─────────────────────┘
              to-r4      to-r1        to-r3      to-r4

     lo: 192.168.3.N/32, 2001:db8:3::N/128        IPv6 links: 2001:db8:<xy>::/64
  ```

  - IS-IS (level 2, point-to-point) on every link, both families, and on
    the loopbacks. `lan0` of r3 is not in it.
  - iBGP, AS 65000, between the loopbacks of r1 and r3: one session for
    each family. r3 announces the two subnets of `lan0`.
  - r2 and r4 run no BGP. Their static routes to the subnets of `lan0`
    stand in for what a transit router knows.

  Config files: r1.yaml (the router under test), r2.yaml, r3.yaml, r4.yaml.

  Scenario: Setup topology and establish iBGP between the loopbacks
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
    And BGP route in "r1" should eventually have "10.99.3.0/24"

  Scenario: The route is installed with the attached next hop
    Given the test topology exists
    # IS-IS reaches the loopback of r3 through r2.
    Then kernel route "192.168.3.3" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2"
    # The BGP route goes the same way, and names r2, not the loopback of r3.
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2"
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually not contain "192.168.3.3"
    # IPv6: the attached next hop is the link-local address of r2.
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "via fe80::"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r2"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually not contain "2001:db8:3::3"

  Scenario: show names the BGP next hop and what it resolved to
    Given the test topology exists
    Then show command "show ip route" in namespace "r1" should eventually contain "via 192.168.3.3 (recursive)"
    And show command "show ip route" in namespace "r1" should eventually contain "via 10.0.12.2, to-r2"
    And show command "show ipv6 route" in namespace "r1" should eventually contain "via 2001:db8:3::3 (recursive)"
    # BGP itself still has the next hop the peer gave.
    And show command "show bgp" in namespace "r1" should eventually contain "192.168.3.3"

  Scenario: Packets reach the destination two hops away
    Given the test topology exists
    Then ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed

  Scenario: The route follows the IGP to another path
    Given the test topology exists
    # The link to r2 stays up; IS-IS just prefers the way through r4 now.
    When I apply command "set router isis interface to-r2 metric 500" in namespace "r1"
    Then kernel route "192.168.3.3" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4"
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r4"
    And show command "show ip route" in namespace "r1" should eventually contain "via 10.0.14.2, to-r4"
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed

  Scenario: The route follows the IGP back
    Given the test topology exists
    When I apply command "set router isis interface to-r2 metric 10" in namespace "r1"
    Then kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r2"
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed

  Scenario: The route moves when the link of the attached next hop goes down
    Given the test topology exists
    When I make namespace "r1" interface "to-r2" down
    Then kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r4"
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed

  Scenario: The route moves back when the link is up again
    Given the test topology exists
    When I make namespace "r1" interface "to-r2" up
    Then kernel route "10.99.3.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2"
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually contain "dev to-r2"
    And ping from "r1" to "10.99.3.1" should eventually succeed
    And ping from "r1" to "2001:db8:99::1" should eventually succeed

  Scenario: The route is withdrawn when the next hop leaves the IGP
    Given the test topology exists
    # r3 stops announcing its loopback: the links are up, nothing resolves
    # the BGP next hop.
    When I apply command "delete router isis interface lo" in namespace "r3"
    Then kernel route "192.168.3.3" in namespace "r1" should eventually be gone
    And kernel route "10.99.3.0/24" in namespace "r1" should eventually be gone
    And kernel route "2001:db8:99::/64" in namespace "r1" should eventually be gone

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

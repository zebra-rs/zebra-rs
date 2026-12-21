@rib_resolve_preferred_route
Feature: A gateway resolves through the route the RIB prefers
  As an operator
  I want a BGP gateway on a link to be reached on that link once the
  link is back, while a route that covered its subnet in the outage
  is still there
  So that the routes on it do not leave by a link the gateway is not on.

  Test Topology:
  ```
   z2 (AS 65000) ──── e1 ──── z1 (AS 65011) ──── e2 ──── z3
   z1 10.1.1.1/30     10.1.1.2/30   10.1.2.2/30   z1 10.1.2.1/30
   lo 10.0.0.101/32
  ```

  z2 announces 10.0.0.101/32 to z1 over eBGP on e1, with next hop
  10.1.1.1: a gateway the RIB resolves itself, into a kernel nexthop
  object on the link it resolves to. z3 runs no daemon: it is a router
  on e2, and the address of z1's static route while e1 is down.

  The resolver used to take the first usable route at the prefix in the
  order the routes came in, not the order the RIB prefers them in.
  After a link flap the connected route of the link comes back behind
  the route that covered its subnet while the link was down: here a
  static route through z3, in an OSPF network the route OSPF learned
  through the other spine. The RIB installs the connected route, and
  NHT says the gateway is on e1, but the gateway resolved through the
  other route, onto e2. Nothing answers for 10.1.1.1 there, and every
  route on it was lost for as long as that route was there: for good
  with the static route, until OSPF moved its route back (a few
  seconds) in an OSPF network.

  The static route makes that window last, so that it can be seen.
  Each case is in its own scenario with the restore in another, so
  that a failing case does not leave the static route to the next.

  Config files:
  - z1.yaml: e1, e2, eBGP to 10.1.1.1.
  - z2.yaml: lo 10.0.0.101/32, eBGP to 10.1.1.2, `network
    10.0.0.101/32`.

  Scenario: Setup topology, z1 reaches z2's loopback on e1
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I create namespace "z3"
    And I connect namespace "z1" interface "e1" to namespace "z2" interface "z1"
    And I connect namespace "z1" interface "e2" to namespace "z3" interface "z1"
    And I execute "ip addr add 10.1.2.1/30 dev z1" in namespace "z3"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "10.1.1.1" should eventually be "Established"
    And kernel route "10.0.0.101" in namespace "z1" should eventually contain "nhid"
    And command "ip route get 10.0.0.101" in namespace "z1" should eventually contain "via 10.1.1.1 dev e1"
    And ping from "z1" to "10.0.0.101" should eventually succeed

  # The session resets with e1 (fast-external-failover), and the route
  # is installed afresh once e1 is back.
  Scenario: A route installed after the flap resolves its gateway on e1
    Given the test topology exists
    When I execute "ip link set e1 down" in namespace "z1"
    Then BGP session in "z1" to "10.1.1.1" should eventually not be "Established"
    When I apply command "set router static ipv4 route 10.1.1.0/30 nexthop 10.1.2.1" in namespace "z1"
    Then show command "show ip route 10.1.1.0/30" in namespace "z1" should eventually contain "10.1.2.1"
    When I execute "ip link set e1 up" in namespace "z1"
    Then BGP session in "z1" to "10.1.1.1" should eventually be "Established"
    And kernel route "10.0.0.101" in namespace "z1" should eventually contain "nhid"
    And command "ip route get 10.0.0.101" in namespace "z1" should eventually contain "via 10.1.1.1 dev e1"
    And ping from "z1" to "10.0.0.101" should eventually succeed
    # The static route is still there, behind the connected one.
    And show command "show ip route 10.1.1.0/30" in namespace "z1" should contain "10.1.2.1"

  Scenario: The static route goes
    Given the test topology exists
    When I apply command "delete router static ipv4 route 10.1.1.0/30" in namespace "z1"
    Then show command "show ip route 10.1.1.0/30" in namespace "z1" should eventually not contain "10.1.2.1"
    And command "ip route get 10.0.0.101" in namespace "z1" should eventually contain "via 10.1.1.1 dev e1"

  # With fast-external-failover off the session stays up across the
  # flap. In the outage the route goes through z3 itself (10.1.2.1 is
  # the next hop the RIB attaches to a gateway behind a router); once
  # e1 is back its gateway has to be on e1 again.
  Scenario: An installed gateway goes back to e1 with its connected route
    Given the test topology exists
    When I apply command "set router bgp fast-external-failover false" in namespace "z1"
    And I apply command "set router bgp fast-external-failover false" in namespace "z2"
    And I execute "ip link set e1 down" in namespace "z1"
    And I apply command "set router static ipv4 route 10.1.1.0/30 nexthop 10.1.2.1" in namespace "z1"
    Then command "ip route get 10.0.0.101" in namespace "z1" should eventually contain "via 10.1.2.1 dev e2"
    When I execute "ip link set e1 up" in namespace "z1"
    Then command "ip route get 10.0.0.101" in namespace "z1" should eventually contain "via 10.1.1.1 dev e1"
    And ping from "z1" to "10.0.0.101" should eventually succeed
    And BGP session in "z1" to "10.1.1.1" should be "Established"
    And show command "show ip route 10.1.1.0/30" in namespace "z1" should contain "10.1.2.1"

  Scenario: The static route goes, and fast-external-failover comes back
    Given the test topology exists
    When I apply command "delete router static ipv4 route 10.1.1.0/30" in namespace "z1"
    And I apply command "delete router bgp fast-external-failover" in namespace "z1"
    And I apply command "delete router bgp fast-external-failover" in namespace "z2"
    Then show command "show ip route 10.1.1.0/30" in namespace "z1" should eventually not contain "10.1.2.1"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    Then the test environment should be clean

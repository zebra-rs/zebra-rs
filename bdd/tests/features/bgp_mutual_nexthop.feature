@serial
@bgp_mutual_nexthop
Feature: BGP routes that hold each other's next hops do not come and go for ever
  As a network operator
  I want a router to settle on the routes it receives, whatever their next
  hops are
  So that two of them cannot keep it busy for ever.

  The next hop of 10.11.0.0/16 is in 10.12.0.0/16, and the other way round.
  The static route 10.0.0.0/8 of r1 resolves both next hops. With both BGP
  routes installed neither next hop resolves, so both used to be withdrawn,
  both next hops resolved again, both routes came back, and so on without an
  end. One of the two is left out instead: its next hop goes by the other
  route, whose next hop it would take away. The same for IPv6.

  Test Topology:
  ```
     ┌────────────────────────── br0 ──────────────────────────┐
     │ .1                │ .2                │ .3              │ .4
  ┌──┴───┐            ┌──┴───┐           ┌───┴──┐           ┌──┴───┐
  │  r1  │ AS 65001   │  r2  │ AS 65002  │  h1  │ AS 65003  │  h2  │ AS 65004
  └──────┘            └──┬───┘           └──────┘           └──────┘
                         lan0 10.11.0.1/16, 10.12.0.1/16, 10.99.0.1/24
     192.168.66.0/24, 2001:db8:66::/64
  ```

  - r1 (the router under test): 10.0.0.0/8 through r2, 2001:db8::/32 through
    h1. Its inbound policy gives 10.11.0.0/16 and 10.12.0.0/16 of r2 their
    next hops, as r2 could itself.
  - h1 and h2 (tests/scripts/bgp_attr_inject_send.py) announce
    2001:db8:11::/48 by 2001:db8:12::9, and 2001:db8:12::/48 by
    2001:db8:11::9.

  Scenario: The first route of each family goes in
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "r1" with IP "192.168.66.1/24" on bridge "br0"
    And I create namespace "r2" with IP "192.168.66.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.66.3/24" on bridge "br0"
    And I create namespace "h2" with IP "192.168.66.4/24" on bridge "br0"
    And I execute "ip addr add 2001:db8:66::1/64 dev vr1ns nodad" in namespace "r1"
    And I execute "ip addr add 2001:db8:66::3/64 dev vh1ns nodad" in namespace "h1"
    And I execute "ip link add lan0 type dummy" in namespace "r2"
    And I execute "ip link set lan0 up" in namespace "r2"
    And I execute "ip addr add 10.11.0.1/16 dev lan0" in namespace "r2"
    And I execute "ip addr add 10.12.0.1/16 dev lan0" in namespace "r2"
    And I execute "ip addr add 10.99.0.1/24 dev lan0" in namespace "r2"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    Then BGP session in "r1" to "192.168.66.2" should eventually be "Established"
    When I spawn "timeout 600 python3 tests/scripts/bgp_attr_inject_send.py 192.168.66.1 65003 192.168.66.3 6 2001:db8:12::9 /tmp/bgp_mutual_nexthop_h1 2001:db8:11::/48" in namespace "h1"
    Then BGP session in "r1" to "192.168.66.3" should eventually be "Established"
    And kernel route "10.11.0.0/16" in namespace "r1" should eventually contain "via 192.168.66.2 dev vr1ns proto bgp"
    And kernel route "10.99.0.0/24" in namespace "r1" should eventually contain "via 192.168.66.2 dev vr1ns proto bgp"
    And kernel route "2001:db8:11::/48" in namespace "r1" should eventually contain "via 2001:db8:66::3 dev vr1ns proto bgp"

  Scenario: The second one is left out and the first one stays
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.12.0.0/16" in namespace "r2"
    And I spawn "timeout 600 python3 tests/scripts/bgp_attr_inject_send.py 192.168.66.1 65004 192.168.66.4 6 2001:db8:11::9 /tmp/bgp_mutual_nexthop_h2 2001:db8:12::/48" in namespace "h2"
    Then show command "show bgp ipv4" in namespace "r1" should eventually contain "10.12.0.0/16"
    And show command "show bgp ipv6" in namespace "r1" should eventually contain "2001:db8:12::/48"
    # A step that polls for a route passes while the route comes and goes.
    And command "python3 tests/scripts/route_churn_count.py 5 10.11.0.0/16" in namespace "r1" should not contain "CHURN"
    And command "python3 tests/scripts/route_churn_count.py 5 2001:db8:11::/48" in namespace "r1" should not contain "CHURN"
    And kernel route "10.11.0.0/16" in namespace "r1" should eventually contain "via 192.168.66.2 dev vr1ns proto bgp"
    And kernel route "2001:db8:11::/48" in namespace "r1" should eventually contain "via 2001:db8:66::3 dev vr1ns proto bgp"
    And kernel route "10.12.0.0/16" in namespace "r1" should eventually be gone
    And kernel route "2001:db8:12::/48" in namespace "r1" should eventually be gone

  # Both come in together with a new session, and are let in together. That
  # ends after a few rounds, but which one stays is not said.
  Scenario: Both at once settle too
    Given the test topology exists
    When I run "clear bgp ipv4 neighbor 192.168.66.2" in namespace "r1"
    And I wait 3 seconds
    Then BGP session in "r1" to "192.168.66.2" should eventually be "Established"
    And kernel route "10.99.0.0/24" in namespace "r1" should eventually contain "via 192.168.66.2 dev vr1ns proto bgp"
    When I wait 5 seconds
    Then command "python3 tests/scripts/route_churn_count.py 5 10.11.0.0/16" in namespace "r1" should not contain "CHURN"
    And command "python3 tests/scripts/route_churn_count.py 5 10.12.0.0/16" in namespace "r1" should not contain "CHURN"
    # The pings below pass over the static route as well.
    And command "python3 tests/scripts/installed_count.py bgp 10.11.0.0/16 10.12.0.0/16" in namespace "r1" should eventually contain "installed 1 of 2"
    And ping from "r1" to "10.11.0.1" should eventually succeed
    And ping from "r1" to "10.12.0.1" should eventually succeed
    And ping from "r1" to "10.99.0.1" should eventually succeed

  Scenario: The second one goes in once the first one is withdrawn
    Given the test topology exists
    When I apply command "delete router bgp afi-safi ipv4 network 10.11.0.0/16" in namespace "r2"
    And I apply command "delete router bgp neighbor 192.168.66.3" in namespace "r1"
    Then kernel route "10.11.0.0/16" in namespace "r1" should eventually be gone
    And kernel route "2001:db8:11::/48" in namespace "r1" should eventually be gone
    And kernel route "10.12.0.0/16" in namespace "r1" should eventually contain "via 192.168.66.2 dev vr1ns proto bgp"
    And kernel route "2001:db8:12::/48" in namespace "r1" should eventually contain "via 2001:db8:66::3 dev vr1ns proto bgp"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "h1"
    And I delete namespace "h2"
    And I delete bridge "br0"
    Then the test environment should be clean

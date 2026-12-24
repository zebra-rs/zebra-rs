@serial
@bgp_vrf_ce_own_loopback
Feature: A CE of a VRF that announces the loopback it peers from
  As a network operator
  I want a VRF to keep forwarding to a CE that announces its own loopback
  So that one more route from the CE does not take down the others.

  The next hop of what the CE announces is its loopback, and the PE has a
  shorter route to it. The CE's route to the loopback would take the place
  of that route, and the next hop would have nothing left to resolve by. It
  is left out until the PE has a route to the loopback itself.

  Test Topology:
  ```
   pe (AS 65001, VRF cust)        r (no BGP)              ce (AS 65003)
     to-r1 10.1.1.1/30 ───── to-pe1 10.1.1.2/30
     to-r2 10.1.2.1/30 ───── to-pe2 10.1.2.2/30
                               to-ce 10.1.3.2/30 ───── to-r 10.1.3.1/30
                                                       lo   10.0.0.3
                                                       lan0 10.99.0.0/24
     IPv6 the same: 2001:db8:{1,2,3}::/64, 2001:db8::3, 2001:db8:99::/48
     pe: 10.0.0.0/24 and 2001:db8::/64 through to-r1
  ```

  Scenario: Build the topology and bring up the sessions
    Given a clean test environment
    When I create namespace "pe"
    And I create namespace "r"
    And I create namespace "ce"
    And I connect namespace "pe" interface "to-r1" to namespace "r" interface "to-pe1"
    And I connect namespace "pe" interface "to-r2" to namespace "r" interface "to-pe2"
    And I connect namespace "r" interface "to-ce" to namespace "ce" interface "to-r"
    And I execute "ip link add lan0 type dummy" in namespace "ce"
    And I execute "ip link set lan0 up" in namespace "ce"
    And I start zebra-rs in namespace "pe"
    And I start zebra-rs in namespace "r"
    And I start zebra-rs in namespace "ce"
    And I apply config "pe.yaml" to namespace "pe"
    And I apply config "r.yaml" to namespace "r"
    And I apply config "ce.yaml" to namespace "ce"
    And I apply command "set router bgp vrf cust neighbor 2001:db8::3 remote-as 65003" in namespace "pe"
    And I apply command "set router bgp vrf cust neighbor 2001:db8::3 ebgp-multihop 5" in namespace "pe"
    And I apply command "set router bgp vrf cust neighbor 2001:db8::3 afi-safi ipv6 enabled true" in namespace "pe"
    Then BGP session in "ce" to "10.1.1.1" should eventually be "Established"
    And BGP session in "ce" to "2001:db8:1::1" should eventually be "Established"

  Scenario: The routes behind the CE forward, the one to its loopback is left out
    Given the test topology exists
    Then command "ip route show vrf cust 10.99.0.0/24" in namespace "pe" should eventually contain "via 10.1.1.2 dev to-r1 proto bgp"
    And command "ip -6 route show vrf cust 2001:db8:99::/48" in namespace "pe" should eventually contain "via 2001:db8:1::2 dev to-r1 proto bgp"
    When I wait 5 seconds
    Then command "ip route show vrf cust 10.99.0.0/24" in namespace "pe" should eventually contain "via 10.1.1.2 dev to-r1 proto bgp"
    And command "ip route show vrf cust" in namespace "pe" should not contain "10.0.0.3"
    And command "ip -6 route show vrf cust" in namespace "pe" should not contain "2001:db8::3"
    And command "ping -c 2 -W 1 -I cust 10.99.0.1" in namespace "pe" should eventually contain " 0% packet loss"
    And command "ping -c 2 -W 1 -I cust 2001:db8:99::1" in namespace "pe" should eventually contain " 0% packet loss"
    And command "ping -c 2 -W 1 -I cust 10.0.0.3" in namespace "pe" should eventually contain " 0% packet loss"

  Scenario: A route to the loopback itself is followed while it is there
    Given the test topology exists
    When I apply command "set router static vrf cust ipv4 route 10.0.0.3/32 nexthop 10.1.2.2" in namespace "pe"
    And I apply command "set router static vrf cust ipv6 route 2001:db8::3/128 nexthop 2001:db8:2::2" in namespace "pe"
    Then command "ip route show vrf cust 10.99.0.0/24" in namespace "pe" should eventually contain "via 10.1.2.2 dev to-r2 proto bgp"
    And command "ip -6 route show vrf cust 2001:db8:99::/48" in namespace "pe" should eventually contain "via 2001:db8:2::2 dev to-r2 proto bgp"

  Scenario: Without it they follow the shorter route again
    Given the test topology exists
    When I apply command "delete router static vrf cust ipv4 route 10.0.0.3/32 nexthop 10.1.2.2" in namespace "pe"
    And I apply command "delete router static vrf cust ipv6 route 2001:db8::3/128 nexthop 2001:db8:2::2" in namespace "pe"
    Then command "ip route show vrf cust 10.99.0.0/24" in namespace "pe" should eventually contain "via 10.1.1.2 dev to-r1 proto bgp"
    And command "ip -6 route show vrf cust 2001:db8:99::/48" in namespace "pe" should eventually contain "via 2001:db8:1::2 dev to-r1 proto bgp"
    And command "ping -c 2 -W 1 -I cust 10.99.0.1" in namespace "pe" should eventually contain " 0% packet loss"
    And command "ping -c 2 -W 1 -I cust 2001:db8:99::1" in namespace "pe" should eventually contain " 0% packet loss"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe"
    And I stop zebra-rs in namespace "r"
    And I stop zebra-rs in namespace "ce"
    And I delete namespace "pe"
    And I delete namespace "r"
    And I delete namespace "ce"
    Then the test environment should be clean

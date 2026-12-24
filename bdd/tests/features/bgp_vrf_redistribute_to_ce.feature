@serial
@bgp_vrf_redistribute_to_ce
Feature: The CEs of a VRF are told of a change to the routes it redistributes

  What `router bgp vrf X afi-safi ... redistribute` brings into a VRF goes to
  the other PEs and to the VRF's own CEs. A CE got the routes there were when
  its session came up. A route that was added later never reached it, one that
  changed kept its old form, and one that was deleted stayed there, until the
  next `clear`. The other PEs were told.

  When such a route goes and a CE has announced the same prefix, the CE's
  route takes over. z1 must install it as well: it was the best path, was
  announced, and had no route in the kernel.

  Test Topology:
  ```
  ce1 (AS65101) ── z1 (AS65001) ── ce2 (AS65102)
                    vrf-blue
  ```
  The links are 10.1.N.0/24 and 2001:db8:N::/64 for ceN. Both CEs take IPv4 and
  IPv6; ce1 takes path identifiers (ADD-PATH), which is served in another way.

  Routes of vrf-blue in z1:

  | Route | Source |
  |-------|--------|
  | 10.73.1.0/24, 2001:db8:73:1::/64 | kernel, there at session up |
  | 10.73.2.0/24, 2001:db8:73:2::/64 | kernel, added later |
  | 10.73.3.0/24 | static, there at session up |
  | 10.73.4.0/24, 2001:db8:73:4::/64 | kernel, and announced by ce1 |

  Configuration files:
  - z1.yaml: `redistribute kernel` and `redistribute static` in vrf-blue.
  - ce1.yaml: `add-path receive`, and a policy that refuses its own prefixes.
  - ce2.yaml: no ADD-PATH.

  Scenario: Setup topology and learn the routes there are at session up
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "ce1"
    And I create namespace "ce2"
    And I connect namespace "z1" interface "ce1" to namespace "ce1" interface "pe1"
    And I connect namespace "z1" interface "ce2" to namespace "ce2" interface "pe1"
    And I start zebra-rs in namespace "z1"
    And I apply config "z1.yaml" to namespace "z1"
    Then command "ip route show vrf vrf-blue" in namespace "z1" should eventually contain "10.1.1.0/24"
    And command "ip -6 route show vrf vrf-blue" in namespace "z1" should eventually contain "2001:db8:1::/64"
    When I execute "ip route add 10.73.1.0/24 via 10.1.1.2 metric 70 vrf vrf-blue" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:73:1::/64 via 2001:db8:1::2 metric 70 vrf vrf-blue" in namespace "z1"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "ce2"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "ce2.yaml" to namespace "ce2"
    Then BGP session in "ce1" to "10.1.1.1" should eventually be "Established"
    And BGP session in "ce2" to "10.1.2.1" should eventually be "Established"
    And show command "show bgp ipv4 10.73.1.0/24" in namespace "ce1" should eventually contain "metric 70"
    And show command "show bgp ipv6 2001:db8:73:1::/64" in namespace "ce1" should eventually contain "metric 70"
    And show command "show bgp ipv4 10.73.1.0/24" in namespace "ce2" should eventually contain "metric 70"
    And show command "show bgp ipv6 2001:db8:73:1::/64" in namespace "ce2" should eventually contain "metric 70"
    And show command "show bgp ipv4" in namespace "ce1" should eventually contain "10.73.3.0/24"
    And show command "show bgp ipv4" in namespace "ce2" should eventually contain "10.73.3.0/24"

  Scenario: A route added on the running session is announced
    Given the test topology exists
    When I execute "ip route add 10.73.2.0/24 via 10.1.1.2 metric 40 vrf vrf-blue" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:73:2::/64 via 2001:db8:1::2 metric 40 vrf vrf-blue" in namespace "z1"
    Then show command "show bgp ipv4 10.73.2.0/24" in namespace "ce1" should eventually contain "metric 40"
    And show command "show bgp ipv6 2001:db8:73:2::/64" in namespace "ce1" should eventually contain "metric 40"
    And show command "show bgp ipv4 10.73.2.0/24" in namespace "ce2" should eventually contain "metric 40"
    And show command "show bgp ipv6 2001:db8:73:2::/64" in namespace "ce2" should eventually contain "metric 40"

  Scenario: A route that changes is announced again
    Given the test topology exists
    When I execute "ip route add 10.73.1.0/24 via 10.1.1.2 metric 60 vrf vrf-blue" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:73:1::/64 via 2001:db8:1::2 metric 60 vrf vrf-blue" in namespace "z1"
    Then show command "show bgp ipv4 10.73.1.0/24" in namespace "ce1" should eventually contain "metric 60"
    And show command "show bgp ipv6 2001:db8:73:1::/64" in namespace "ce1" should eventually contain "metric 60"
    And show command "show bgp ipv4 10.73.1.0/24" in namespace "ce2" should eventually contain "metric 60"
    And show command "show bgp ipv6 2001:db8:73:1::/64" in namespace "ce2" should eventually contain "metric 60"

  Scenario: A deleted route is withdrawn
    Given the test topology exists
    Then show command "show bgp ipv4" in namespace "ce1" should contain "10.73.1.0/24"
    And show command "show bgp ipv6" in namespace "ce1" should contain "2001:db8:73:1::/64"
    And show command "show bgp ipv4" in namespace "ce2" should contain "10.73.1.0/24"
    And show command "show bgp ipv6" in namespace "ce2" should contain "2001:db8:73:1::/64"
    When I execute "ip route flush 10.73.1.0/24 vrf vrf-blue" in namespace "z1"
    And I execute "ip -6 route flush 2001:db8:73:1::/64 vrf vrf-blue" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "ce1" should eventually not contain "10.73.1.0/24"
    And show command "show bgp ipv6" in namespace "ce1" should eventually not contain "2001:db8:73:1::/64"
    And show command "show bgp ipv4" in namespace "ce2" should eventually not contain "10.73.1.0/24"
    And show command "show bgp ipv6" in namespace "ce2" should eventually not contain "2001:db8:73:1::/64"

  Scenario: The routes of a source that is redistributed no longer are withdrawn
    Given the test topology exists
    Then show command "show bgp ipv4" in namespace "ce1" should contain "10.73.3.0/24"
    And show command "show bgp ipv4" in namespace "ce2" should contain "10.73.3.0/24"
    When I apply command "delete router bgp vrf vrf-blue afi-safi ipv4 redistribute static" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "ce1" should eventually not contain "10.73.3.0/24"
    And show command "show bgp ipv4" in namespace "ce2" should eventually not contain "10.73.3.0/24"

  Scenario: A CE's route takes over from a redistributed one
    Given the test topology exists
    When I execute "ip route add 10.73.4.0/24 via 10.1.2.2 vrf vrf-blue" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:73:4::/64 via 2001:db8:2::2 vrf vrf-blue" in namespace "z1"
    Then show command "show bgp ipv4 10.73.4.0/24" in namespace "ce2" should eventually contain "65001"
    And show command "show bgp ipv6 2001:db8:73:4::/64" in namespace "ce2" should eventually contain "65001"
    When I apply command "set router bgp afi-safi ipv4 network 10.73.4.0/24" in namespace "ce1"
    And I apply command "set router bgp afi-safi ipv6 network 2001:db8:73:4::/64" in namespace "ce1"
    Then show command "show bgp vrf vrf-blue" in namespace "z1" should eventually contain "10.73.4.0/24"
    And show command "show bgp vrf vrf-blue 10.73.4.0/24" in namespace "z1" should eventually contain "2 available"
    And show command "show bgp vrf vrf-blue ipv6" in namespace "z1" should eventually contain "2001:db8:1::2"
    When I execute "ip route del 10.73.4.0/24 via 10.1.2.2 vrf vrf-blue" in namespace "z1"
    And I execute "ip -6 route del 2001:db8:73:4::/64 via 2001:db8:2::2 vrf vrf-blue" in namespace "z1"
    Then show command "show bgp ipv4 10.73.4.0/24" in namespace "ce2" should eventually contain "65101"
    And show command "show bgp ipv6 2001:db8:73:4::/64" in namespace "ce2" should eventually contain "65101"
    And command "ip route show vrf vrf-blue 10.73.4.0/24" in namespace "z1" should eventually contain "via 10.1.1.2 dev ce1 proto bgp"
    And command "ip -6 route show vrf vrf-blue 2001:db8:73:4::/64" in namespace "z1" should eventually contain "via 2001:db8:1::2 dev ce1 proto bgp"

  Scenario: The CE withdraws its route
    Given the test topology exists
    When I apply command "delete router bgp afi-safi ipv4 network 10.73.4.0/24" in namespace "ce1"
    And I apply command "delete router bgp afi-safi ipv6 network 2001:db8:73:4::/64" in namespace "ce1"
    Then command "ip route show vrf vrf-blue" in namespace "z1" should eventually not contain "10.73.4.0/24"
    And command "ip -6 route show vrf vrf-blue" in namespace "z1" should eventually not contain "2001:db8:73:4::/64"
    And show command "show bgp ipv4" in namespace "ce2" should eventually not contain "10.73.4.0/24"
    And show command "show bgp ipv6" in namespace "ce2" should eventually not contain "2001:db8:73:4::/64"

  Scenario: A CE's route takes over from a `network` of the VRF
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-blue afi-safi ipv4 network 10.73.4.0/24" in namespace "z1"
    And I apply command "set router bgp vrf vrf-blue afi-safi ipv6 network 2001:db8:73:4::/64" in namespace "z1"
    Then show command "show bgp ipv4 10.73.4.0/24" in namespace "ce2" should eventually contain "65001"
    And show command "show bgp ipv6 2001:db8:73:4::/64" in namespace "ce2" should eventually contain "65001"
    When I apply command "set router bgp afi-safi ipv4 network 10.73.4.0/24" in namespace "ce1"
    And I apply command "set router bgp afi-safi ipv6 network 2001:db8:73:4::/64" in namespace "ce1"
    Then show command "show bgp vrf vrf-blue" in namespace "z1" should eventually contain "10.73.4.0/24"
    And show command "show bgp vrf vrf-blue 10.73.4.0/24" in namespace "z1" should eventually contain "2 available"
    And show command "show bgp vrf vrf-blue ipv6" in namespace "z1" should eventually contain "2001:db8:1::2"
    When I apply command "delete router bgp vrf vrf-blue afi-safi ipv4 network 10.73.4.0/24" in namespace "z1"
    And I apply command "delete router bgp vrf vrf-blue afi-safi ipv6 network 2001:db8:73:4::/64" in namespace "z1"
    Then show command "show bgp ipv4 10.73.4.0/24" in namespace "ce2" should eventually contain "65101"
    And show command "show bgp ipv6 2001:db8:73:4::/64" in namespace "ce2" should eventually contain "65101"
    And command "ip route show vrf vrf-blue 10.73.4.0/24" in namespace "z1" should eventually contain "via 10.1.1.2 dev ce1 proto bgp"
    And command "ip -6 route show vrf vrf-blue 2001:db8:73:4::/64" in namespace "z1" should eventually contain "via 2001:db8:1::2 dev ce1 proto bgp"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "ce2"
    And I delete namespace "z1"
    And I delete namespace "ce1"
    And I delete namespace "ce2"
    Then the test environment should be clean

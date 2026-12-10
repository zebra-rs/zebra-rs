@serial
@bgp_redistribute_family_feed
Feature: The families of an AFI share BGP's redistribution feed

  BGP has one RIB subscription per AFI and redistributed source, and the
  unicast and labeled-unicast families of the AFI share it: `afi-safi
  ipv4 redistribute static` and `afi-safi label-v4 redistribute static`
  take their routes from the same feed. Taking one of them away used to
  end the subscription for both, so the other family lost its routes.
  Now the subscription goes with the last row only, and the family whose
  row goes withdraws its own routes.

  z1 redistributes a static route of each AFI into ipv4, ipv6, label-v4
  and label-v6. z2 shows what z1 sends it in each family.

  Test Topology:
  ```
  z1 (AS65001) ──── z2 (AS65002)
   192.168.0.1/24    192.168.0.2/24
   2001:db8:60::1/64 2001:db8:60::2/64
  ```
  Both on bridge br0. The IPv4 session carries ipv4 and label-v4, the
  IPv6 one ipv6 and label-v6.

  Configuration files:
  - z1.yaml: the static routes, redistributed into the four families.
  - z1-unicast-gone.yaml: into label-v4 and label-v6 only.
  - z1-labeled-gone.yaml: into ipv4 and ipv6 only.
  - z2.yaml: AS 65002.

  Scenario: Setup topology and establish the sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I add address "2001:db8:60::1/64" to interface "vz1ns" in namespace "z1"
    And I add address "2001:db8:60::2/64" to interface "vz2ns" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::2" should eventually be "Established"

  Scenario: Every family is sent the redistributed routes
    Given the test topology exists
    Then show command "show bgp ipv4" in namespace "z2" should eventually contain "10.50.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:50:1::/64"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "10.50.1.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually contain "2001:db8:50:1::/64"

  Scenario: Taking redistribution out of unicast leaves labeled unicast its routes
    Given the test topology exists
    When I apply config "z1-unicast-gone.yaml" to namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually not contain "10.50.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:50:1::/64"
    And show command "show bgp labeled-unicast" in namespace "z2" should contain "10.50.1.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should contain "2001:db8:50:1::/64"
    And show command "show bgp labeled-unicast" in namespace "z1" should contain "10.50.1.0/24"

  Scenario: Redistribution put back into unicast sends the routes again
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually contain "10.50.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:50:1::/64"
    And show command "show bgp labeled-unicast" in namespace "z2" should contain "10.50.1.0/24"

  Scenario: Taking redistribution out of labeled unicast leaves unicast its routes
    Given the test topology exists
    When I apply config "z1-labeled-gone.yaml" to namespace "z1"
    Then show command "show bgp labeled-unicast" in namespace "z2" should eventually not contain "10.50.1.0/24"
    And show command "show bgp labeled-unicast" in namespace "z2" should eventually not contain "2001:db8:50:1::/64"
    And show command "show bgp ipv4" in namespace "z2" should contain "10.50.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should contain "2001:db8:50:1::/64"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

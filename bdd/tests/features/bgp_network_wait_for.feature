@serial
@bgp_network_wait_for
Feature: A BGP network is announced only while the routes of a family are here
  As a network operator
  I want a gateway to hold its SRv6 locator back until it has the EVPN
  routes of its fabric, so that a gateway that comes back attracts no
  traffic it cannot forward yet.

  z1 originates two networks: `10.1.0.0/24`, which waits for
  nothing, and `10.2.0.0/24` with `wait-for evpn`.

  Test Topology:
  ```
   ┌─────────┐     ┌─────────┐
   │   z1    │     │   z2    │
   │ AS65001 ├─br0─┤ AS65002 │
   │192.168. │     │192.168. │
   │  0.1/24 │     │  0.2/24 │
   └─────────┘     └─────────┘
  ```

  Config files (in `bdd/tests/configs/bgp_network_wait_for/`):
  - z1.yaml, z2.yaml: eBGP with IPv4 and EVPN

  Scenario: Without an EVPN session the network is withheld
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    Then show command "show bgp network" in namespace "z1" should eventually contain "withheld: no evpn session is up"
    And show command "show bgp ipv4" in namespace "z1" should eventually contain "10.1.0.0/24"
    And show command "show bgp ipv4" in namespace "z1" should not contain "10.2.0.0/24"

  Scenario: The EVPN routes of the neighbor bring it out
    Given the test topology exists
    When I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And show command "show bgp ipv4" in namespace "z2" should eventually contain "10.2.0.0/24"
    And show command "show bgp ipv4" in namespace "z2" should eventually contain "10.1.0.0/24"
    And show command "show bgp network" in namespace "z1" should not contain "withheld"

  # The session comes back without EVPN: the other network shows that it is
  # up and has carried z1's routes.
  Scenario: A session without EVPN withdraws it
    Given the test topology exists
    When I apply command "delete router bgp neighbor 192.168.0.1 afi-safi evpn" in namespace "z2"
    Then show command "show bgp network" in namespace "z1" should eventually contain "withheld: no evpn session is up"
    And BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And show command "show bgp ipv4" in namespace "z2" should eventually contain "10.1.0.0/24"
    And show command "show bgp ipv4" in namespace "z2" should not contain "10.2.0.0/24"

  Scenario: Without the setting it is announced again
    Given the test topology exists
    When I apply command "delete router bgp afi-safi ipv4 network 10.2.0.0/24 wait-for" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually contain "10.2.0.0/24"

  # On a network that is announced, with no EVPN session to wait for.
  Scenario: With the setting again it is withdrawn
    Given the test topology exists
    When I apply command "set router bgp afi-safi ipv4 network 10.2.0.0/24 wait-for evpn" in namespace "z1"
    Then show command "show bgp ipv4" in namespace "z2" should eventually not contain "10.2.0.0/24"
    And show command "show bgp ipv4" in namespace "z2" should contain "10.1.0.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

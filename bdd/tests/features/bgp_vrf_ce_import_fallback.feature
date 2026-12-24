@serial
@bgp_vrf_ce_import_fallback
Feature: A VRF falls back to the imported route when its CE's route goes
  As an operator who attaches a server to two leaves for redundancy
  I want a leaf that loses the server's route on its own side to forward
  over the EVPN route it imported from the other leaf, so that the
  server's address stays reachable while one side is down.

  Test Topology:
  ```
   ce1 ──── z1 ═════════════ z2 ──── ce2
   AS 65101  AS 65011  EVPN  AS 65012  AS 65102
   10.1.1.1  vrf red         vrf red   10.1.2.1
             VTEP 192.168.12.1  VTEP 192.168.12.2
             L3VNI 4000, RT 65000:4000 on both
  ```

  ce1 and ce2 both advertise the anycast address 10.255.0.1/32 to their
  leaf, inside VRF red. Each leaf exports it as an EVPN Type-5 route
  and imports the other leaf's. On z1 the route from ce1 wins (AS_PATH
  65101 against 65012 65102), and the imported one is the fallback.

  The imported route installs through the VXLAN tunnel only with its
  resolved transport. The VRF used to keep that transport for the
  winner of the last import only, and dropped it when the import
  arrived while the CE's route was winning. Once the CE's route went,
  BGP picked the imported route but sent only a delete to the RIB: the
  address was unreachable until the next import, so the redundancy did
  not work when the other leaf's route was the last to arrive.

  Config files:
  - z1.yaml, z2.yaml: the leaves, with the EVPN session over their link and VRF red.
  - ce1-1.yaml / ce1-2.yaml: ce1 with / without 10.255.0.1/32 advertised.
  - ce2-1.yaml / ce2-2.yaml: ce2 without / with 10.255.0.1/32 advertised.

  Scenario: Setup two leaves, each with a CE in VRF red
    Given a clean test environment
    When I create namespace "ce1"
    And I create namespace "z1"
    And I create namespace "z2"
    And I create namespace "ce2"
    And I connect namespace "ce1" interface "leaf" to namespace "z1" interface "ce"
    And I connect namespace "z1" interface "leaf" to namespace "z2" interface "leaf"
    And I connect namespace "ce2" interface "leaf" to namespace "z2" interface "ce"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "ce2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "ce1-1.yaml" to namespace "ce1"
    And I apply config "ce2-1.yaml" to namespace "ce2"
    And I wait for interface "br4000" in namespace "z1"
    And I wait for interface "br4000" in namespace "z2"
    Then BGP session in "z1" to "192.168.12.2" should eventually be "Established"
    And BGP session in "ce1" to "10.1.1.0" should eventually be "Established"
    And BGP session in "ce2" to "10.1.2.0" should eventually be "Established"
    And command "ip route show vrf red 10.255.0.1" in namespace "z1" should eventually contain "via 10.1.1.1 dev ce proto bgp"

  Scenario: The other leaf's route arrives while ce1's route wins
    Given the test topology exists
    When I apply config "ce2-2.yaml" to namespace "ce2"
    Then show command "show bgp vrf red 10.255.0.1/32" in namespace "z1" should eventually contain "65012 65102"
    # z2 sends its route more than once within a fraction of a second.
    # Let every copy land while ce1's route is still there: a copy that
    # lands after ce1's withdraw would put the transport back by itself,
    # and the next scenario would pass without the fix.
    When I wait 5 seconds
    Then command "ip route show vrf red 10.255.0.1" in namespace "z1" should eventually contain "via 10.1.1.1 dev ce proto bgp"

  Scenario: ce1 withdraws, and z1 forwards over the imported route
    Given the test topology exists
    When I apply config "ce1-2.yaml" to namespace "ce1"
    Then show command "show bgp vrf red 10.255.0.1/32" in namespace "z1" should eventually not contain "65101"
    # The regression assertion: before the fix the address was gone here.
    And command "ip route show vrf red 10.255.0.1" in namespace "z1" should eventually contain "via 192.168.12.2 dev br4000 proto bgp"

  Scenario: ce1 advertises again, and z1 forwards to it again
    Given the test topology exists
    When I apply config "ce1-1.yaml" to namespace "ce1"
    Then command "ip route show vrf red 10.255.0.1" in namespace "z1" should eventually contain "via 10.1.1.1 dev ce proto bgp"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "ce2"
    And I delete namespace "ce1"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "ce2"
    Then the test environment should be clean

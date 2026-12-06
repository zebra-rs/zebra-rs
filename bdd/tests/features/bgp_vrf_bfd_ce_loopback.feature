@serial
@bgp_vrf_bfd_ce_loopback
Feature: BFD for a VRF neighbor on no connected network of the VRF
  As an operator of an L3VPN PE
  I want `bfd enabled true` to work for a CE that peers from its loopback
  So that a CE reached by a static route is protected like one on the link.

  Test Topology:
  ```
   ce1 ──────────────────── pe1
   AS 65001               AS 65000
   10.1.0.2/30            vrf-cust, 10.1.0.1/30
   lo 10.255.0.2/32       static 10.255.0.2/32 via 10.1.0.2
  ```

  pe1's neighbor is the CE's loopback, 10.255.0.2. No connected network
  of the VRF covers that address, so it names no interface for the BFD
  session, and a BFD session in a VRF that is on no interface cannot
  send: BFD has one socket, in no VRF, and what it sends with no
  interface named is routed by the default table. The session stayed
  down for as long as the configuration stood.

  The BGP session to the CE is sourced from the interface it leaves on,
  10.1.0.1 on ce1, and when it comes up that names the link. The BFD
  session is moved there and comes up.

  Config files:
  - pe1.yaml: vrf-cust, a static route to 10.255.0.2, neighbor
    10.255.0.2 with `bfd enabled true`.
  - ce1.yaml: neighbor 10.1.0.1, `update-source 10.255.0.2`,
    `bfd enabled true`.

  Scenario: Setup topology, the BFD session comes up on the CE's link
    Given a clean test environment
    When I create namespace "ce1"
    And I create namespace "pe1"
    And I connect namespace "ce1" interface "pe1" to namespace "pe1" interface "ce1"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "pe1"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "pe1.yaml" to namespace "pe1"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And bfd session in namespace "pe1" on interface "ce1" should be up
    And bfd session in namespace "ce1" on interface "pe1" should be up
    And show command "show bfd peers" in namespace "pe1" should contain "peer 10.255.0.2"
    And show command "show bfd peers" in namespace "pe1" should not contain "Interface: -"

  Scenario: BFD going up resets nobody
    Given the test topology exists
    When I wait 5 seconds
    Then BGP session in "ce1" to "10.1.0.1" should be "Established"
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should not contain "Last reset"
    And bfd session in namespace "pe1" on interface "ce1" should be up

  Scenario: A CE that stops answering loses its session, and gets it back
    Given the test topology exists
    When I drop bfd control packets in namespace "ce1"
    Then bfd session in namespace "pe1" on interface "ce1" should be down
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should eventually contain "Last reset"
    When I restore bfd control packets in namespace "ce1"
    Then bfd session in namespace "pe1" on interface "ce1" should be up
    And BGP session in "ce1" to "10.1.0.1" should eventually be "Established"

  # Pure P2P topology (no bridge): deleting each namespace destroys the
  # veth pair ends it holds, so only daemons and namespaces need teardown.
  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "pe1"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    Then the test environment should be clean

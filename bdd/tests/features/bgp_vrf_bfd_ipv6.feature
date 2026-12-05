@serial
@bgp_vrf_bfd_ipv6
Feature: BFD for an IPv6 BGP neighbor in a VRF
  As an operator of an L3VPN PE
  I want `bfd enabled true` on an IPv6 `router bgp vrf <name>` neighbor
  to give that CE a BFD session that comes up
  So that an IPv6 CE is protected like an IPv4 one.

  Test Topology:
  ```
   ce1 ──────────────────── pe1
   AS 65001               AS 65000
   2001:db8:1::2/64       vrf-cust, 2001:db8:1::1/64
  ```

  The IPv4 case and what was wrong are in `bgp_vrf_bfd`. An IPv6 CE had
  no interface for its BFD session by a rule of its own, and the session
  stayed down the same way. It is on the CE's interface now, and the
  sysctl zebra-rs sets for the packets that arrive in a VRF,
  `net.ipv4.udp_l3mdev_accept`, is the one for IPv6 too.

  Config files:
  - pe1.yaml: vrf-cust, neighbor 2001:db8:1::2, `bfd enabled true`.
  - ce1.yaml: neighbor 2001:db8:1::1, `bfd enabled true`.

  Scenario: Setup topology, the BFD session comes up
    Given a clean test environment
    When I create namespace "ce1"
    And I create namespace "pe1"
    And I connect namespace "ce1" interface "pe1" to namespace "pe1" interface "ce1"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "pe1"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "pe1.yaml" to namespace "pe1"
    Then BGP session in "ce1" to "2001:db8:1::1" should eventually be "Established"
    And bfd session in namespace "pe1" on interface "ce1" should be up
    And bfd session in namespace "ce1" on interface "pe1" should be up
    And show command "show bfd peers" in namespace "pe1" should contain "peer 2001:db8:1::2"
    And show command "show bfd peers" in namespace "pe1" should not contain "Interface: -"

  Scenario: BFD going up resets nobody
    Given the test topology exists
    When I wait 5 seconds
    Then BGP session in "ce1" to "2001:db8:1::1" should be "Established"
    And show command "show bgp neighbor 2001:db8:1::1" in namespace "ce1" should not contain "Last reset"
    And bfd session in namespace "pe1" on interface "ce1" should be up

  Scenario: A CE that stops answering loses its session, and gets it back
    Given the test topology exists
    When I drop bfd control packets in namespace "ce1"
    Then bfd session in namespace "pe1" on interface "ce1" should be down
    And show command "show bgp neighbor 2001:db8:1::1" in namespace "ce1" should eventually contain "Last reset"
    When I restore bfd control packets in namespace "ce1"
    Then bfd session in namespace "pe1" on interface "ce1" should be up
    And BGP session in "ce1" to "2001:db8:1::1" should eventually be "Established"

  # Pure P2P topology (no bridge): deleting each namespace destroys the
  # veth pair ends it holds, so only daemons and namespaces need teardown.
  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "pe1"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    Then the test environment should be clean

@serial
@bgp_vrf_bfd
Feature: BFD for a BGP neighbor in a VRF
  As an operator of an L3VPN PE
  I want `bfd enabled true` on a `router bgp vrf <name>` neighbor to
  give that CE a BFD session that comes up
  So that a CE that stops answering is found in a second, and only that
  CE's session is reset.

  Test Topology:
  ```
   ce1 ────────── pe1 ────────── ce2
   AS 65001     AS 65000       AS 65002
            vrf-a      vrf-b
        .2 ── .1        .1 ── .2
       10.1.0.0/30    10.1.0.0/30
  ```
  The two VRFs use the same subnet, and the two CEs have the same
  address, 10.1.0.2.

  BFD has one socket, which is in no VRF. A session's packets reach a CE
  only when they are sent on the CE's interface: the VRF's routing table
  is the interface's, and the default table has no route to a CE. The
  session of a neighbor in a VRF was asked for with no interface. It was
  never sent a packet, was delivered none, and stayed down for good. In
  this topology the two VRFs also asked for one and the same session.

  The session is now asked for on the interface the CE is connected on,
  which the VRF's BGP task finds among its own interfaces, and zebra-rs
  sets `net.ipv4.udp_l3mdev_accept` so that the kernel delivers BFD's
  socket the packets that arrive in a VRF.

  Config files:
  - pe1.yaml: vrf-a (ce1) and vrf-b (ce2), neighbor 10.1.0.2 in each, `bfd enabled true`.
  - ce1.yaml, ce2.yaml: neighbor 10.1.0.1, `bfd enabled true`.

  Scenario: Setup topology, a BFD session comes up in each VRF
    Given a clean test environment
    When I create namespace "ce1"
    And I create namespace "pe1"
    And I create namespace "ce2"
    And I connect namespace "ce1" interface "pe1" to namespace "pe1" interface "ce1"
    And I connect namespace "pe1" interface "ce2" to namespace "ce2" interface "pe1"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "ce2"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "ce2.yaml" to namespace "ce2"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And BGP session in "ce2" to "10.1.0.1" should eventually be "Established"
    # One session per VRF, each on its CE's interface.
    And bfd session in namespace "pe1" on interface "ce1" should be up
    And bfd session in namespace "pe1" on interface "ce2" should be up
    And bfd session in namespace "ce1" on interface "pe1" should be up
    And bfd session in namespace "ce2" on interface "pe1" should be up
    And show command "show bfd peers" in namespace "pe1" should not contain "Interface: -"

  Scenario: BFD going up resets nobody
    Given the test topology exists
    When I wait 5 seconds
    Then BGP session in "ce1" to "10.1.0.1" should be "Established"
    And BGP session in "ce2" to "10.1.0.1" should be "Established"
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should not contain "Last reset"
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce2" should not contain "Last reset"

  Scenario: A CE that stops answering loses its session, the other VRF's CE does not
    Given the test topology exists
    # ce1 hears no BFD from pe1 any more and says so: both ends of the
    # session in vrf-a go down, and BGP with them.
    When I drop bfd control packets in namespace "ce1"
    Then bfd session in namespace "pe1" on interface "ce1" should be down
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce1" should eventually contain "Last reset"
    # The session of the same addresses in vrf-b is another session.
    And bfd session in namespace "pe1" on interface "ce2" should be up
    And BGP session in "ce2" to "10.1.0.1" should be "Established"
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce2" should not contain "Last reset"

  Scenario: The CE answers again and its sessions come back
    Given the test topology exists
    When I restore bfd control packets in namespace "ce1"
    Then bfd session in namespace "pe1" on interface "ce1" should be up
    And BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And BGP session in "ce2" to "10.1.0.1" should be "Established"
    And show command "show bgp neighbor 10.1.0.1" in namespace "ce2" should not contain "Last reset"

  # Pure P2P topology (no bridge): deleting each namespace destroys the
  # veth pair ends it holds, so only daemons and namespaces need teardown.
  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "ce2"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    And I delete namespace "ce2"
    Then the test environment should be clean

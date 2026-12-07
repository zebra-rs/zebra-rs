@serial
@bgp_bfd_bridge_loopback
Feature: BFD beside an eBGP session between bridges used as loopbacks
  As a network operator
  I want the single-hop BFD session of an eBGP session sourced from an
  address on a bridge without a port to stay up
  So that a bridge serves as a loopback interface as a dummy device does.

  Test Topology:
  ```
  ┌─────────────────────────────────────────┐
  │                   br0                    │
  └─────────────┬───────────────┬───────────┘
                │               │
           ┌────┴────┐     ┌────┴────┐
           │   z1    │     │   z2    │
           │ AS65001 │     │ AS65002 │
           │ 10.0.0. │     │ 10.0.0. │
           │  1/24   │     │  2/24   │
           │ lo1 .255│     │ lo1 .255│
           │  .0.1/32│     │  .0.2/32│
           └─────────┘     └─────────┘
  ```

  `lo1` is a bridge without a port in each router. z1 and z2 peer eBGP
  between the addresses on it (10.255.0.1 and 10.255.0.2) with
  `disable-connected-check`, each reached by a static route over br0, and
  run BFD beside the session.

  A bridge has the flags of an Ethernet link, and carrier until its first
  port comes and goes. Without a port nobody is on it: the BFD session is
  on no interface, and its packets go where the route to the neighbor
  goes. It used to be put on `lo1` when the BGP session established:
  sent to an interface with nothing behind it, BFD went down and took the
  BGP session with it.

  With a port the bridge is a link, and the address on it names it as the
  address of any link does.

  Config files:
  - z{1,2}.yaml: peering between the `lo1` addresses, `disable-connected-check`, `bfd enabled true`.

  Scenario: Setup topology, BGP and BFD come up
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "10.0.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "10.0.0.2/24" on bridge "br0"
    And I execute "ip link add lo1 type bridge" in namespace "z1"
    And I execute "ip link set lo1 up" in namespace "z1"
    And I execute "ip link add lo1 type bridge" in namespace "z2"
    And I execute "ip link set lo1 up" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "10.255.0.2" should eventually be "Established"
    And BGP session in "z2" to "10.255.0.1" should eventually be "Established"

  Scenario: The BFD session is on no interface, and stays up
    Given the test topology exists
    # The BFD session is put on the BGP session's interface when that
    # establishes. Longer than the detection time (900 ms) and the redial
    # after a reset.
    When I wait 10 seconds
    Then show command "show bfd peers" in namespace "z1" should contain "Interface: -"
    And show command "show bfd peers" in namespace "z2" should contain "Interface: -"
    And show command "show bfd peers" in namespace "z1" should contain "Status: up"
    And show command "show bfd peers" in namespace "z2" should contain "Status: up"
    And BGP session in "z1" to "10.255.0.2" should be "Established"
    And BGP session in "z2" to "10.255.0.1" should be "Established"
    # A session that was never reset shows no such line.
    And show command "show bgp neighbor 10.255.0.2" in namespace "z1" should not contain "Last reset"
    And show command "show bgp neighbor 10.255.0.1" in namespace "z2" should not contain "Last reset"

  Scenario: The bridge is a link from its first port to its last
    Given the test topology exists
    When I execute "ip link add p1 type veth peer name p1x" in namespace "z1"
    And I execute "ip link set p1 up" in namespace "z1"
    And I execute "ip link set p1x up" in namespace "z1"
    # Its first port: the address on it names a link now.
    And I execute "ip link set p1 master lo1" in namespace "z1"
    Then show command "show bfd peers" in namespace "z1" should eventually contain "Interface: lo1"
    # The port leaves the bridge.
    When I execute "ip link set p1 nomaster" in namespace "z1"
    Then show command "show bfd peers" in namespace "z1" should eventually contain "Interface: -"
    # A port again, and this time the port is deleted.
    When I execute "ip link set p1 master lo1" in namespace "z1"
    Then show command "show bfd peers" in namespace "z1" should eventually contain "Interface: lo1"
    When I execute "ip link del p1" in namespace "z1"
    Then show command "show bfd peers" in namespace "z1" should eventually contain "Interface: -"
    And show command "show bfd peers" in namespace "z1" should eventually contain "Status: up"
    And show command "show bfd peers" in namespace "z2" should eventually contain "Status: up"
    And BGP session in "z1" to "10.255.0.2" should eventually be "Established"
    And BGP session in "z2" to "10.255.0.1" should eventually be "Established"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

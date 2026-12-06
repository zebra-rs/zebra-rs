@serial
@bgp_bfd_update_source_other_link
Feature: BFD for a BGP neighbor sourced from the address of another link
  As an operator
  I want the BFD session of a neighbor to stay on the neighbor's link
  when `update-source` is the address of another interface
  So that the source I chose for the session does not break it.

  Test Topology:
  ```
   z2 ─────────────── z1 ─────────────── z3
   AS 65002           AS 65001
   10.1.0.2/30        e1 10.1.0.1/30
                      e2 10.2.0.1/30     10.2.0.2/30
  ```

  z1's neighbor is 10.1.0.2, on e1, and `update-source 10.2.0.1` sources
  the session from the address of e2. The session still leaves by e1:
  that is where the neighbor is.

  The interface of a neighbor's session was read off the session's local
  address first. That is right for an address the kernel chose, which is
  on the interface the route to the neighbor leaves by, and wrong for
  one an operator chose. When the BGP session came up, the BFD session
  was moved to e2, where nothing answers. z2's BFD session then timed
  out and reset the BGP session, which came up again, and so on every
  few seconds.

  Config files:
  - z1.yaml: neighbor 10.1.0.2, `update-source 10.2.0.1`,
    `bfd enabled true`.
  - z2.yaml: neighbor 10.2.0.1, `disable-connected-check`,
    `bfd enabled true`.

  z3 runs no daemon: it is the other end of e2.

  Scenario: Setup topology, the BFD session comes up on the neighbor's link
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I create namespace "z3"
    And I connect namespace "z1" interface "e1" to namespace "z2" interface "z1"
    And I connect namespace "z1" interface "e2" to namespace "z3" interface "z1"
    And I execute "ip addr add 10.2.0.2/30 dev z1" in namespace "z3"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z2" to "10.2.0.1" should eventually be "Established"
    And bfd session in namespace "z1" on interface "e1" should be up
    And bfd session in namespace "z2" on interface "z1" should be up
    And show command "show bfd peers" in namespace "z1" should contain "Local address: 10.2.0.1"
    And show command "show bfd peers" in namespace "z1" should not contain "Interface: e2"

  Scenario: The session coming up moves nothing and resets nobody
    Given the test topology exists
    When I wait 10 seconds
    Then BGP session in "z2" to "10.2.0.1" should be "Established"
    And show command "show bgp neighbor 10.2.0.1" in namespace "z2" should not contain "Last reset"
    And bfd session in namespace "z1" on interface "e1" should be up
    And show command "show bfd peers" in namespace "z1" should not contain "Interface: e2"

  Scenario: The interface of the source address going down resets nobody
    Given the test topology exists
    When I execute "ip link set e2 down" in namespace "z1"
    And I wait 5 seconds
    Then BGP session in "z2" to "10.2.0.1" should be "Established"
    And show command "show bgp neighbor 10.2.0.1" in namespace "z2" should not contain "Last reset"
    And bfd session in namespace "z1" on interface "e1" should be up
    When I execute "ip link set e2 up" in namespace "z1"
    And I wait 5 seconds
    Then BGP session in "z2" to "10.2.0.1" should be "Established"
    And show command "show bgp neighbor 10.2.0.1" in namespace "z2" should not contain "Last reset"

  Scenario: A neighbor that stops answering loses its session, and gets it back
    Given the test topology exists
    When I drop bfd control packets in namespace "z2"
    Then bfd session in namespace "z1" on interface "e1" should be down
    And show command "show bgp neighbor 10.2.0.1" in namespace "z2" should eventually contain "Last reset"
    When I restore bfd control packets in namespace "z2"
    Then bfd session in namespace "z1" on interface "e1" should be up
    And BGP session in "z2" to "10.2.0.1" should eventually be "Established"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    Then the test environment should be clean

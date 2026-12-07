@serial
@bgp_collision_silent_first_conn
Feature: BGP comes up over the neighbor's connection when our own stays silent
  As a network operator
  I want a BGP session to come up over the connection the neighbor opened
  when the connection this router opened is up and nothing arrives on it
  So that a connection that is dead in one direction does not hold the
  session back for the four minutes of the OpenSent hold timer.

  Test Topology:
  ```
  ┌─────────────────────────────────────────┐
  │                   br0                    │
  └─────────────┬───────────────┬───────────┘
                │               │
           ┌────┴────┐     ┌────┴────┐
           │   z1    │     │   z2    │
           │ AS65001 │     │ AS65001 │
           │ 10.0.0. │     │ 10.0.0. │
           │  1/24   │     │  2/24   │
           │ id 2.2. │     │ id 1.1. │
           │   2.2   │     │   1.1   │
           └─────────┘     └─────────┘
  ```

  z1 and z2 dial each other. z1 has the higher BGP Identifier, so the
  connection z1 opens is the one RFC 4271 §6.8 keeps.

  A packet filter in z1 drops what z2 sends from port 179, the SYN-ACK
  excepted: the connection z1 opens comes up, and z1 hears nothing more
  on it, neither an OPEN nor the reset of a connection z2 has closed.
  The connection z2 opens works both ways.

  z2's OPEN on its own connection is held in z1 for the sake of the
  connection z1 opened, which would win the collision. That one has ten
  seconds to deliver an OPEN too. It does not: z1 closes it and the
  session goes on over the connection z2 opened.

  Before, z1 waited for the hold timer of OpenSent, 240 seconds, and z2,
  unanswered, gave its connection up every hold time and dialed again.

  z1 is configured three seconds before z2. Its dial, five seconds after
  its configuration, finds z2 in its idle hold and is dropped there,
  which z1 cannot hear: z1 is in OpenSent on it when z2 dials, three
  seconds later. `hold-time 30` is the time z2 waits in OpenConfirm for
  z1's KEEPALIVE before it gives its connection up and dials again; it
  does not come to that here.

  Requires nft on the host.

  Config files:
  - z1.yaml: iBGP to 10.0.0.2, router-id 2.2.2.2, `hold-time 30`.
  - z2.yaml: iBGP to 10.0.0.1, router-id 1.1.1.1, `hold-time 30`, network 10.99.0.0/24.

  Scenario: Setup topology, z1 deaf on the connection it opens
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "10.0.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "10.0.0.2/24" on bridge "br0"
    And I execute "nft add table inet bgp_oneway" in namespace "z1"
    And I execute "nft add chain inet bgp_oneway input { type filter hook input priority 0 ; }" in namespace "z1"
    And I execute "nft add rule inet bgp_oneway input ip saddr 10.0.0.2 tcp sport 179 tcp flags & syn != syn drop" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I wait 3 seconds
    And I apply config "z2.yaml" to namespace "z2"
    Then show command "show bgp summary" in namespace "z1" should contain "10.0.0.2"

  Scenario: The session comes up over the connection z2 opened
    Given the test topology exists
    # z1 dials 5 s after its configuration, z2 8 s after z1's; z2's OPEN
    # is held in z1 from then, for ten seconds.
    When I wait 15 seconds
    Then BGP session in "z1" to "10.0.0.2" should eventually be "Established"
    And BGP session in "z2" to "10.0.0.1" should eventually be "Established"
    # The connection z1 accepted, not the one it opened.
    And show command "show bgp neighbor 10.0.0.2" in namespace "z1" should contain "Local port: 179"
    And show command "show bgp neighbor 10.0.0.1" in namespace "z2" should contain "Foreign port: 179"
    And BGP route in "z1" should eventually have "10.99.0.0/24"

  Scenario: The session stays up
    Given the test topology exists
    # Nothing left over from the connection z1 closed resets the session:
    # longer than the idle hold and a redial.
    When I wait 12 seconds
    Then BGP session in "z1" to "10.0.0.2" should be "Established"
    And BGP session in "z2" to "10.0.0.1" should be "Established"
    # A session that was never reset shows no such line.
    And show command "show bgp neighbor 10.0.0.2" in namespace "z1" should not contain "Last reset"
    And show command "show bgp neighbor 10.0.0.1" in namespace "z2" should not contain "Last reset"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

@key_chain_lifetime
Feature: Lifetimes of the keys of a key chain (RFC 8177)
  As a network operator
  I want the keys of a key chain to follow one another at the times I
  give them, so that a key is replaced on all routers at once and with
  nobody there.

  One key chain with two keys serves OSPFv2, IS-IS (Hellos and LSPs) and
  BGP (TCP-AO) between two routers.

  Test Topology:
  ```
    z1 (AS 65001) -- 10.0.12.0/30 -- z2 (AS 65002)     a LAN to IS-IS
  ```

  Config files:
  - z1.yaml, z2.yaml: the key chain KEYS with keys 1 and 2, and the three
    protocols under it.

  Scenario: Without a lifetime the key with the lowest ID is used
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I connect namespace "z1" interface "eth0" to namespace "z2" interface "eth0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then show command "show ospf neighbor" in namespace "z1" should eventually contain "Full"
    And show command "show isis neighbor" in namespace "z1" should eventually contain "Up"
    And show command "show isis database" in namespace "z1" should eventually contain "z2.00-00"
    And BGP session in "z1" to "10.0.12.2" should eventually be "Established"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should contain "TCP-AO: key-chain KEYS, send-id 101, recv-id 101"
    And show command "show key-chains" in namespace "z1" should contain "state: active"
    And show command "show key-chains" in namespace "z1" should not contain "expired"

  Scenario: A lifetime that is none is refused
    Given the test topology exists
    Then applying command "set key-chains key-chain KEYS key 1 lifetime send-accept-lifetime start-date-time tomorrow" in namespace "z1" should be rejected with "not a date and time"
    And applying command "set key-chains key-chain KEYS key 1 lifetime send-accept-lifetime duration 60" in namespace "z1" should be rejected with "duration needs a start-date-time"

  Scenario: The second key takes over when the first one ends
    Given the test topology exists
    When key 2 of key-chain "KEYS" is used from 10 seconds from now in namespaces "z1" and "z2"
    And key 1 of key-chain "KEYS" is used until 20 seconds from now in namespaces "z1" and "z2"
    Then show command "show key-chains" in namespace "z1" should contain "state: not started"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should contain "send-id 101"
    And show command "show key-chains" in namespace "z1" should eventually contain "state: expired"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should eventually contain "send-id 102"
    And show command "show bgp neighbor 10.0.12.1" in namespace "z2" should eventually contain "send-id 102"
    And BGP session in "z1" to "10.0.12.2" should eventually be "Established"
    And show command "show key-chains" in namespace "z1" should not contain "want of another"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should eventually not contain "TCP-AO key change"
    And show command "show bgp neighbor 10.0.12.1" in namespace "z2" should eventually not contain "TCP-AO key change"
    # Past the dead interval of OSPF and the holding time of IS-IS: both
    # have gone on under the second key. So has the BGP session.
    When I wait 45 seconds
    Then show command "show bgp neighbor 10.0.12.2" in namespace "z1" should not contain "Last reset"
    And show command "show bgp neighbor 10.0.12.1" in namespace "z2" should not contain "Last reset"
    And BGP session in "z1" to "10.0.12.2" should be "Established"
    Then show command "show ospf neighbor" in namespace "z1" should contain "Full"
    And show command "show ospf neighbor" in namespace "z2" should contain "Full"
    And show command "show isis neighbor" in namespace "z1" should contain "Up"
    And show command "show isis neighbor" in namespace "z2" should contain "Up"

  Scenario: The last key is used after its end for want of another
    Given the test topology exists
    When key 2 of key-chain "KEYS" is used until 5 seconds from now in namespaces "z1" and "z2"
    Then show command "show key-chains" in namespace "z1" should eventually contain "state: expired, used for want of another"
    And show command "show key-chains" in namespace "z2" should eventually contain "state: expired, used for want of another"
    And daemon log in namespace "z1" should eventually contain "the last key of the key-chain has run out"
    When I wait 45 seconds
    Then show command "show ospf neighbor" in namespace "z1" should contain "Full"
    And show command "show isis neighbor" in namespace "z1" should contain "Up"
    And BGP session in "z1" to "10.0.12.2" should eventually be "Established"
    And show command "show bgp neighbor 10.0.12.2" in namespace "z1" should contain "send-id 102"

  # What held the three up since the rollover was the second key: with
  # another one under its ID on one side they go down.
  Scenario: With another second key on one side all three go down
    Given the test topology exists
    When I apply command "set key-chains key-chain KEYS key 2 key-string keystring another-secret" in namespace "z2"
    Then BGP session in "z1" to "10.0.12.2" should eventually not be "Established"
    And show command "show ospf neighbor" in namespace "z1" should eventually not contain "Full"
    And show command "show isis neighbor" in namespace "z1" should eventually not contain "Up"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    Then the test environment should be clean

@serial
@bgp_update_error_notification
Feature: An UPDATE that does not parse is answered with a NOTIFICATION
  As a network operator
  I want zebra-rs to say why it resets a session on a malformed UPDATE
  So the neighbor is told the error (RFC 4271 §6.3) and my log names it

  Test Topology (eBGP):
  ```
   ┌─────────┐  192.168.0.0/24  ┌─────────┐
   │   z1    │ i1────────────i1 │   z2    │
   │ AS65001 │                  │ AS65002 │
   │ .0.1    │                  │ .0.2    │
   └─────────┘                  └─────────┘
  ```

  z1 originates 10.0.0.1/32. The debug knob `attach-unknown-attribute`
  stamps onto it an MP_REACH_NLRI for VPNv4 whose next-hop is 4 octets
  long, a length no VPNv4 next-hop has. Its error action is session
  reset (RFC 7606 §7.11): z2 answers with a NOTIFICATION, UPDATE Message
  Error / Optional Attribute Error (the attribute is optional), logs why,
  and records the reset as an Update error. Before, it closed the
  connection without a NOTIFICATION and without a word in its log.

  Config files:
  - z1-base.yaml:      z1 originates 10.0.0.1/32, traces the NOTIFICATIONs it receives.
  - z1-malformed.yaml: the same, with the malformed MP_REACH_NLRI attached.
  - z2.yaml:           the session to z1.

  Scenario: A malformed UPDATE is answered with a NOTIFICATION and logged
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I connect namespace "z1" interface "i1" to namespace "z2" interface "i1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1-base.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z2" to "192.168.0.1" should eventually be "Established"
    And BGP route in "z2" has "10.0.0.1/32"
    When I apply config "z1-malformed.yaml" to namespace "z1"
    And I run "clear bgp ipv4 neighbor 192.168.0.2" in namespace "z1"
    Then daemon log in namespace "z2" should eventually contain "an UPDATE from the neighbor does not parse, the session is reset: Malformed MpReachNlri attribute"
    And daemon log in namespace "z1" should eventually contain "NOTIFICATION received: UpdateMsgError / Optional Attribute Error"
    And show command "show bgp neighbor 192.168.0.1" in namespace "z2" should eventually contain "due to Update error"

  # Pure P2P topology (no bridge): deleting each namespace destroys the veth
  # pair ends it holds, so only the daemons and namespaces need teardown.
  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    Then the test environment should be clean

@protocol_removal_sockets
Feature: A routing protocol taken out of the configuration closes its sockets
  The loop that reads a protocol's socket is a task of its own, and holds
  the socket. Taking the protocol out of the configuration stopped the
  instance and not that task: the socket stayed open, and another one was
  opened when the protocol came back. IS-IS left one per interface, and
  each of them went on receiving every frame of the interface; BFD and
  STAMP, which run for as long as a protocol needs them, left their
  listeners (ports 3784, 4784 and 862).

  Each scenario configures one protocol on d1, a dummy interface, checks
  that `ss` lists the sockets, takes the protocol out, and checks that it
  lists none of them any more.

  Scenario: One router with one interface
    Given a clean test environment
    When I create namespace "r1"
    And I create dummy interface "d1" with address "192.168.90.1/24" in namespace "r1"
    And I start zebra-rs in namespace "r1"
    And I apply config "none.yaml" to namespace "r1"
    Then command "ss -Hanu" in namespace "r1" should not contain ":3784"

  Scenario: IS-IS, with BFD and STAMP
    Given the test topology exists
    When I apply config "isis.yaml" to namespace "r1"
    Then command "ss -Han0" in namespace "r1" should eventually contain ":d1"
    And command "ss -Hanu" in namespace "r1" should eventually contain ":3784"
    And command "ss -Hanu" in namespace "r1" should eventually contain ":862"
    When I apply config "none.yaml" to namespace "r1"
    Then command "ss -Han0" in namespace "r1" should eventually not contain ":d1"
    And command "ss -Hanu" in namespace "r1" should eventually not contain ":3784"
    And command "ss -Hanu" in namespace "r1" should eventually not contain ":4784"
    And command "ss -Hanu" in namespace "r1" should eventually not contain ":862"

  Scenario: OSPFv2
    Given the test topology exists
    When I apply config "ospf.yaml" to namespace "r1"
    Then command "ss -Hanw4" in namespace "r1" should eventually contain ":89"
    When I apply config "none.yaml" to namespace "r1"
    Then command "ss -Hanw4" in namespace "r1" should eventually not contain ":89"

  Scenario: OSPFv3
    Given the test topology exists
    When I apply config "ospfv3.yaml" to namespace "r1"
    Then command "ss -Hanw6" in namespace "r1" should eventually contain ":89"
    When I apply config "none.yaml" to namespace "r1"
    Then command "ss -Hanw6" in namespace "r1" should eventually not contain ":89"

  Scenario: BGP, with BFD
    Given the test topology exists
    When I apply config "bgp.yaml" to namespace "r1"
    Then command "ss -Hanu" in namespace "r1" should eventually contain ":3784"
    When I apply config "none.yaml" to namespace "r1"
    Then command "ss -Hanu" in namespace "r1" should eventually not contain ":3784"
    And command "ss -Hanu" in namespace "r1" should eventually not contain ":4784"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I delete namespace "r1"
    Then the test environment should be clean

@serial
@bgp_snmp
Feature: BGP4-MIB polling and notifications over SNMPv3
  z1 connects to z2 in the default table. A private Net-SNMP master and receiver
  run on loopback outside both namespaces and reach z1 over a Unix socket.

  Scenario: Monitor a live peer across an AgentX restart and two flaps
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.0.2.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.0.2.2/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I start SNMP monitoring in "z1"
    Then show command "show bgp snmp" in namespace "z1" should eventually contain "registered: true"
    When I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "192.0.2.2" should eventually be "Established"
    And BGP route in "z1" should eventually have "10.2.0.1/32"
    And SNMP agrees with the live peer in "z1"
    And SNMP IPv4 prefix counts should become 1 received and 0 advertised
    And SNMP peer column 4 should become "4"
    And SNMP peer column 9 should become "65002"
    And SNMP peer column 17 should become "3"
    And SNMP peer column 18 should become "60"
    And SNMP peer column 19 should become "20"
    And SNMP peer column 20 should become "90"
    And SNMP peer column 21 should become "30"
    And SNMP peer column 22 should become "15"
    And SNMP peer column 23 should become "1"
    And the SNMP receiver has 1 notification for "0.1"
    When I apply command "set router bgp afi-safi ipv4 network 10.1.0.1/32" in namespace "z1"
    Then BGP route in "z2" should eventually have "10.1.0.1/32"
    And SNMP outbound UPDATEs match the received count in "z2"
    And SNMP IPv4 prefix counts should become 1 received and 1 advertised
    When I apply command "delete router bgp afi-safi ipv4 network 10.1.0.1/32" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.1.0.1/32"
    And SNMP outbound UPDATEs match the received count in "z2"
    And SNMP IPv4 prefix counts should become 1 received and 0 advertised
    When I apply command "set router bgp snmp agentx vrf blue" in namespace "z1"
    Then show command "show bgp snmp" in namespace "z1" should eventually contain "blue"
    And SNMP context "blue" should expose router ID "192.0.2.100"
    And SNMP keeps overlapping peers separate
    When I restart the SNMP master
    Then SNMP peer column 15 should become "1"
    And SNMP peer column 2 should become "6"
    And SNMP keeps overlapping peers separate
    When I apply command "delete router bgp snmp agentx vrf blue" in namespace "z1"
    Then SNMP context "blue" should expose router ID "absent"
    And SNMP still exposes the router ID
    When I apply command "set router bgp neighbor 192.0.2.2 enabled false" in namespace "z1"
    Then SNMP peer column 2 should become "1"
    And the SNMP IPv4 prefix row should disappear
    And SNMP peer column 3 should become "1"
    And SNMP peer column 4 should become "0"
    And SNMP peer column 5 should become "0.0.0.0"
    And SNMP peer column 6 should become "0"
    And SNMP peer column 8 should become "0"
    And SNMP peer column 18 should become "0"
    And SNMP peer column 19 should become "0"
    And SNMP peer column 20 should become "90"
    And the SNMP receiver has 1 notification for "0.2"
    When I apply command "set router bgp snmp agentx traps format rfc1657" in namespace "z1"
    And I apply command "set router bgp neighbor 192.0.2.2 enabled true" in namespace "z1"
    Then SNMP peer column 15 should become "2"
    And the SNMP receiver has 1 notification for "7.1"
    When I apply command "set router bgp neighbor 192.0.2.2 enabled false" in namespace "z1"
    Then the SNMP receiver has 1 notification for "7.2"
    When I apply command "delete router bgp neighbor 192.0.2.2" in namespace "z1"
    Then SNMP peer column 2 should become "absent"
    And SNMP still exposes the router ID
    When I apply command "delete router bgp snmp agentx socket" in namespace "z1"
    Then the SNMP subtree should disappear
    And show command "show bgp snmp" in namespace "z1" should eventually contain "disabled"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

  Scenario Outline: Poll IPv4 prefix counts with four shards and <egress>
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.0.2.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.0.2.2/24" on bridge "br0"
    And I start zebra-rs in namespace "z1" with 4 shards and <egress>
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I start SNMP monitoring in "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP route in "z1" should eventually have "10.2.0.1/32"
    And SNMP IPv4 prefix counts should become 1 received and 0 advertised
    When I apply command "set router bgp afi-safi ipv4 network 10.1.0.1/32" in namespace "z1"
    Then BGP route in "z2" should eventually have "10.1.0.1/32"
    And SNMP IPv4 prefix counts should become 1 received and 1 advertised
    When I apply command "delete router bgp afi-safi ipv4 network 10.1.0.1/32" in namespace "z1"
    Then SNMP IPv4 prefix counts should become 1 received and 0 advertised
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

    Examples:
      | egress            |
      | peer task         |
      | egress group task |

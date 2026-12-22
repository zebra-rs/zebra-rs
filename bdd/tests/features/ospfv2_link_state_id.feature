@serial
@ospfv2_link_state_id
Feature: OSPFv2 prefixes with the same network address each have an LSA

  The Link State ID of a Type-3 or Type-5 LSA is the network's address, and
  the mask is in the body only: 172.20.0.0/16 and 172.20.0.0/24 had one LSA
  between them, and the last one written was announced. RFC 2328 Appendix E:
  the least specific has the network's address as the ID, the others have
  their broadcast address.

  Test Topology:
  ```
    e (10.0.0.3) ──── a (ABR and ASBR, 10.0.0.1) ──── b (10.0.0.2)
         area 1          redistribute kernel    area 0

    e: d1 100.64.0.1/16, d2 100.65.0.1/10
  ```

  Scenario: Every prefix is announced
    Given a clean test environment
    When I create namespace "a"
    And I create namespace "b"
    And I create namespace "e"
    And I connect namespace "a" interface "ethb" to namespace "b" interface "etha"
    And I connect namespace "a" interface "ethe" to namespace "e" interface "etha"
    And I create dummy interface "d1" with address "100.64.0.1/16" in namespace "e"
    And I create dummy interface "d2" with address "100.65.0.1/10" in namespace "e"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I start zebra-rs in namespace "e"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    And I apply config "e.yaml" to namespace "e"
    Then show command "show ospf neighbor" in namespace "b" should eventually contain "Full"
    And show command "show ospf neighbor" in namespace "e" should eventually contain "Full"
    # The most specific first: each that follows takes the ID over.
    When I execute "ip route add 172.20.0.0/24 via 10.0.12.2" in namespace "a"
    And I execute "ip route add 172.20.0.0/16 via 10.0.12.2" in namespace "a"
    And I execute "ip route add 172.16.0.0/12 via 10.0.12.2" in namespace "a"
    And I execute "ip route add 172.16.0.0/16 via 10.0.12.2" in namespace "a"
    # Type-5.
    Then show command "show ip route" in namespace "b" should eventually contain "172.20.0.0/24 [110/30]"
    And show command "show ip route" in namespace "b" should eventually contain "172.20.0.0/16 [110/30]"
    And show command "show ip route" in namespace "b" should eventually contain "172.16.0.0/12 [110/30]"
    And show command "show ip route" in namespace "b" should eventually contain "172.16.0.0/16 [110/30]"
    # Type-3.
    And show command "show ip route" in namespace "b" should eventually contain "100.64.0.0/10 [110/"
    And show command "show ip route" in namespace "b" should eventually contain "100.64.0.0/16 [110/"
    # The Type-3s took turns, one SPF run each.
    And I wait 15 seconds
    And show command "show ip route" in namespace "b" should contain "172.20.0.0/24 [110/30]"
    And show command "show ip route" in namespace "b" should contain "172.20.0.0/16 [110/30]"
    And show command "show ip route" in namespace "b" should contain "100.64.0.0/10 [110/"
    And show command "show ip route" in namespace "b" should contain "100.64.0.0/16 [110/"

  Scenario: One is withdrawn, the others stay
    Given the test topology exists
    When I execute "ip route del 172.20.0.0/16 via 10.0.12.2" in namespace "a"
    Then show command "show ip route" in namespace "b" should eventually not contain "172.20.0.0/16"
    # The flush, when it was of the shared LSA, took the /24 along.
    And I wait 15 seconds
    And show command "show ip route" in namespace "b" should contain "172.20.0.0/24 [110/30]"
    And show command "show ip route" in namespace "b" should contain "172.16.0.0/12 [110/30]"
    And show command "show ip route" in namespace "b" should contain "172.16.0.0/16 [110/30]"

  Scenario: Teardown topology
    When I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I stop zebra-rs in namespace "e"
    And I delete namespace "a"
    And I delete namespace "b"
    And I delete namespace "e"
    Then the test environment should be clean

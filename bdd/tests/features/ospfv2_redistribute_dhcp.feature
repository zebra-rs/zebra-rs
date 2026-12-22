@serial
@ospfv2_redistribute_dhcp
Feature: OSPFv2 redistribute dhcp

  `router ospf redistribute dhcp` originates an AS-External LSA for each
  route a DHCP lease gave, `D` in `show ip route`: those of zebra-rs's own
  client, and those another program's client installed (`proto dhcp`).

  Test Topology:
  ```
    a (10.0.0.1) ──── b (ASBR, 10.0.0.2) ──── s1 (DHCP server)
                      redistribute dhcp metric 20
                      redistribute static metric 40
  ```

  DHCP routes in b:

  | Route | From |
  |-------|------|
  | 0.0.0.0/0, 10.71.1.0/24 | the lease (classless routes) |
  | 10.71.2.0/24 | `ip route add ... proto dhcp` |

  The leased default has distance 210, so a static one takes it over.

  The kernel route 10.71.9.0/24 is there to tell the two sources apart. The
  metric on a says which source is announced. Requires dnsmasq on the host.

  Configuration files:
  - b.yaml: the lease, `redistribute dhcp` and `redistribute static`.
  - b-static.yaml: b.yaml with a static route to 0.0.0.0/0.
  - b-policy.yaml: b.yaml with a route-map that denies the default route,
    and metric 50.

  Scenario: The routes of both clients are announced, and a kernel route is not
    Given a clean test environment
    When I create namespace "a"
    And I create namespace "b"
    And I create namespace "s1"
    And I connect namespace "a" interface "ethb" to namespace "b" interface "etha"
    And I connect namespace "s1" interface "srv0" to namespace "b" interface "wan0"
    And I execute "tests/scripts/dhcp_server.sh ospfv2_redistribute_dhcp start srv0 192.0.2.1/24 192.0.2.100 192.0.2.150 120 --dhcp-option=option:classless-static-route,0.0.0.0/0,192.0.2.1,10.71.1.0/24,192.0.2.1" in namespace "s1"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    Then show command "show dhcp client leases" in namespace "b" should eventually contain "State:        bound"
    And show command "show ospf neighbor" in namespace "a" should eventually contain "Full"
    When I execute "ip route add 10.71.9.0/24 via 10.0.12.1" in namespace "b"
    And I execute "ip route add 10.71.2.0/24 via 10.0.12.1 proto dhcp" in namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "0.0.0.0/0 [110/20]"
    And show command "show ip route" in namespace "a" should eventually contain "10.71.1.0/24 [110/20]"
    And show command "show ip route" in namespace "a" should eventually contain "10.71.2.0/24 [110/20]"
    And show command "show ip route" in namespace "b" should contain "K  *> 10.71.9.0/24"
    And show command "show ip route" in namespace "a" should not contain "10.71.9.0/24"

  Scenario: A static route takes the prefix over
    Given the test topology exists
    When I apply config "b-static.yaml" to namespace "b"
    Then show command "show ip route" in namespace "b" should eventually contain "S  *> 0.0.0.0/0"
    And show command "show ip route" in namespace "a" should eventually contain "0.0.0.0/0 [110/40]"
    # A flush with the old source's route would reach a some seconds later.
    And I wait 15 seconds
    And show command "show ip route" in namespace "a" should contain "0.0.0.0/0 [110/40]"

  Scenario: The DHCP route takes it back
    Given the test topology exists
    When I apply config "b.yaml" to namespace "b"
    Then show command "show ip route" in namespace "b" should eventually contain "D  *> 0.0.0.0/0"
    And show command "show ip route" in namespace "a" should eventually contain "0.0.0.0/0 [110/20]"
    And I wait 15 seconds
    And show command "show ip route" in namespace "a" should contain "0.0.0.0/0 [110/20]"

  Scenario: The route-map keeps the default route in and the metric applies
    Given the test topology exists
    When I apply config "b-policy.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "10.71.1.0/24 [110/50]"
    And show command "show ip route" in namespace "a" should eventually contain "10.71.2.0/24 [110/50]"
    And show command "show ip route" in namespace "a" should eventually not contain "0.0.0.0/0"
    And show command "show ip route" in namespace "b" should contain "D  *> 0.0.0.0/0"

  Scenario: Without the route-map it is announced again
    Given the test topology exists
    When I apply config "b.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "0.0.0.0/0 [110/20]"
    And show command "show ip route" in namespace "a" should eventually contain "10.71.1.0/24 [110/20]"

  Scenario: A released lease withdraws its routes only
    Given the test topology exists
    Then show command "release dhcp interface wan0" in namespace "b" should contain "Released"
    And show command "show ip route" in namespace "a" should eventually not contain "0.0.0.0/0"
    And show command "show ip route" in namespace "a" should eventually not contain "10.71.1.0/24"
    And show command "show ip route" in namespace "a" should contain "10.71.2.0/24 [110/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I execute "tests/scripts/dhcp_server.sh ospfv2_redistribute_dhcp stop" in namespace "s1"
    And I delete namespace "a"
    And I delete namespace "b"
    And I delete namespace "s1"
    Then the test environment should be clean

@serial
@bgp_bestpath_igp_metric
Feature: Best-path prefers the next hop the IGP reaches at the lower cost
  As a network operator with several exits announcing one prefix over iBGP
  I want the exit the IGP reaches at the lower cost preferred, before the
  BGP Identifier
  So that traffic leaves by the nearest exit, and moves when the IGP does.

  RFC 4271 §9.1.2.2 (e): among paths that tie up to eBGP-over-iBGP, the
  one with the lower interior cost to its next hop wins. The cost is the
  metric of the RIB route that resolves the next hop, which next-hop
  tracking reports. zebra-rs skipped this step and went straight to the
  lowest BGP Identifier.

  Test Topology:
  ```
              to-r2      to-r1
       ┌─────────────────────┐ r2 ├── lan0 10.99.7.2/24
     ┌─┴──┐  metric 100      └────┘
     │ r1 │
     └─┬──┘  metric 10       ┌────┐
       └─────────────────────┘ r4 ├── lan0 10.99.7.4/24
              to-r4      to-r1

     lo: 192.168.7.N/32
  ```

  - IS-IS (level 2, point-to-point) on every link and on the loopbacks.
    The metrics above are r1's; the far ends use 10.
  - iBGP, AS 65000, from r1 to the loopbacks of r2 and r4. Both announce
    10.99.7.0/24 with their own loopback as the next hop.
  - r2 has the lower BGP Identifier (192.168.7.2), so without the IGP step
    r1 picks r2; with it, r4, which IS-IS reaches at the lower cost.

  Config files: r1.yaml (the router under test), r2.yaml, r4.yaml.

  Scenario: Setup topology and establish iBGP between the loopbacks
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r4"
    And I connect namespace "r1" interface "to-r2" to namespace "r2" interface "to-r1"
    And I connect namespace "r1" interface "to-r4" to namespace "r4" interface "to-r1"
    And I execute "ip link add lan0 type dummy" in namespace "r2"
    And I execute "ip link set lan0 up" in namespace "r2"
    And I execute "ip link add lan0 type dummy" in namespace "r4"
    And I execute "ip link set lan0 up" in namespace "r4"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I start zebra-rs in namespace "r4"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r4.yaml" to namespace "r4"
    Then BGP session in "r1" to "192.168.7.2" should eventually be "Established"
    And BGP session in "r1" to "192.168.7.4" should eventually be "Established"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should eventually contain "Paths: (2 available)"

  Scenario: The next hop the IGP reaches at the lower cost wins
    Given the test topology exists
    Then show command "show bgp 10.99.7.0/24" in namespace "r1" should eventually contain "(internal best) from 192.168.7.4"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "Reason: lowest IGP cost to the next hop"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "IGP metric 20"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "IGP metric 110"
    And kernel route "10.99.7.0/24" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4"

  Scenario: Equal IGP costs fall through to the BGP Identifier
    Given the test topology exists
    # Only the cost moves: both next hops stay reachable.
    When I apply command "set router isis interface to-r4 metric 100" in namespace "r1"
    Then show command "show bgp 10.99.7.0/24" in namespace "r1" should eventually contain "(internal best) from 192.168.7.2"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "Reason: lowest BGP Identifier"
    And kernel route "10.99.7.0/24" in namespace "r1" should eventually contain "via 10.0.12.2 dev to-r2"

  Scenario: The best path follows the IGP when only the cost changes
    Given the test topology exists
    When I apply command "set router isis interface to-r2 metric 500" in namespace "r1"
    Then show command "show bgp 10.99.7.0/24" in namespace "r1" should eventually contain "(internal best) from 192.168.7.4"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "Reason: lowest IGP cost to the next hop"
    And kernel route "10.99.7.0/24" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r4"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r4"
    Then the test environment should be clean

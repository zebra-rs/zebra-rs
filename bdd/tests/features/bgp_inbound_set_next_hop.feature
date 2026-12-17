@serial
@bgp_inbound_set_next_hop
Feature: A next hop an inbound policy sets is the one next-hop tracking follows
  As a network operator whose inbound policy sets the next hop of
  received routes
  I want best-path selection to read the reachability and IGP cost of
  the next hop the policy set
  So that such a route is installed, advertised and compared by the
  path it really takes.

  BGP tracks the next hop of a received IPv4 unicast route with the RIB
  and stamps the path with its reachability and IGP cost. Inbound policy
  runs after that, in the RIB shard, and `set next-hop` changes the next
  hop. The path kept the state of the received next hop, and no RIB
  answer about the next hop it now has ever reached it: while the
  received one was unresolved, the route stayed unreachable for good;
  once it was resolved, the path was compared on its cost. Now the shard
  holds such a path pending, and the next hop the policy set is tracked
  and decides.

  Test Topology (bgp_bestpath_igp_metric's):
  ```
              to-r2      to-r1
       ┌─────────────────────┐ r2 ├── lan0 10.99.7.2/24
     ┌─┴──┐  metric 100      └────┘
     │ r1 │
     └─┬──┘  metric 10       ┌────┐
       └─────────────────────┘ r4 ├── lan0 10.99.7.4/24
              to-r4      to-r1
                    10.0.14.1/30 - 10.0.14.2/30

     lo: 192.168.7.N/32
  ```

  - IS-IS on every link and on the loopbacks: r1 reaches r2's loopback at
    cost 110, r4's at 20.
  - iBGP, AS 65000, from r1 to the loopbacks of r2 and r4. Both announce
    10.99.7.0/24 with their own loopback as the next hop. r2 has the lower
    BGP Identifier.
  - r1 has inbound policy FROM-R2 on r2. A change of it makes r1 ask r2
    for its routes again (Route Refresh), and they are received anew.

  Config files: r1-permit.yaml (FROM-R2 permits), r1-set-next-hop.yaml
  (sets 192.168.7.4, r4's loopback), r1-set-next-hop-link.yaml (sets
  10.0.14.2, r4's address on the r1-r4 link), r2.yaml, r4.yaml.

  Scenario: Setup topology; r4's path, the nearer, is best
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
    And I apply config "r1-permit.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r4.yaml" to namespace "r4"
    Then BGP session in "r1" to "192.168.7.2" should eventually be "Established"
    And BGP session in "r1" to "192.168.7.4" should eventually be "Established"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should eventually contain "Paths: (2 available)"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should eventually contain "(internal best) from 192.168.7.4"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "Reason: lowest IGP cost to the next hop"

  Scenario: A next hop the policy sets that r1 tracks already
    Given the test topology exists
    # r2's path takes r4's loopback as its next hop: cost 20 on both
    # paths, so the BGP Identifier decides, and r2's path wins. With the
    # state of the received next hop (cost 110) it would lose.
    When I apply config "r1-set-next-hop.yaml" to namespace "r1"
    Then show command "show bgp 10.99.7.0/24" in namespace "r1" should eventually contain "192.168.7.4 (192.168.7.2), (internal best) from 192.168.7.2"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "Reason: lowest BGP Identifier"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should not contain "IGP metric 110"
    And kernel route "10.99.7.0/24" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4"

  Scenario: A next hop the policy sets that nothing else uses
    Given the test topology exists
    # 10.0.14.2 is on a connected subnet: IGP cost 0, once the RIB has
    # answered for it. r2's path wins on the cost.
    When I apply config "r1-set-next-hop-link.yaml" to namespace "r1"
    Then show command "show bgp 10.99.7.0/24" in namespace "r1" should eventually contain "10.0.14.2 (192.168.7.2), (internal best) from 192.168.7.2"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "Reason: lowest IGP cost to the next hop"
    And kernel route "10.99.7.0/24" in namespace "r1" should eventually contain "via 10.0.14.2 dev to-r4"

  Scenario: The policy no longer sets the next hop
    Given the test topology exists
    When I apply config "r1-permit.yaml" to namespace "r1"
    Then show command "show bgp 10.99.7.0/24" in namespace "r1" should eventually contain "192.168.7.2 (192.168.7.2), (internal) from 192.168.7.2"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "192.168.7.4 (192.168.7.4), (internal best) from 192.168.7.4"
    And show command "show bgp 10.99.7.0/24" in namespace "r1" should contain "IGP metric 110"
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

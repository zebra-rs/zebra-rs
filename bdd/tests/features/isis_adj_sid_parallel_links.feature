@isis_adj_sid_parallel_links
Feature: IS-IS installs an Adjacency-SID by its own link only
  Two routers joined by two point-to-point links, pa and pb, with SR-MPLS.
  Each router has two adjacencies to the other and an Adjacency-SID label
  for each, 15000 and 15001. A label is one adjacency's: traffic sent with
  it must leave by that adjacency's link alone.
  The label table used to resolve a label by the neighbour's system ID,
  which both links share, so each label was installed with a next hop on
  each link: traffic steered onto one link was spread across both.

    p1 (10.0.81.1) ==pa== p2 (10.0.81.2)
                   ==pb==

  Config files: p1.yaml  p2.yaml

  Scenario: Build two routers joined by two links
    Given a clean test environment
    When I create namespace "p1"
    And I create namespace "p2"
    And I connect namespace "p1" interface "p1-pa" to namespace "p2" interface "p2-pa"
    And I connect namespace "p1" interface "p1-pb" to namespace "p2" interface "p2-pb"
    And I start zebra-rs in namespace "p1"
    And I start zebra-rs in namespace "p2"
    And I apply config "p1.yaml" to namespace "p1"
    And I apply config "p2.yaml" to namespace "p2"
    Then command "ip -f mpls route show" in namespace "p1" should eventually contain "15001"
    And command "ip -f mpls route show" in namespace "p2" should eventually contain "15001"

  Scenario: Each Adjacency-SID label has one next hop, on its own link
    Given the test topology exists
    Then command "ip -f mpls route show 15000" in namespace "p1" should eventually contain "15000 via inet"
    And command "ip -f mpls route show 15000" in namespace "p1" should eventually not contain "nexthop"
    And command "ip -f mpls route show 15001" in namespace "p1" should eventually contain "15001 via inet"
    And command "ip -f mpls route show 15001" in namespace "p1" should eventually not contain "nexthop"
    And command "ip -f mpls route show" in namespace "p1" should eventually contain "dev p1-pa"
    And command "ip -f mpls route show" in namespace "p1" should eventually contain "dev p1-pb"
    And command "ip -f mpls route show 15000" in namespace "p2" should eventually contain "15000 via inet"
    And command "ip -f mpls route show 15000" in namespace "p2" should eventually not contain "nexthop"
    And command "ip -f mpls route show 15001" in namespace "p2" should eventually contain "15001 via inet"
    And command "ip -f mpls route show 15001" in namespace "p2" should eventually not contain "nexthop"
    And command "ip -f mpls route show" in namespace "p2" should eventually contain "dev p2-pa"
    And command "ip -f mpls route show" in namespace "p2" should eventually contain "dev p2-pb"

  Scenario: Teardown
    Given the test topology exists
    When I stop zebra-rs in namespace "p1"
    And I stop zebra-rs in namespace "p2"
    And I delete namespace "p1"
    And I delete namespace "p2"
    Then the test environment should be clean

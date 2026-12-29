@isis_tilfa_remote_parallel_links
@isis
Feature: IS-IS TI-LFA protects a router behind the parallel links of others
  Two links between a and b are one path from s to b. SPF kept the path
  once for each link, and TI-LFA, which leaves out a destination with
  several paths as ECMP, planned no repair for b. A router that lists a
  LAN in several IS Reach entries, because its SIDs for the members are
  more than one entry holds, did the same to the routers behind the LAN.

  ```
      s ──10── a ══10══ b      a = b: two point-to-point links
      │                 │
      25                │
      └────── c ──100───┘
  ```

  s reaches b through a. Without a it goes through c, and c itself reaches
  b back through s, so the repair has to name the link from c to b.

  Scenario: Build the topology
    Given a clean test environment
    When I create namespace "s"
    And I create namespace "a"
    And I create namespace "b"
    And I create namespace "c"
    And I connect namespace "s" interface "s-a" to namespace "a" interface "a-s"
    And I connect namespace "a" interface "a-b1" to namespace "b" interface "b-a1"
    And I connect namespace "a" interface "a-b2" to namespace "b" interface "b-a2"
    And I connect namespace "s" interface "s-c" to namespace "c" interface "c-s"
    And I connect namespace "c" interface "c-b" to namespace "b" interface "b-c"
    And I start zebra-rs in namespace "s"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I start zebra-rs in namespace "c"
    And I apply config "s.yaml" to namespace "s"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    And I apply config "c.yaml" to namespace "c"
    Then ping from "s" to "10.0.0.3" should eventually succeed
    And show command "show isis neighbor" in namespace "a" should eventually contain "a-b1"
    And show command "show isis neighbor" in namespace "a" should eventually contain "a-b2"

  Scenario: The router behind the parallel links has a repair
    Given the test topology exists
    Then show command "show isis ti-lfa" in namespace "s" should eventually contain "AdjSid(c, b)"
    And show command "show ip route 10.0.0.3/32" in namespace "s" should eventually contain "s-c, label"

  Scenario: The repair forwards
    Given the test topology exists
    When I apply command "set router isis fast-reroute backup-as-primary" in namespace "s"
    And I run "clear isis spf" in namespace "s"
    Then kernel route "10.0.0.3" in namespace "s" should eventually contain "encap mpls"
    And ping from "s" to "10.0.0.3" should succeed

  Scenario: Two links of the router's own to one neighbour stay ECMP
    Given the test topology exists
    # a has both links to b, and the traffic is on both: no repair.
    Then kernel route "10.0.0.3" in namespace "a" should eventually contain "dev a-b1"
    And kernel route "10.0.0.3" in namespace "a" should eventually contain "dev a-b2"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "s"
    And I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I stop zebra-rs in namespace "c"
    And I delete namespace "s"
    And I delete namespace "a"
    And I delete namespace "b"
    And I delete namespace "c"
    Then the test environment should be clean

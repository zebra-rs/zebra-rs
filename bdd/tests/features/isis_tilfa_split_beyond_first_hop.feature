@isis_tilfa_split_beyond_first_hop
@isis
Feature: IS-IS TI-LFA protects traffic that splits beyond its first hop
  A router sends to a destination over one neighbor, and the traffic
  splits over several routers further on. All of it is lost with the
  neighbor, so the destination needs a repair. IS-IS took it for ECMP,
  which TI-LFA leaves out because the other next hops are there when one
  fails, and planned none.

  ```
                  ┌─10─ b1 ─10─┐
      s ──10── a ─┤            ├─ d
      │           └─10─ b2 ─10─┘  │
      25                          │
      └────── c ───────100────────┘
  ```

  s reaches d through a alone, over b1 and b2. Without a it goes through
  c, and c itself reaches d back through s, so the repair has to name the
  link from c to d. d reaches s over b1 and over b2: that is ECMP.

  Scenario: Build the topology
    Given a clean test environment
    When I create namespace "s"
    And I create namespace "a"
    And I create namespace "b1"
    And I create namespace "b2"
    And I create namespace "c"
    And I create namespace "d"
    And I connect namespace "s" interface "s-a" to namespace "a" interface "a-s"
    And I connect namespace "a" interface "a-b1" to namespace "b1" interface "b1-a"
    And I connect namespace "a" interface "a-b2" to namespace "b2" interface "b2-a"
    And I connect namespace "b1" interface "b1-d" to namespace "d" interface "d-b1"
    And I connect namespace "b2" interface "b2-d" to namespace "d" interface "d-b2"
    And I connect namespace "s" interface "s-c" to namespace "c" interface "c-s"
    And I connect namespace "c" interface "c-d" to namespace "d" interface "d-c"
    And I start zebra-rs in namespace "s"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b1"
    And I start zebra-rs in namespace "b2"
    And I start zebra-rs in namespace "c"
    And I start zebra-rs in namespace "d"
    And I apply config "s.yaml" to namespace "s"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b1.yaml" to namespace "b1"
    And I apply config "b2.yaml" to namespace "b2"
    And I apply config "c.yaml" to namespace "c"
    And I apply config "d.yaml" to namespace "d"
    Then ping from "s" to "10.0.0.6" should eventually succeed
    # The traffic splits at a.
    And kernel route "10.0.0.6" in namespace "a" should eventually contain "dev a-b1"
    And kernel route "10.0.0.6" in namespace "a" should eventually contain "dev a-b2"

  Scenario: The destination behind the split has a repair
    Given the test topology exists
    Then show command "show ip route 10.0.0.6/32" in namespace "s" should eventually contain "s-c, label"

  Scenario: A destination with several next hops has none
    Given the test topology exists
    Then kernel route "10.0.0.1" in namespace "d" should eventually contain "dev d-b1"
    And kernel route "10.0.0.1" in namespace "d" should eventually contain "dev d-b2"
    And show command "show ip route 10.0.0.1/32" in namespace "d" should not contain "d-c"

  Scenario: The repair forwards
    Given the test topology exists
    When I apply command "set router isis fast-reroute backup-as-primary" in namespace "s"
    And I run "clear isis spf" in namespace "s"
    Then kernel route "10.0.0.6" in namespace "s" should eventually contain "encap mpls"
    And ping from "s" to "10.0.0.6" should succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "s"
    And I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b1"
    And I stop zebra-rs in namespace "b2"
    And I stop zebra-rs in namespace "c"
    And I stop zebra-rs in namespace "d"
    And I delete namespace "s"
    And I delete namespace "a"
    And I delete namespace "b1"
    And I delete namespace "b2"
    And I delete namespace "c"
    And I delete namespace "d"
    Then the test environment should be clean

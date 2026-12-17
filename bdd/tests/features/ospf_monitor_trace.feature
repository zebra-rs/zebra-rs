@serial
@ospf_monitor_trace
Feature: monitor ospf / ospfv3 — a monitor traces OSPF for as long as it runs
  As a network operator
  I want to watch OSPF's adjacencies and packets without changing the configuration
  So that what I trace goes to me, not to the log, and stops when I do

  `vtyctl monitor --trace --proto ospf|ospfv3` (the vty's `monitor ospf …`,
  `monitor ospfv3 …`) opens a trace gate of that version for as long as the
  client is there: the events are made where the configuration traces
  nothing, sent to the monitors, and kept out of the daemon log.
  `tests/scripts/monitor_to_file.sh` runs a monitor with its output in a
  file and stops it when the file is removed: that is how a scenario makes
  the client go.

  Test Topology:
  ```
  ┌──────────────┐ 10.0.12.0/30      ┌──────────────┐
  │      r1      │ 2001:db8:12::/64  │      r2      │
  │   1.1.1.1    ├───────────────────┤   2.2.2.2    │
  │ OSPFv2, v3   │                   │ OSPFv2, v3   │
  └──────────────┘                   └──────────────┘
  ```

  On r1, monitors:
  - plain: `--category fsm`, opens nothing; it shows what is made, of either version
  - v2: `--trace --proto ospf --category fsm`, opens the OSPFv2 gate only
  - hello: `--trace --proto ospfv3 --category packet --packet hello --direction receive`

  Config files:
  - r1-1.yaml, r2.yaml: OSPFv2 and OSPFv3 on the link, no `tracing`.
  - r1-2.yaml: r1 with the link out of both areas.

  Scenario: A monitor traces OSPFv2, with no config change, and the log has none of it
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I connect namespace "r1" interface "r1-r2" to namespace "r2" interface "r2-r1"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r2.yaml" to namespace "r2"
    And I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/ospf_monitor_trace.plain --category fsm" in namespace "r1"
    And I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/ospf_monitor_trace.v2 --trace --proto ospf --category fsm" in namespace "r1"
    And I apply config "r1-1.yaml" to namespace "r1"
    Then show command "show ospf neighbor" in namespace "r1" should eventually contain "Full"
    And show command "show ospfv3 neighbor" in namespace "r1" should eventually contain "Full"
    And command "cat /tmp/ospf_monitor_trace.v2" in namespace "r1" should eventually contain "-> Full"
    And command "cat /tmp/ospf_monitor_trace.plain" in namespace "r1" should eventually contain "ospf fsm: [NFSM:State]"
    # The v3 adjacency is Full too, but no one opened its gate: the proto
    # field tells the versions apart.
    And command "cat /tmp/ospf_monitor_trace.plain" in namespace "r1" should not contain "ospfv3 fsm"
    And the zebra-rs log in namespace "r1" should not contain "[NFSM:State]"
    And show command "show running-config" in namespace "r1" should not contain "tracing"

  Scenario: A monitor traces OSPFv3 packets of a type and a direction
    Given the test topology exists
    When I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/ospf_monitor_trace.hello --trace --proto ospfv3 --category packet --packet hello --direction receive" in namespace "r1"
    Then command "cat /tmp/ospf_monitor_trace.hello" in namespace "r1" should eventually contain "ospfv3 packet: [Hello:Recv] on r1-r2"
    And command "cat /tmp/ospf_monitor_trace.hello" in namespace "r1" should not contain "[Hello:Send]"
    And command "cat /tmp/ospf_monitor_trace.hello" in namespace "r1" should not contain "ospf packet:"
    And the zebra-rs log in namespace "r1" should not contain "[Hello:Recv]"

  Scenario: When the monitor goes, its gate closes
    Given the test topology exists
    When I execute "rm -f /tmp/ospf_monitor_trace.v2 /tmp/ospf_monitor_trace.hello" in namespace "r1"
    And I wait 2 seconds
    And I execute "truncate -s 0 /tmp/ospf_monitor_trace.plain" in namespace "r1"
    And I apply config "r1-2.yaml" to namespace "r1"
    And I wait 2 seconds
    Then show command "show ospf neighbor" in namespace "r1" should not contain "Full"
    When I apply config "r1-1.yaml" to namespace "r1"
    Then show command "show ospf neighbor" in namespace "r1" should eventually contain "Full"
    And show command "show ospfv3 neighbor" in namespace "r1" should eventually contain "Full"
    And command "cat /tmp/ospf_monitor_trace.plain" in namespace "r1" should not contain "[NFSM:State]"

  # The plain monitor was there all along: a new trace opens a gate again,
  # and it shows what is made. Without this the scenario above would pass
  # with a plain monitor that had stopped.
  Scenario: A monitor of OSPFv3 opens its gate
    Given the test topology exists
    When I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/ospf_monitor_trace.v3 --trace --proto ospfv3 --category fsm" in namespace "r1"
    And I wait 2 seconds
    And I apply config "r1-2.yaml" to namespace "r1"
    And I wait 2 seconds
    Then show command "show ospfv3 neighbor" in namespace "r1" should not contain "Full"
    When I apply config "r1-1.yaml" to namespace "r1"
    Then show command "show ospfv3 neighbor" in namespace "r1" should eventually contain "Full"
    And command "cat /tmp/ospf_monitor_trace.v3" in namespace "r1" should eventually contain "-> Full"
    And command "cat /tmp/ospf_monitor_trace.plain" in namespace "r1" should eventually contain "ospfv3 fsm: [NFSM:State]"
    And command "cat /tmp/ospf_monitor_trace.plain" in namespace "r1" should not contain "ospf fsm:"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/ospf_monitor_trace.plain /tmp/ospf_monitor_trace.v2 /tmp/ospf_monitor_trace.hello /tmp/ospf_monitor_trace.v3" in namespace "r1"
    And I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

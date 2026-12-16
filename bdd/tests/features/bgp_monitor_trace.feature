@serial
@bgp_monitor_trace
Feature: monitor bgp — a monitor traces a neighbor for as long as it runs
  As a network operator
  I want to watch a BGP neighbor's session without changing the configuration
  So that what I trace goes to me, not to the log, and stops when I do

  `vtyctl monitor --trace` (the vty's `monitor bgp …`) opens a trace gate for
  as long as the client is there: the events are made where the
  configuration traces nothing, sent to the monitors, and kept out of the
  daemon log. `tests/scripts/monitor_to_file.sh` runs a monitor with its
  output in a file and stops it when the file is removed: that is how a
  scenario makes the client go.

  Test Topology:
  ```
  ┌─────────────────────────────────────────┐
  │                   br0                   │
  └─────────────┬───────────────┬───────────┘
                │               │
           ┌────┴────┐     ┌────┴────┐
           │   z1    │     │   z2    │
           │ AS65001 │     │ AS65002 │
           │192.168. │     │192.168. │
           │  0.1/24 │     │  0.2/24 │
           └─────────┘     └─────────┘
  ```

  On z1, two monitors:
  - trace: `--trace --proto bgp --category fsm --peer 192.168.0.2`, opens the gate
  - plain: `--proto bgp --category fsm`, opens nothing; it shows what is made

  Scenario: A monitor traces the session, with no config change, and the log has none of it
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z2-1.yaml" to namespace "z2"
    And I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/bgp_monitor_trace.plain --proto bgp --category fsm" in namespace "z1"
    And I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/bgp_monitor_trace.fsm --trace --proto bgp --category fsm --peer 192.168.0.2" in namespace "z1"
    And I apply config "z1-1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And command "cat /tmp/bgp_monitor_trace.fsm" in namespace "z1" should eventually contain "to=Established"
    And command "cat /tmp/bgp_monitor_trace.plain" in namespace "z1" should eventually contain "to=Established"
    And the zebra-rs log in namespace "z1" should not contain "FSM transition"
    And show command "show running-config" in namespace "z1" should not contain "tracing"

  Scenario: When the monitor goes, its gate closes
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_monitor_trace.fsm" in namespace "z1"
    And I wait 2 seconds for BGP to operate
    And I execute "truncate -s 0 /tmp/bgp_monitor_trace.plain" in namespace "z1"
    And I apply config "z1-2.yaml" to namespace "z1"
    And I wait 1 seconds for BGP to operate
    Then BGP session in "z2" to "192.168.0.1" should not be "Established"
    When I apply config "z1-1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And command "cat /tmp/bgp_monitor_trace.plain" in namespace "z1" should not contain "FSM transition"

  # The plain monitor was there all along: a new trace opens the gate again,
  # and it shows what is made. Without this the scenario above would pass
  # with a plain monitor that had stopped.
  Scenario: Another monitor opens the gate again
    Given the test topology exists
    When I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/bgp_monitor_trace.fsm2 --trace --proto bgp --category fsm" in namespace "z1"
    And I apply config "z1-2.yaml" to namespace "z1"
    And I wait 1 seconds for BGP to operate
    Then BGP session in "z2" to "192.168.0.1" should not be "Established"
    When I apply config "z1-1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And command "cat /tmp/bgp_monitor_trace.fsm2" in namespace "z1" should eventually contain "to=Established"
    And command "cat /tmp/bgp_monitor_trace.plain" in namespace "z1" should eventually contain "to=Established"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_monitor_trace.plain /tmp/bgp_monitor_trace.fsm /tmp/bgp_monitor_trace.fsm2" in namespace "z1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

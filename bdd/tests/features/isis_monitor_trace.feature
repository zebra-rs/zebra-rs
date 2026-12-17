@serial
@isis_monitor_trace
Feature: monitor isis — a monitor traces IS-IS for as long as it runs
  As a network operator
  I want to watch IS-IS adjacencies, PDUs and LSPs without changing the configuration
  So that what I trace goes to me, not to the log, and stops when I do

  `vtyctl monitor --trace --proto isis` (the vty's `monitor isis …`) opens
  an IS-IS trace gate for as long as the client is there: the events are
  made where the configuration traces nothing, sent to the monitors, and
  kept out of the daemon log. `tests/scripts/monitor_to_file.sh` runs a
  monitor with its output in a file and stops it when the file is
  removed: that is how a scenario makes the client go.

  Test Topology:
  ```
  ┌──────────────┐ 10.0.12.0/30      ┌──────────────┐
  │      r1      ├───────────────────┤      r2      │
  │ IS-IS L2     │  point-to-point   │ IS-IS L2     │
  └──────────────┘                   └──────────────┘
  ```

  On r1, monitors:
  - plain: `--category fsm`, opens nothing; it shows what is made
  - fsm: `--trace --proto isis --category fsm`
  - hello: `--trace --proto isis --category packet --packet hello --direction receive`
  - event: `--trace --proto isis --category event`

  Config files:
  - r1-1.yaml, r2.yaml: IS-IS on the link, no `tracing`.
  - r1-2.yaml: r1 with the link out of IS-IS.

  Scenario: A monitor traces the IS-IS adjacency, with no config change, and the log has none of it
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I connect namespace "r1" interface "r1-r2" to namespace "r2" interface "r2-r1"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r2.yaml" to namespace "r2"
    And I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/isis_monitor_trace.plain --category fsm" in namespace "r1"
    And I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/isis_monitor_trace.fsm --trace --proto isis --category fsm" in namespace "r1"
    And I apply config "r1-1.yaml" to namespace "r1"
    Then show command "show isis neighbor" in namespace "r1" should eventually contain "Up"
    And command "cat /tmp/isis_monitor_trace.fsm" in namespace "r1" should eventually contain "isis fsm: [NBR] Adjacency set"
    And command "cat /tmp/isis_monitor_trace.plain" in namespace "r1" should eventually contain "isis fsm: [NBR] Adjacency set"
    And the zebra-rs log in namespace "r1" should not contain "[NBR] Adjacency set"
    And show command "show running-config" in namespace "r1" should not contain "tracing"

  Scenario: A monitor traces IS-IS PDUs of a type and a direction
    Given the test topology exists
    When I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/isis_monitor_trace.hello --trace --proto isis --category packet --packet hello --direction receive" in namespace "r1"
    Then command "cat /tmp/isis_monitor_trace.hello" in namespace "r1" should eventually contain "isis packet: [Hello P2P:Recv] on link r1-r2"
    And command "cat /tmp/isis_monitor_trace.hello" in namespace "r1" should not contain "[P2P Hello:Send]"
    And the zebra-rs log in namespace "r1" should not contain "[Hello P2P:Recv]"

  Scenario: When the monitor goes, its gate closes
    Given the test topology exists
    When I execute "rm -f /tmp/isis_monitor_trace.fsm /tmp/isis_monitor_trace.hello" in namespace "r1"
    And I wait 2 seconds
    And I execute "truncate -s 0 /tmp/isis_monitor_trace.plain" in namespace "r1"
    And I apply config "r1-2.yaml" to namespace "r1"
    And I wait 2 seconds
    Then show command "show isis neighbor" in namespace "r1" should not contain "Up"
    When I apply config "r1-1.yaml" to namespace "r1"
    Then show command "show isis neighbor" in namespace "r1" should eventually contain "Up"
    And command "cat /tmp/isis_monitor_trace.plain" in namespace "r1" should not contain "[NBR]"

  # The plain monitor was there all along: a new trace opens a gate again,
  # and it shows what is made. Without this the scenario above would pass
  # with a plain monitor that had stopped.
  Scenario: A new monitor opens the gates again, and an event monitor sees LSPs made
    Given the test topology exists
    When I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/isis_monitor_trace.fsm2 --trace --proto isis --category fsm" in namespace "r1"
    And I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/isis_monitor_trace.event --trace --proto isis --category event" in namespace "r1"
    And I wait 2 seconds
    And I apply config "r1-2.yaml" to namespace "r1"
    And I wait 2 seconds
    Then show command "show isis neighbor" in namespace "r1" should not contain "Up"
    When I apply config "r1-1.yaml" to namespace "r1"
    Then show command "show isis neighbor" in namespace "r1" should eventually contain "Up"
    And command "cat /tmp/isis_monitor_trace.fsm2" in namespace "r1" should eventually contain "isis fsm: [NBR] Adjacency set"
    And command "cat /tmp/isis_monitor_trace.plain" in namespace "r1" should eventually contain "isis fsm: [NBR] Adjacency set"
    And command "cat /tmp/isis_monitor_trace.event" in namespace "r1" should eventually contain "isis event: [LspOriginate]"
    And command "cat /tmp/isis_monitor_trace.event" in namespace "r1" should not contain "[NBR]"
    And the zebra-rs log in namespace "r1" should not contain "[LspOriginate]"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/isis_monitor_trace.plain /tmp/isis_monitor_trace.fsm /tmp/isis_monitor_trace.hello /tmp/isis_monitor_trace.fsm2 /tmp/isis_monitor_trace.event" in namespace "r1"
    And I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

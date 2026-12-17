@serial
@rib_monitor_trace
Feature: monitor rib / fib — a monitor traces the RIB and the FIB for as long as it runs
  As a network operator
  I want to watch what the RIB and the FIB do without changing the configuration
  So that what I trace goes to me, not to the log, and stops when I do

  `vtyctl monitor --trace --proto rib|fib` (the vty's `monitor rib …`,
  `monitor fib …`) opens a trace gate of `system tracing` for as long as
  the client is there: the events are made where the configuration traces
  nothing, sent to the monitors, and kept out of the daemon log.
  `tests/scripts/monitor_to_file.sh` runs a monitor with its output in a
  file and stops it when the file is removed: that is how a scenario makes
  the client go.

  One namespace, r1. Its links are dummies the scenarios make: each new
  link is a `link_add` line of `rib interface`.

  On r1, monitors:
  - plain: `--proto rib --category interface`, opens nothing; it shows what is made
  - interface: `--trace --proto rib --category interface`
  - route: `--trace --proto fib --category route`

  Config files:
  - r1.yaml: an address on d0 and a static IPv6 route through it, no `tracing`.

  Scenario: A monitor traces RIB interfaces, with no config change, and the log has none of it
    Given a clean test environment
    When I create namespace "r1"
    And I start zebra-rs in namespace "r1"
    And I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/rib_monitor_trace.plain --proto rib --category interface" in namespace "r1"
    And I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/rib_monitor_trace.interface --trace --proto rib --category interface" in namespace "r1"
    And I wait 2 seconds
    And I execute "ip link add d0 type dummy" in namespace "r1"
    And I execute "ip link set d0 up" in namespace "r1"
    Then command "cat /tmp/rib_monitor_trace.interface" in namespace "r1" should eventually contain "rib interface: link_add: ifindex"
    And command "cat /tmp/rib_monitor_trace.interface" in namespace "r1" should eventually contain "name d0"
    And command "cat /tmp/rib_monitor_trace.plain" in namespace "r1" should eventually contain "name d0"
    And the zebra-rs log in namespace "r1" should not contain "link_add:"
    And show command "show running-config" in namespace "r1" should not contain "tracing"

  Scenario: A monitor traces the routes sent to the kernel
    Given the test topology exists
    When I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/rib_monitor_trace.route --trace --proto fib --category route" in namespace "r1"
    And I wait 2 seconds
    And I apply config "r1.yaml" to namespace "r1"
    Then command "ip -6 route show 2001:db8:99::/64" in namespace "r1" should eventually contain "via 2001:db8:1::2"
    And command "cat /tmp/rib_monitor_trace.route" in namespace "r1" should eventually contain "fib route: [IPv6 route_add_uni] prefix=2001:db8:99::"
    # A FIB monitor opens no RIB gate.
    And command "cat /tmp/rib_monitor_trace.route" in namespace "r1" should not contain "rib route"
    And the zebra-rs log in namespace "r1" should not contain "route_add_uni"

  Scenario: When the monitor goes, its gate closes
    Given the test topology exists
    When I execute "rm -f /tmp/rib_monitor_trace.interface /tmp/rib_monitor_trace.route" in namespace "r1"
    And I wait 2 seconds
    And I execute "truncate -s 0 /tmp/rib_monitor_trace.plain" in namespace "r1"
    And I execute "ip link add d1 type dummy" in namespace "r1"
    And I wait 2 seconds
    Then command "ip link show d1" in namespace "r1" should eventually contain "d1"
    And command "cat /tmp/rib_monitor_trace.plain" in namespace "r1" should not contain "link_add"

  # The plain monitor was there all along: a new trace opens the gate
  # again, and it shows what is made. Without this the scenario above
  # would pass with a plain monitor that had stopped.
  Scenario: A new monitor opens the gate again
    Given the test topology exists
    When I spawn "timeout 300 tests/scripts/monitor_to_file.sh /tmp/rib_monitor_trace.interface2 --trace --proto rib --category interface" in namespace "r1"
    And I wait 2 seconds
    And I execute "ip link add d2 type dummy" in namespace "r1"
    Then command "cat /tmp/rib_monitor_trace.interface2" in namespace "r1" should eventually contain "name d2"
    And command "cat /tmp/rib_monitor_trace.plain" in namespace "r1" should eventually contain "name d2"
    And command "cat /tmp/rib_monitor_trace.plain" in namespace "r1" should not contain "name d1"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/rib_monitor_trace.plain /tmp/rib_monitor_trace.interface /tmp/rib_monitor_trace.route /tmp/rib_monitor_trace.interface2" in namespace "r1"
    And I stop zebra-rs in namespace "r1"
    And I delete namespace "r1"
    Then the test environment should be clean

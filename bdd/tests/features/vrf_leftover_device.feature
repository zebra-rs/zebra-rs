@serial
@vrf_leftover_device
Feature: A VRF device an earlier run left is zebra-rs's own
  As a network operator
  I want a daemon that starts after one that was killed to end up with
  the VRFs of its configuration and no others
  So that a crash does not leave a VRF missing, an interface in a VRF
  nothing configures, or a device no later stop removes.

  A daemon that is killed leaves its VRF devices in the kernel, each
  with its table and its interfaces. Every VRF device of the host is
  taken as zebra-rs's own:

  - Its table is not given to another VRF while it is there.
  - If the configuration names it, it is used as it is, with its table,
    and it goes when the daemon is asked to stop, like one made in this
    run.
  - If no configuration names it by the time the leftovers of the
    earlier run are swept, it is removed. Its interfaces are back in
    the global table then.

  Topology: hv is a host behind v1, hg a host behind g1. g1 is always
  in the global table; v1 is where the configuration puts it.

      hv eth0 ---- v1 z1 g1 ---- eth0 hg
      10.0.30.10   10.0.30.1  10.0.20.1   10.0.20.10

  hv reaches hg only when v1 is in the global table: the table of a VRF
  has no route to hg and ends in an unreachable default.

  Config files:
  - blue.yaml: VRF blue with v1.
  - green.yaml: VRF green with v1; blue is not named.
  - green-teal.yaml: green.yaml and VRF teal, which has no interface.
  - blue-teal.yaml: blue.yaml and VRF teal.
  - none.yaml: no VRF; v1 is in the global table.

  Scenario: Setup a router with an interface in VRF blue, and kill it
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "hv"
    And I create namespace "hg"
    And I connect namespace "z1" interface "v1" to namespace "hv" interface "eth0"
    And I connect namespace "z1" interface "g1" to namespace "hg" interface "eth0"
    And I execute "ip addr add 10.0.30.10/24 dev eth0" in namespace "hv"
    And I execute "ip route add default via 10.0.30.1" in namespace "hv"
    And I execute "ip addr add 10.0.20.10/24 dev eth0" in namespace "hg"
    And I execute "ip route add default via 10.0.20.1" in namespace "hg"
    And I start zebra-rs in namespace "z1"
    And I apply config "blue.yaml" to namespace "z1"
    Then ping from "hv" to "10.0.30.1" should eventually succeed
    And command "ip -d link show type vrf" in namespace "z1" should eventually contain "vrf table 1"
    And command "ip -o link show v1" in namespace "z1" should eventually contain "master blue"
    # Killed: nothing is cleaned up.
    When I stop zebra-rs in namespace "z1"
    Then command "ip -d link show type vrf" in namespace "z1" should eventually contain "blue"
    And command "ip -o link show v1" in namespace "z1" should eventually contain "master blue"

  # Table 1 is blue's for as long as its device is there, so green is
  # made in the next one. The sweep is 20 seconds away: green is there
  # long before blue goes.
  #
  # A kernel with `net.vrf.strict_mode` refuses a second VRF on a table;
  # one without the knob puts it there without a word. The daemon turns
  # the knob on when it starts, and it is turned off again here, so that
  # it is the daemon that keeps green off blue's table.
  Scenario: A VRF the next start names is made beside the one that was left
    Given the test topology exists
    When I start zebra-rs in namespace "z1" sweeping leftovers after 20 seconds
    And I execute "sysctl -w net.vrf.strict_mode=0" in namespace "z1"
    And I apply config "green.yaml" to namespace "z1"
    Then I wait for interface "green" in namespace "z1"
    And command "ip -d link show green" in namespace "z1" should eventually contain "vrf table 2"
    And command "ip -o link show v1" in namespace "z1" should eventually contain "master green"
    And ping from "hv" to "10.0.30.1" should eventually succeed

  # Nothing named blue by the sweep. Its unreachable default goes with
  # it, and its table is free: the next VRF made is given it. The daemon's
  # own list of interfaces has green's device and no longer blue's.
  Scenario: The device no configuration names is removed at the sweep
    Given the test topology exists
    Then command "ip -d link show type vrf" in namespace "z1" should eventually not contain "blue"
    And command "ip route show table all" in namespace "z1" should eventually not contain "unreachable default table 1 metric"
    And command "ip -d link show type vrf" in namespace "z1" should eventually contain "green"
    And command "ip -o link show v1" in namespace "z1" should eventually contain "master green"
    And show command "show interface brief" in namespace "z1" should eventually contain "green"
    And show command "show interface brief" in namespace "z1" should eventually not contain "blue"
    When I apply config "green-teal.yaml" to namespace "z1"
    Then I wait for interface "teal" in namespace "z1"
    And command "ip -d link show teal" in namespace "z1" should eventually contain "vrf table 1"

  # The daemon is killed with v1 in VRF blue, and the next start has v1
  # in the global table. Until blue goes v1 is a member of it, and hv's
  # packet for hg is looked up in blue's table.
  Scenario: An interface of a VRF that was left is back in the global table
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I apply config "blue.yaml" to namespace "z1"
    Then command "ip -o link show v1" in namespace "z1" should eventually contain "master blue"
    When I stop zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z1" sweeping leftovers after 5 seconds
    And I apply config "none.yaml" to namespace "z1"
    Then command "ip -d link show type vrf" in namespace "z1" should eventually not contain "blue"
    And command "ip -o link show v1" in namespace "z1" should eventually not contain "master"
    And command "ip route show table all" in namespace "z1" should eventually not contain "unreachable default"
    And command "ip route show" in namespace "z1" should eventually contain "10.0.30.0/24 dev v1"
    And show command "show ip route" in namespace "z1" should eventually contain "10.0.30.0/24"
    And ping from "hv" to "10.0.20.10" should eventually succeed

  # The device is the one the killed daemon made. The sweep passes and it
  # stays, since the configuration names it. Asked to stop (SIGINT, as
  # its service does it), the daemon takes it away as one it made itself.
  Scenario: A VRF that was left and is named again goes when the daemon is stopped
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I apply config "blue.yaml" to namespace "z1"
    Then command "ip -o link show v1" in namespace "z1" should eventually contain "master blue"
    When I stop zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z1" sweeping leftovers after 5 seconds
    And I apply config "blue.yaml" to namespace "z1"
    Then show command "show ip route vrf blue" in namespace "z1" should eventually contain "10.0.30.0/24"
    When I wait 10 seconds
    Then command "ip -d link show type vrf" in namespace "z1" should eventually contain "blue"
    And command "ip -o link show v1" in namespace "z1" should eventually contain "master blue"
    And command "ip route show vrf blue" in namespace "z1" should eventually contain "unreachable default metric 4278198272"
    And ping from "hv" to "10.0.30.1" should eventually succeed
    When I execute "tests/scripts/interrupt_daemon.sh" in namespace "z1"
    Then command "ip -d link show type vrf" in namespace "z1" should eventually not contain "blue"
    And command "ip route show table all" in namespace "z1" should eventually not contain "unreachable default"
    And command "ip -o link show v1" in namespace "z1" should eventually not contain "master"

  # The sweep is two minutes away when the daemon is asked to stop. What
  # it would have removed then, it removes now: a stop leaves no VRF
  # device behind.
  Scenario: A daemon stopped before the sweep takes the device that was left with it
    Given the test topology exists
    When I start zebra-rs in namespace "z1"
    And I apply config "blue.yaml" to namespace "z1"
    Then command "ip -o link show v1" in namespace "z1" should eventually contain "master blue"
    When I stop zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I apply config "none.yaml" to namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually contain "10.0.20.0/24"
    And command "ip -d link show type vrf" in namespace "z1" should eventually contain "blue"
    When I execute "tests/scripts/interrupt_daemon.sh" in namespace "z1"
    Then command "ip -d link show type vrf" in namespace "z1" should eventually not contain "blue"
    And command "ip route show table all" in namespace "z1" should eventually not contain "unreachable default"
    And command "ip -o link show v1" in namespace "z1" should eventually not contain "master"

  # The namespace has no VRF device when the daemon starts. One made
  # behind its back then holds the table it gives out first. The kernel
  # refuses a second VRF on that table, and the daemon takes the next.
  # The table is not held against the daemon's own VRFs for good: with
  # the device gone, the next VRF is given it.
  Scenario: A table the kernel refuses is passed over
    Given the test topology exists
    When I execute "tests/scripts/vrf_devices_del.sh" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I execute "ip link add amber type vrf table 1" in namespace "z1"
    And I execute "ip link set amber up" in namespace "z1"
    And I apply config "blue.yaml" to namespace "z1"
    Then I wait for interface "blue" in namespace "z1"
    And command "ip -d link show blue" in namespace "z1" should eventually contain "vrf table 2"
    And command "ip -o link show v1" in namespace "z1" should eventually contain "master blue"
    And ping from "hv" to "10.0.30.1" should eventually succeed
    When I execute "ip link del amber" in namespace "z1"
    And I apply config "blue-teal.yaml" to namespace "z1"
    Then I wait for interface "teal" in namespace "z1"
    And command "ip -d link show teal" in namespace "z1" should eventually contain "vrf table 1"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I delete namespace "z1"
    And I delete namespace "hv"
    And I delete namespace "hg"
    Then the test environment should be clean

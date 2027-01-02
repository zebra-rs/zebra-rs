@serial
@vrf_unreachable_default
Feature: A VRF's IPv4 and IPv6 tables end in an unreachable default
  As a network operator
  I want a destination a VRF has no route for to be unreachable in that VRF
  So that a packet of the VRF is not forwarded by the global table, and
  a session bound to the VRF is not made through it.

  The kernel looks a VRF's packet up by its rules: the VRF's table is
  one, the main table a later one. A destination the VRF's table has no
  route for is looked up in the main table next. zebra-rs therefore puts
  `unreachable default metric 4278198272` at the bottom of every VRF's
  IPv4 and IPv6 table: the lookup ends there, and the sender is told. The metric
  is the highest a route is given, so any route of the VRF is taken
  before it, a default route of its own included.

  What lets SRv6 routes of the VRF forward all the same is in
  `bgp_vrf_srv6_throw.feature`.

  Topology: hv is a host of VRF blue, hg a host of the global table. z1
  forwards for both.

      hv eth0 ---- v1 [VRF blue] z1 g1 ---- eth0 hg
      10.0.30.10        10.0.30.1  10.0.20.1        10.0.20.10
      2001:db8:30::10        30::1  20::1      2001:db8:20::10

  The global table of z1 is given a route back to hv's network by hand,
  through v1. With it a packet from hv to hg that the global table
  forwarded would be answered, and the ping would succeed: what stops it
  is the VRF's table alone.

  VRF red is made by hand, with table 1500, before the daemon starts.
  The daemon takes it as it is, with its table, and takes it away when
  it stops, like the VRF it made itself: every VRF device is its own.

  Config files:
  - z1.yaml: VRF blue with v1, VRF red, g1 in the global table.
  - z1-default.yaml: the same, with a default route of its own in VRF blue.
  - z1-novrf.yaml: no VRF blue; v1 is in the global table.

  Scenario: Setup a router with a host in a VRF and a host in the global table
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "hv"
    And I create namespace "hg"
    And I connect namespace "z1" interface "v1" to namespace "hv" interface "eth0"
    And I connect namespace "z1" interface "g1" to namespace "hg" interface "eth0"
    And I execute "ip addr add 10.0.30.10/24 dev eth0" in namespace "hv"
    And I execute "ip route add default via 10.0.30.1" in namespace "hv"
    And I execute "ip addr add 2001:db8:30::10/64 dev eth0 nodad" in namespace "hv"
    And I execute "ip -6 route add default via 2001:db8:30::1" in namespace "hv"
    And I execute "ip addr add 10.0.20.10/24 dev eth0" in namespace "hg"
    And I execute "ip route add default via 10.0.20.1" in namespace "hg"
    And I execute "ip addr add 2001:db8:20::10/64 dev eth0 nodad" in namespace "hg"
    And I execute "ip -6 route add default via 2001:db8:20::1" in namespace "hg"
    And I execute "ip link add red type vrf table 1500" in namespace "z1"
    And I execute "ip link set red up" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I apply config "z1.yaml" to namespace "z1"
    Then ping from "hv" to "10.0.30.1" should eventually succeed
    And ping from "hg" to "10.0.20.1" should eventually succeed
    And command "ip route show vrf blue" in namespace "z1" should eventually contain "10.0.30.0/24 dev v1"
    # The way back to hv from the global table.
    When I execute "ip route add 10.0.30.0/24 dev v1" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:30::/64 dev v1" in namespace "z1"
    Then ping from "z1" to "10.0.20.10" should eventually succeed
    And ping from "z1" to "2001:db8:20::10" should eventually succeed
    And ping from "hv" to "2001:db8:30::1" should eventually succeed

  Scenario: The IPv4 table of a VRF ends in an unreachable default
    Given the test topology exists
    Then command "ip route show vrf blue" in namespace "z1" should eventually contain "unreachable default metric 4278198272"
    # A VRF the daemon found in the kernel has it as one it made.
    And command "ip route show table 1500" in namespace "z1" should eventually contain "unreachable default metric 4278198272"
    # It is the kernel's route, not one of the RIB: the VRF's routes are
    # shown, and no default route among them.
    And show command "show ip route vrf blue" in namespace "z1" should eventually contain "10.0.30.0/24"
    And show command "show ip route vrf blue" in namespace "z1" should not contain "0.0.0.0/0"

  Scenario: The IPv6 table of a VRF ends in an unreachable default too
    Given the test topology exists
    Then command "ip -6 route show vrf blue" in namespace "z1" should eventually contain "2001:db8:30::/64 dev v1"
    And command "ip -6 route show vrf blue" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    And command "ip -6 route show table 1500" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    And show command "show ipv6 route vrf blue" in namespace "z1" should eventually contain "2001:db8:30::/64"
    And show command "show ipv6 route vrf blue" in namespace "z1" should not contain "::/0"

  # hg is a destination of the global table only. Without the
  # unreachable default hv's packet is forwarded there and answered.
  Scenario: A packet of the VRF for a destination it has no route for is not forwarded
    Given the test topology exists
    Then command "tests/scripts/ping_once.sh 10.0.20.10" in namespace "hv" should eventually contain "From 10.0.30.1 icmp_seq=1 Destination Host Unreachable"
    And command "tests/scripts/ping_once.sh 10.0.20.10" in namespace "hv" should not contain "1 received"
    And command "tests/scripts/ping_once.sh 2001:db8:20::10" in namespace "hv" should eventually contain "From 2001:db8:30::1 icmp_seq=1 Destination unreachable: No route"
    And command "tests/scripts/ping_once.sh 2001:db8:20::10" in namespace "hv" should not contain "1 received"

  # A default route of the VRF has the same prefix and a lower metric:
  # the kernel holds both and takes the VRF's own. Taking the VRF's own
  # away leaves the unreachable default where it was.
  Scenario: A default route of the VRF is taken before the unreachable default
    Given the test topology exists
    When I apply config "z1-default.yaml" to namespace "z1"
    Then command "ip route show vrf blue" in namespace "z1" should eventually contain "via 10.0.30.10 dev v1 proto zebra"
    And command "ip route get 192.0.2.1 vrf blue" in namespace "z1" should eventually contain "via 10.0.30.10"
    And command "ip route show vrf blue" in namespace "z1" should eventually contain "unreachable default metric 4278198272"
    And show command "show ip route vrf blue" in namespace "z1" should eventually contain "0.0.0.0/0"
    When I apply config "z1.yaml" to namespace "z1"
    Then command "ip route show vrf blue" in namespace "z1" should eventually not contain "proto zebra"
    And command "ip route show vrf blue" in namespace "z1" should eventually contain "unreachable default metric 4278198272"
    And command "tests/scripts/ping_once.sh 10.0.20.10" in namespace "hv" should eventually contain "From 10.0.30.1 icmp_seq=1 Destination Host Unreachable"

  # The kernel does not take the route out with the VRF's device: it goes
  # through none of the VRF's interfaces. The table id is handed out
  # again, so the daemon takes it out. VRF blue was the first the daemon
  # made, in table 1. With v1 in the global table, hv reaches hg.
  Scenario: A deleted VRF leaves no unreachable default behind
    Given the test topology exists
    Then command "ip route show table all" in namespace "z1" should eventually contain "unreachable default table 1 metric 4278198272"
    And command "ip -6 route show table all" in namespace "z1" should eventually contain "unreachable default dev lo table 1 metric 4278198272"
    When I apply config "z1-novrf.yaml" to namespace "z1"
    Then command "ip -d link show type vrf" in namespace "z1" should eventually not contain "blue"
    And command "ip route show table all" in namespace "z1" should eventually not contain "unreachable default table 1 metric 4278198272"
    And command "ip -6 route show table all" in namespace "z1" should eventually not contain "unreachable default dev lo table 1 metric 4278198272"
    # VRF red is still there, and so are its routes.
    And command "ip route show table 1500" in namespace "z1" should eventually contain "unreachable default metric 4278198272"
    And command "ip -6 route show table 1500" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    And ping from "hv" to "10.0.20.10" should eventually succeed
    And ping from "hv" to "2001:db8:20::10" should eventually succeed

  Scenario: A VRF made again has its unreachable default again
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then command "ip route show vrf blue" in namespace "z1" should eventually contain "unreachable default metric 4278198272"
    And command "ip -6 route show vrf blue" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    And command "ip route show vrf blue" in namespace "z1" should eventually contain "10.0.30.0/24 dev v1"
    And command "tests/scripts/ping_once.sh 10.0.20.10" in namespace "hv" should eventually contain "From 10.0.30.1 icmp_seq=1 Destination Host Unreachable"

  # The daemon is asked to stop, as its service does it (SIGINT). Its
  # VRFs go with it, and their routes too: the one it made and the one
  # it found in the kernel alike.
  Scenario: A stopped daemon takes its VRFs' routes with it, the one it found in the kernel too
    Given the test topology exists
    Then command "ip -d link show type vrf" in namespace "z1" should eventually contain "blue"
    And command "ip -d link show type vrf" in namespace "z1" should eventually contain "red"
    And command "ip route show table all" in namespace "z1" should eventually contain "unreachable default table 1500 metric 4278198272"
    When I execute "tests/scripts/interrupt_daemon.sh" in namespace "z1"
    Then command "ip -d link show type vrf" in namespace "z1" should eventually not contain "blue"
    And command "ip route show table all" in namespace "z1" should eventually not contain "unreachable default table 1 metric 4278198272"
    And command "ip -d link show type vrf" in namespace "z1" should eventually not contain "red"
    And command "ip route show table all" in namespace "z1" should eventually not contain "unreachable default table 1500 metric 4278198272"
    And command "ip -6 route show table all" in namespace "z1" should eventually not contain "unreachable default dev lo table"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I delete namespace "z1"
    And I delete namespace "hv"
    And I delete namespace "hg"
    Then the test environment should be clean

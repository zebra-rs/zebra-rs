@serial
@isis_redistribute_dhcp
@isis
Feature: IS-IS redistribute dhcp

  `redistribute dhcp` in `router isis` advertises the routes a DHCP lease
  gave, `D` in `show ip route`: those of zebra-rs's own client, a delegated
  prefix among them, and those another program's client installed
  (`proto dhcp`). The instance of a VRF does the same with its own table.

  Test Topology:
  ```
    a ──── b ──── s1 (DHCP and DHCPv6 server)
           │
           c (b's vrf-a)

    b, default instance:  redistribute dhcp metric 20, static metric 40
    b, vrf-a instance:    redistribute dhcp metric 70
  ```

  DHCP routes in b:

  | Route | From |
  |-------|------|
  | 0.0.0.0/0, 10.71.1.0/24 | the lease (classless routes) |
  | 2001:db8:100::/56 | the delegated prefix |
  | 10.71.2.0/24, ::/0 | `ip route add ... proto dhcp` |
  | 10.72.2.0/24, 2001:db8:72:2::/64 | the same, in vrf-a |

  The leased routes have distance 210, so a static one takes them over.

  The kernel routes 10.71.9.0/24 and 2001:db8:71:9::/64 are there to tell
  the two sources apart. A metric seen on a or c is the one configured plus
  the link's 10. Requires dnsmasq on the host.

  Config files:
  - a.yaml, c.yaml: the neighbours of b's two instances.
  - b.yaml: the leases, and `redistribute dhcp` and `redistribute static`.
  - b-static.yaml: b.yaml with static routes to 0.0.0.0/0 and 2001:db8:100::/56.
  - b-policy.yaml: b.yaml with policies that deny the default routes, and metric 50.

  Scenario: The routes of both clients are advertised, and a kernel route is not
    Given a clean test environment
    When I create namespace "a"
    And I create namespace "b"
    And I create namespace "c"
    And I create namespace "s1"
    And I connect namespace "a" interface "ethb" to namespace "b" interface "etha"
    And I connect namespace "c" interface "ethb" to namespace "b" interface "ethc"
    And I connect namespace "s1" interface "srv0" to namespace "b" interface "wan0"
    And I execute "ip addr add fe80::1/64 dev srv0 nodad" in namespace "s1"
    And I execute "sysctl -q -w net.ipv6.conf.all.forwarding=1" in namespace "s1"
    And I execute "tests/scripts/dhcp_server.sh isis_redistribute_dhcp-v4 start srv0 192.0.2.1/24 192.0.2.100 192.0.2.150 120 --dhcp-option=option:classless-static-route,0.0.0.0/0,192.0.2.1,10.71.1.0/24,192.0.2.1" in namespace "s1"
    And I execute "tests/scripts/dhcpv6_server.py isis_redistribute_dhcp-v6 start srv0 --address 2001:db8:1::100 --pd 1=2001:db8:100::/56" in namespace "s1"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I start zebra-rs in namespace "c"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    And I apply config "c.yaml" to namespace "c"
    Then show command "show dhcp client leases" in namespace "b" should eventually contain "State:        bound"
    And show command "show dhcpv6 client leases" in namespace "b" should eventually contain "State:        bound"
    And show command "show isis neighbor" in namespace "a" should eventually contain "Up"
    When I execute "ip route add 10.71.9.0/24 via 10.0.12.1" in namespace "b"
    And I execute "ip -6 route add 2001:db8:71:9::/64 via 2001:db8:12::1" in namespace "b"
    And I execute "ip route add 10.71.2.0/24 via 10.0.12.1 proto dhcp" in namespace "b"
    And I execute "ip -6 route add default via 2001:db8:12::1 metric 1 proto dhcp" in namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "0.0.0.0/0 [115/30]"
    And show command "show ip route" in namespace "a" should eventually contain "10.71.1.0/24 [115/30]"
    And show command "show ip route" in namespace "a" should eventually contain "10.71.2.0/24 [115/30]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:100::/56 [115/30]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "::/0 [115/30]"
    And show command "show ip route" in namespace "b" should contain "K  *> 10.71.9.0/24"
    And show command "show ip route" in namespace "a" should not contain "10.71.9.0/24"
    And show command "show ipv6 route" in namespace "b" should contain "K  *> 2001:db8:71:9::/64"
    And show command "show ipv6 route" in namespace "a" should not contain "2001:db8:71:9::/64"

  Scenario: The instance of a VRF advertises those of its own table
    Given the test topology exists
    Then show command "show isis neighbor" in namespace "c" should eventually contain "Up"
    When I execute "ip route add 10.72.2.0/24 via 10.0.13.1 vrf vrf-a proto dhcp" in namespace "b"
    And I execute "ip -6 route add 2001:db8:72:2::/64 via 2001:db8:13::1 vrf vrf-a proto dhcp" in namespace "b"
    Then show command "show ip route" in namespace "c" should eventually contain "10.72.2.0/24 [115/80]"
    And show command "show ipv6 route" in namespace "c" should eventually contain "2001:db8:72:2::/64 [115/80]"
    And show command "show ip route" in namespace "c" should not contain "10.71."
    And show command "show ip route" in namespace "a" should not contain "10.72."

  Scenario: A static route takes a prefix over
    Given the test topology exists
    When I apply config "b-static.yaml" to namespace "b"
    Then show command "show ip route" in namespace "b" should eventually contain "S  *> 0.0.0.0/0"
    And show command "show ip route" in namespace "a" should eventually contain "0.0.0.0/0 [115/50]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:100::/56 [115/50]"
    # An LSP without the prefix would reach a some seconds later.
    And I wait 10 seconds
    And show command "show ip route" in namespace "a" should contain "0.0.0.0/0 [115/50]"
    And show command "show ipv6 route" in namespace "a" should contain "2001:db8:100::/56 [115/50]"

  Scenario: The DHCP route takes it back
    Given the test topology exists
    When I apply config "b.yaml" to namespace "b"
    Then show command "show ip route" in namespace "b" should eventually contain "D  *> 0.0.0.0/0"
    And show command "show ip route" in namespace "a" should eventually contain "0.0.0.0/0 [115/30]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:100::/56 [115/30]"
    And I wait 10 seconds
    And show command "show ip route" in namespace "a" should contain "0.0.0.0/0 [115/30]"
    And show command "show ipv6 route" in namespace "a" should contain "2001:db8:100::/56 [115/30]"

  Scenario: The policy keeps the default routes in and the metric applies
    Given the test topology exists
    When I apply config "b-policy.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "10.71.1.0/24 [115/60]"
    And show command "show ip route" in namespace "a" should eventually contain "10.71.2.0/24 [115/60]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:100::/56 [115/60]"
    And show command "show ip route" in namespace "a" should eventually not contain "0.0.0.0/0"
    And show command "show ipv6 route" in namespace "a" should eventually not contain "::/0"
    And show command "show ip route" in namespace "b" should contain "D  *> 0.0.0.0/0"
    And show command "show ipv6 route" in namespace "b" should contain "D  *> ::/0"

  Scenario: Without the policy they are advertised again
    Given the test topology exists
    When I apply config "b.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "0.0.0.0/0 [115/30]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "::/0 [115/30]"

  Scenario: A released lease withdraws its routes only
    Given the test topology exists
    Then show command "release dhcp interface wan0" in namespace "b" should contain "Released"
    And show command "release dhcpv6 interface wan0" in namespace "b" should contain "Released"
    And show command "show ip route" in namespace "a" should eventually not contain "0.0.0.0/0"
    And show command "show ip route" in namespace "a" should eventually not contain "10.71.1.0/24"
    And show command "show ipv6 route" in namespace "a" should eventually not contain "2001:db8:100::/56"
    And show command "show ip route" in namespace "a" should contain "10.71.2.0/24 [115/30]"
    And show command "show ipv6 route" in namespace "a" should contain "::/0 [115/30]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I stop zebra-rs in namespace "c"
    And I execute "tests/scripts/dhcp_server.sh isis_redistribute_dhcp-v4 stop" in namespace "s1"
    And I execute "tests/scripts/dhcpv6_server.py isis_redistribute_dhcp-v6 stop" in namespace "s1"
    And I delete namespace "a"
    And I delete namespace "b"
    And I delete namespace "c"
    And I delete namespace "s1"
    Then the test environment should be clean

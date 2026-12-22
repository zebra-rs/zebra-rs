@serial
@bgp_redistribute_dhcp
Feature: BGP redistribute dhcp in the default instance

  `router bgp afi-safi <af> redistribute dhcp` originates the routes a
  DHCP lease gave, `D` in `show ip route`: those of zebra-rs's own client,
  and those another program's client installed (`proto dhcp`). They are one
  source, and not part of `redistribute kernel`.

  Test Topology:
  ```
  s1 (DHCP servers) ──── z1 (AS65001) ──────── z2 (AS65002)
   srv0            wan0   192.168.0.1/24        192.168.0.2/24
                          2001:db8:60::1/64     2001:db8:60::2/64
  ```
  z1 and z2 are on bridge br0, with one session per family.

  DHCP routes in z1:

  | Route | From |
  |-------|------|
  | 0.0.0.0/0, 10.71.1.0/24 | the DHCPv4 lease (classless routes) |
  | 2001:db8:100::/56 | the DHCPv6 lease: a delegated prefix, an unreachable route |
  | 10.71.2.0/24, 2001:db8:71:2::/64 | `ip route add ... proto dhcp` |

  The kernel routes 10.71.9.0/24 and 2001:db8:71:9::/64 are there to tell
  the two sources apart. Requires dnsmasq and python3 on the host.

  Configuration files:
  - z1.yaml: the leases, and `redistribute dhcp` in both families.
  - z1-policy.yaml: the same with a policy that denies the default routes,
    and metric 50.
  - z1-kernel.yaml: `redistribute kernel` in place of `dhcp`.
  - z2.yaml: AS 65002.

  Scenario: Setup topology, the leases and the sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "s1"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I add address "2001:db8:60::1/64" to interface "vz1ns" in namespace "z1"
    And I add address "2001:db8:60::2/64" to interface "vz2ns" in namespace "z2"
    And I connect namespace "s1" interface "srv0" to namespace "z1" interface "wan0"
    And I execute "ip addr add fe80::1/64 dev srv0 nodad" in namespace "s1"
    And I execute "sysctl -q -w net.ipv6.conf.all.forwarding=1" in namespace "s1"
    And I execute "tests/scripts/dhcp_server.sh bgp_redistribute_dhcp-v4 start srv0 192.0.2.1/24 192.0.2.100 192.0.2.150 120 --dhcp-option=option:classless-static-route,0.0.0.0/0,192.0.2.1,10.71.1.0/24,192.0.2.1" in namespace "s1"
    And I execute "tests/scripts/dhcpv6_server.py bgp_redistribute_dhcp-v6 start srv0 --address 2001:db8:1::100 --pd 1=2001:db8:100::/56" in namespace "s1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then show command "show dhcp client leases" in namespace "z1" should eventually contain "State:        bound"
    And show command "show dhcpv6 client leases" in namespace "z1" should eventually contain "State:        bound"
    And BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::2" should eventually be "Established"

  Scenario: The routes of both clients go out, and a kernel route does not
    Given the test topology exists
    When I execute "ip route add 10.71.9.0/24 via 192.168.0.254" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:71:9::/64 via 2001:db8:60::254" in namespace "z1"
    And I execute "ip route add 10.71.2.0/24 via 192.168.0.254 proto dhcp" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:71:2::/64 via 2001:db8:60::254 proto dhcp" in namespace "z1"
    Then BGP route in "z2" should eventually have "0.0.0.0/0"
    And BGP route in "z2" should eventually have "10.71.1.0/24"
    And BGP route in "z2" should eventually have "10.71.2.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:100::/56"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:71:2::/64"
    And show command "show ip route" in namespace "z1" should contain "K  *> 10.71.9.0/24"
    And show command "show ipv6 route" in namespace "z1" should contain "K  *> 2001:db8:71:9::/64"
    And BGP route in "z2" does not have "10.71.9.0/24"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:71:9::/64"

  Scenario: A released lease withdraws its routes only
    Given the test topology exists
    Then show command "release dhcp interface wan0" in namespace "z1" should contain "Released"
    And show command "release dhcpv6 interface wan0" in namespace "z1" should contain "Released"
    And BGP route in "z2" should eventually not have "0.0.0.0/0"
    And BGP route in "z2" should eventually not have "10.71.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:100::/56"
    And BGP route in "z2" has "10.71.2.0/24"
    And show command "show bgp ipv6" in namespace "z2" should contain "2001:db8:71:2::/64"

  Scenario: A new lease brings them back
    Given the test topology exists
    Then show command "renew dhcp interface wan0" in namespace "z1" should contain "Renewing"
    And show command "renew dhcpv6 interface wan0" in namespace "z1" should contain "Renewing"
    And BGP route in "z2" should eventually have "0.0.0.0/0"
    And BGP route in "z2" should eventually have "10.71.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:100::/56"

  Scenario: The policy keeps the default route in and the metric applies
    Given the test topology exists
    When I apply config "z1-policy.yaml" to namespace "z1"
    Then show command "show bgp ipv4 10.71.1.0/24" in namespace "z2" should eventually contain "metric 50"
    And show command "show bgp ipv6 2001:db8:100::/56" in namespace "z2" should eventually contain "metric 50"
    And BGP route in "z2" should eventually not have "0.0.0.0/0"
    And show command "show ip route" in namespace "z1" should contain "0.0.0.0/0 [210/0] via 192.0.2.1, wan0"

  Scenario: redistribute kernel announces none of them
    Given the test topology exists
    When I apply config "z1-kernel.yaml" to namespace "z1"
    Then BGP route in "z2" should eventually have "10.71.9.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:71:9::/64"
    And BGP route in "z2" should eventually not have "10.71.1.0/24"
    And BGP route in "z2" should eventually not have "10.71.2.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:100::/56"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:71:2::/64"
    And BGP route in "z2" does not have "0.0.0.0/0"
    And show command "show dhcp client leases" in namespace "z1" should contain "State:        bound"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I execute "tests/scripts/dhcp_server.sh bgp_redistribute_dhcp-v4 stop" in namespace "s1"
    And I execute "tests/scripts/dhcpv6_server.py bgp_redistribute_dhcp-v6 stop" in namespace "s1"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "s1"
    And I delete bridge "br0"
    Then the test environment should be clean

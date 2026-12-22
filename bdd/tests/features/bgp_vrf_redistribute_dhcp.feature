@serial
@bgp_vrf_redistribute_dhcp
Feature: BGP per-VRF redistribute dhcp to VPNv4 and VPNv6

  `router bgp vrf X afi-safi <af> redistribute dhcp` exports the DHCP
  routes of the VRF's table: those of a lease on an interface in the VRF,
  and those another program's client installed there. A leased default
  route goes to every PE that imports the VRF's route target.

  Test Topology:
  ```
  s1 (DHCP servers) ──── z1 [vrf-blue] ──── VPN iBGP ──── z2 [vrf-blue]
   srv0            wan0   192.168.0.1/24                   192.168.0.2/24
                          2001:db8:60::1/64                2001:db8:60::2/64
  ```
  z1 and z2 are on bridge br0, with a session for VPNv4 and one for VPNv6.
  Requires dnsmasq and python3 on the host.

  Configuration files:
  - z1.yaml: wan0 in vrf-blue (RD 65001:100) with `address dhcp`, `address
    dhcpv6` and `pd`; `redistribute dhcp` in both families of the VRF.
  - z2.yaml: vrf-blue (RD 65001:200), which imports the same route target.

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
    And I execute "tests/scripts/dhcp_server.sh bgp_vrf_redistribute_dhcp-v4 start srv0 192.0.2.1/24 192.0.2.100 192.0.2.150 120 --dhcp-option=option:classless-static-route,0.0.0.0/0,192.0.2.1,10.71.1.0/24,192.0.2.1" in namespace "s1"
    And I execute "tests/scripts/dhcpv6_server.py bgp_vrf_redistribute_dhcp-v6 start srv0 --address 2001:db8:1::100 --pd 1=2001:db8:100::/56" in namespace "s1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then show command "show dhcp client leases" in namespace "z1" should eventually contain "State:        bound"
    And show command "show dhcpv6 client leases" in namespace "z1" should eventually contain "State:        bound"
    And BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::2" should eventually be "Established"

  Scenario: The DHCP routes of the VRF reach the other PE, its connected ones do not
    Given the test topology exists
    When I execute "ip route add 10.71.2.0/24 via 192.0.2.1 vrf vrf-blue proto dhcp" in namespace "z1"
    Then show command "show bgp vpnv4" in namespace "z2" should eventually contain "0.0.0.0/0"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "10.71.1.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should eventually contain "10.71.2.0/24"
    And show command "show bgp vpnv6" in namespace "z2" should eventually contain "2001:db8:100::/56"
    And show command "show bgp vpnv4 10.71.1.0/24" in namespace "z2" should contain "Route Distinguisher: 65001:100"
    And show command "show ip route vrf vrf-blue" in namespace "z1" should contain "192.0.2.0/24"
    And show command "show bgp vpnv4" in namespace "z2" should not contain "192.0.2.0/24"

  Scenario: A released lease withdraws its routes only
    Given the test topology exists
    Then show command "release dhcp interface wan0" in namespace "z1" should contain "Released"
    And show command "release dhcpv6 interface wan0" in namespace "z1" should contain "Released"
    And show command "show bgp vpnv4" in namespace "z2" should eventually not contain "0.0.0.0/0"
    And show command "show bgp vpnv4" in namespace "z2" should eventually not contain "10.71.1.0/24"
    And show command "show bgp vpnv6" in namespace "z2" should eventually not contain "2001:db8:100::/56"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I execute "tests/scripts/dhcp_server.sh bgp_vrf_redistribute_dhcp-v4 stop" in namespace "s1"
    And I execute "tests/scripts/dhcpv6_server.py bgp_vrf_redistribute_dhcp-v6 stop" in namespace "s1"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "s1"
    And I delete bridge "br0"
    Then the test environment should be clean

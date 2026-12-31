@serial
@bgp_d_path
Feature: The D-PATH attribute goes with VPN and EVPN routes alone (RFC 10039)
  As an operator of a PE whose routes come from gateways that use D-PATH
  I want the PE to pass the attribute to other PEs and not to customers,
  because a customer router that knows RFC 10039 treats an IPv4 or IPv6
  route with a D-PATH as withdrawn.

  D-PATH (type 36) lists the domains a route has crossed. It was an unknown
  attribute here, and so was sent on with the route to every neighbor, a CE
  of the VRF among them.

  Test Topology:
  ```
   h1 (EVPN, scripted) ──┐
   h3 (EVPN, scripted) ──┤
   h2 (IPv4, scripted) ──┼── br0 ── z1 ───── ce
   z2 (EVPN client)    ──┘         vrf-blue  AS 65101
      192.168.62.0/24              10.62.0.0/24
  ```

  h1 announces 10.20.0.0/24 as a Type-5 route with the D-PATH
  "6500:2:IPVPN 6500:1:EVPN", through tests/scripts/bgp_evpn_type5_send.py.
  z1 imports it into vrf-blue. h1 has 10.20.1.0/24 too, as h3 has later with
  the D-PATH "6500:1:EVPN": of the two the VRF uses h3's, which crossed fewer
  domains (RFC 10039 section 6.1). h2 announces IPv4 routes, through
  tests/scripts/bgp_attr_inject_send.py: 10.63.1.0/24 without a D-PATH, and
  when /tmp/bgp_d_path.go appears the same route with one, then
  10.63.2.0/24 without.

  Config files (in `bdd/tests/configs/bgp_d_path/`):
  - z1.yaml, z2.yaml, ce.yaml

  Scenario: Setup topology and establish sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.62.1/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.62.2/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.62.3/24" on bridge "br0"
    And I create namespace "h2" with IP "192.168.62.4/24" on bridge "br0"
    And I create namespace "h3" with IP "192.168.62.5/24" on bridge "br0"
    And I create namespace "ce"
    And I connect namespace "ce" interface "pe" to namespace "z1" interface "ce"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "ce"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "ce.yaml" to namespace "ce"
    Then BGP session in "z1" to "192.168.62.3" should eventually be "Established"
    And BGP session in "ce" to "10.62.0.1" should eventually be "Established"
    When I spawn "timeout 600 python3 tests/scripts/bgp_evpn_type5_send.py --d-path 020000196400028000001964000146 192.168.62.1 65000 192.168.62.2 192.168.62.2 10.20.0.0/24 10.20.1.0/24" in namespace "h1"
    And I spawn "timeout 600 python3 tests/scripts/bgp_attr_inject_send.py 192.168.62.1 65064 192.168.62.4 4 192.168.62.4 /tmp/bgp_d_path 10.63.1.0/24 -- 10.63.1.0/24=c0:24:020000196400028000001964000146 10.63.2.0/24" in namespace "h2"
    Then BGP session in "z1" to "192.168.62.2" should eventually be "Established"
    And BGP session in "z1" to "192.168.62.4" should eventually be "Established"

  Scenario: The PE and the PE behind it have the route with its D-PATH
    Given the test topology exists
    Then show command "show bgp evpn" in namespace "z1" should eventually contain "D-PATH: 6500:2:IPVPN 6500:1:EVPN"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "D-PATH: 6500:2:IPVPN 6500:1:EVPN"
    And show command "show bgp vrf vrf-blue 10.20.0.0/24" in namespace "z1" should eventually contain "D-PATH: 6500:2:IPVPN 6500:1:EVPN"

  Scenario: The CE has the route without it
    Given the test topology exists
    Then BGP route in "ce" should eventually have "10.20.0.0/24"
    And BGP route in "ce" has "10.20.0.0/24" without unknown attributes
    And show command "show bgp 10.20.0.0/24" in namespace "ce" should not contain "D-PATH"

  # h1's route is the first the VRF imports and the two tie in every other
  # step, so without the comparison it stays the best one.
  Scenario: The VRF uses the route that crossed the fewest domains
    Given the test topology exists
    Then show command "show bgp vrf vrf-blue 10.20.1.0/24" in namespace "z1" should eventually contain "D-PATH: 6500:2:IPVPN 6500:1:EVPN"
    When I spawn "timeout 600 python3 tests/scripts/bgp_evpn_type5_send.py --d-path 0100001964000146 192.168.62.1 65000 192.168.62.5 192.168.62.5 10.20.1.0/24" in namespace "h3"
    Then show command "show bgp vrf vrf-blue 10.20.1.0/24" in namespace "z1" should eventually contain "Paths: (2 available)"
    And show command "show bgp vrf vrf-blue 10.20.1.0/24" in namespace "z1" should eventually contain "Reason: D-PATH length"
    And command "ip route show vrf vrf-blue 10.20.1.0/24" in namespace "z1" should eventually contain "via 192.168.62.5"

  Scenario: An IPv4 route that comes with a D-PATH is withdrawn
    Given the test topology exists
    Then BGP route in "z1" should eventually have "10.63.1.0/24"
    When I execute "touch /tmp/bgp_d_path.go" in namespace "h2"
    # Sent in the same write, after the route with the D-PATH.
    Then BGP route in "z1" should eventually have "10.63.2.0/24"
    And BGP route in "z1" does not have "10.63.1.0/24"
    And BGP session in "z1" to "192.168.62.4" should be "Established"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_d_path.go" in namespace "h2"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "ce"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete namespace "h2"
    And I delete namespace "h3"
    And I delete namespace "ce"
    And I delete bridge "br0"
    Then the test environment should be clean

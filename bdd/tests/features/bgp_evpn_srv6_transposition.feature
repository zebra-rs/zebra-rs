@bgp_evpn_srv6_transposition
Feature: EVPN over SRv6 SID transposition (RFC 9252 §6)
  As a network operator
  I want zebra-rs to send its EVPN SRv6 L2 Service SIDs transposed, as the
  vendor stacks do, and to put a transposed SID back together
  So that EVPN bridging over SRv6 works between zebra-rs and those PEs

  Two PEs (z1, z2) bridge VNI 10 over SRv6 (the bgp_evpn_srv6_macip
  topology). With `segment-routing srv6 transposition` at its default (on),
  z1's Type-3 carries its End.DT2M (`fcbb:bbbb:1:40::`) as the bare locator
  with the Function in the PMSI Tunnel label (0x40 → 0x004000 = 16384), and
  its Type-2 the End.DT2U (`fcbb:bbbb:1:41::`) with the Function in Label1.
  z2 must rebuild both SIDs, and keep taking the MAC's VNI from the route
  target, not from Label1. Turned off, the SIDs go whole and the label
  fields name no VNI: Implicit NULL in Label1, 0 in the PMSI Tunnel.

  ```
   z1 [br10: vxlan10 + host0]  ══════  z2 [br10: vxlan10]
      LOC1 fcbb:bbbb:1::/48    2001:db8:12::/64   LOC2 fcbb:bbbb:2::/48
  ```

  Scenario: Setup topology and the EVPN session over SRv6
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I connect namespace "z1" interface "z1z2" to namespace "z2" interface "z2z1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    # Enslave each node's config-created vxlan10 to a learning bridge so a
    # local MAC maps to VNI 10. host0 is a plain dummy port: a MAC parked
    # on it is a local host as far as the bridge FDB is concerned.
    And I execute "ip link add br10 type bridge" in namespace "z1"
    And I wait for interface "vxlan10" in namespace "z1"
    And I execute "ip link set vxlan10 master br10" in namespace "z1"
    And I execute "ip link set br10 up" in namespace "z1"
    And I execute "ip link add host0 type dummy" in namespace "z1"
    And I execute "ip link set host0 master br10" in namespace "z1"
    And I execute "ip link set host0 up" in namespace "z1"
    And I execute "ip link add br10 type bridge" in namespace "z2"
    And I wait for interface "vxlan10" in namespace "z2"
    And I execute "ip link set vxlan10 master br10" in namespace "z2"
    And I execute "ip link set br10 up" in namespace "z2"
    And I wait 12 seconds for BGP to operate
    Then BGP session in "z1" to "2001:db8:12::2" should be "Established"
    And BGP session in "z2" to "2001:db8:12::1" should be "Established"

  Scenario: By default the IMET goes transposed and the receiver rebuilds its End.DT2M
    Given the test topology exists
    Then show command "show bgp evpn" in namespace "z1" should eventually contain "Local SID: fcbb:bbbb:1:40:: (End.DT2M, transposed)"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:40:: (End.DT2M, transposed)"
    And show command "show bgp evpn" in namespace "z2" should contain "PMSI: ingress-replication endpoint:2001:db8::1 label:16384"

  Scenario: A transposed Type-2 installs toward the whole End.DT2U in the route target's VNI
    Given the test topology exists
    When I execute "bridge fdb add aa:bb:cc:dd:ee:01 dev host0 master static" in namespace "z1"
    # The forwarding binding first: VNI 10 from RT 65001:10, not Label1
    # (0x004100 = 16640), and the whole SID.
    Then show command "show l2 mac table" in namespace "z2" should eventually contain "10     aa:bb:cc:dd:ee:01   srv6  fcbb:bbbb:1:41::"
    And show command "show bgp evpn" in namespace "z2" should contain "Remote SID: fcbb:bbbb:1:41:: (End.DT2U, transposed)"

  Scenario: Transposition turned off sends the whole SIDs with no VNI in the label fields
    Given the test topology exists
    When I apply command "set router bgp segment-routing srv6 transposition false" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:41:: (End.DT2U)"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:40:: (End.DT2M)"
    And show command "show bgp evpn" in namespace "z2" should contain "PMSI: ingress-replication endpoint:2001:db8::1 label:0"
    And show command "show l2 mac table" in namespace "z2" should eventually contain "10     aa:bb:cc:dd:ee:01   srv6  fcbb:bbbb:1:41::"
    # z2 still transposes: z1 rebuilds what z2 sends whatever its own knob says.
    And show command "show bgp evpn" in namespace "z1" should contain "Remote SID: fcbb:bbbb:2:40:: (End.DT2M, transposed)"

  Scenario: Transposition back to its default transposes again
    Given the test topology exists
    When I apply command "delete router bgp segment-routing srv6 transposition" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:41:: (End.DT2U, transposed)"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "Remote SID: fcbb:bbbb:1:40:: (End.DT2M, transposed)"
    And show command "show l2 mac table" in namespace "z2" should eventually contain "10     aa:bb:cc:dd:ee:01   srv6  fcbb:bbbb:1:41::"

  Scenario: Withdrawing the local MAC removes the transposed route's MAC entry
    Given the test topology exists
    When I execute "bridge fdb del aa:bb:cc:dd:ee:01 dev host0 master" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually not contain "aa:bb:cc:dd:ee:01"
    And show command "show l2 mac table" in namespace "z2" should eventually not contain "aa:bb:cc:dd:ee:01"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    Then the test environment should be clean

@sdplane_sid_interface
Feature: segment-routing sid-interface puts local SIDs on a named interface
  As the operator of an sdplane software router, whose data plane reads
  the kernel's routes and takes a local SRv6 SID only on one of its
  router interfaces
  I want `segment-routing sid-interface <name>` (with `--feature sdplane`)
  to install the SIDs that have no outgoing interface on that interface,
  where they are on the `sr0` dummy by default,
  so that the data plane sees the End and End.DT SIDs zebra-rs allocates.

  Test Topology:
  ```
   z1 (--feature sdplane) ──────────────── z2
      rif0   2001:db8:12::/64   z2-z1
   LX1 fcbb:1::/64                     LX2 fcbb:2::/64
   static End.DT6 fcbb:1:0:0:d6::
   static End     fcbb:1:0:0:1::  (added by a scenario)
   static End.DX6 fcbb:1:0:0:e6:: nh6 2001:db8:12::2
  ```
  `rif1` is a dummy made in z1 by the scenarios.

  Scenario: Without the leaf the SIDs are on sr0
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I connect namespace "z1" interface "rif0" to namespace "z2" interface "z2-z1"
    And I start zebra-rs in namespace "z1" with feature "sdplane"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.conf" to namespace "z1"
    And I apply config "z2.conf" to namespace "z2"
    # The End SID IS-IS allocated, and the static End.DT6 and End.DX6.
    Then kernel route "fcbb:1::/128" in namespace "z1" should eventually contain "action End dev sr0"
    And kernel route "fcbb:1:0:0:d6::/128" in namespace "z1" should eventually contain "action End.DT6"
    And kernel route "fcbb:1:0:0:d6::/128" in namespace "z1" should eventually contain "dev sr0"
    # The cross-connect is on its next hop's interface with the feature,
    # whatever the leaf says (sdplane_cross_connect.feature).
    And kernel route "fcbb:1:0:0:e6::/128" in namespace "z1" should eventually contain "nh6 2001:db8:12::2 dev rif0"
    # An End.X is on its adjacency's interface, with the feature or not.
    And command "ip -6 route show proto isis" in namespace "z1" should eventually contain "action End.X nh6 2001:db8:12::2 dev rif0"
    # IS-IS shows its End SID where it is.
    And show command "show isis route" in namespace "z1" should eventually contain "fcbb:1::/128           sr0 "

  Scenario: The leaf is not there without the feature
    Given the test topology exists
    Then applying command "set segment-routing sid-interface z2-z1" in namespace "z2" should be rejected with "segment-routing sid-interface"
    And kernel route "fcbb:2::/128" in namespace "z2" should eventually contain "action End dev sr0"

  Scenario: The leaf moves the SIDs to the interface
    Given the test topology exists
    When I apply command "set segment-routing sid-interface rif0" in namespace "z1"
    Then kernel route "fcbb:1::/128" in namespace "z1" should eventually contain "action End dev rif0"
    And kernel route "fcbb:1:0:0:d6::/128" in namespace "z1" should eventually contain "dev rif0"
    And kernel route "fcbb:1:0:0:e6::/128" in namespace "z1" should eventually contain "nh6 2001:db8:12::2 dev rif0"
    And command "ip -6 route show proto isis" in namespace "z1" should eventually contain "action End.X nh6 2001:db8:12::2 dev rif0"
    And show command "show ipv6 route" in namespace "z1" should eventually contain "rif0, seg6local End"
    And show command "show isis route" in namespace "z1" should eventually contain "fcbb:1::/128           rif0 "
    And show command "show isis route" in namespace "z1" should not contain "fcbb:1::/128           sr0 "
    # A static route added now is on the interface at once.
    When I apply command "set router static ipv6 route fcbb:1:0:0:1::/128 action End" in namespace "z1"
    Then kernel route "fcbb:1:0:0:1::/128" in namespace "z1" should eventually contain "action End dev rif0"

  Scenario: The leaf names another interface in one commit
    Given the test topology exists
    When I execute "ip link add rif1 type dummy" in namespace "z1"
    And I apply command "set segment-routing sid-interface rif1" in namespace "z1"
    Then kernel route "fcbb:1::/128" in namespace "z1" should eventually contain "action End dev rif1"
    And kernel route "fcbb:1:0:0:d6::/128" in namespace "z1" should eventually contain "dev rif1"
    And kernel route "fcbb:1:0:0:1::/128" in namespace "z1" should eventually contain "dev rif1"
    # The cross-connect is not on the named interface: its device is
    # read as where to send, and its next hop is on rif0.
    And kernel route "fcbb:1:0:0:e6::/128" in namespace "z1" should eventually contain "nh6 2001:db8:12::2 dev rif0"

  Scenario: The SIDs wait on sr0 while the interface is down
    Given the test topology exists
    When I make namespace "z1" interface "rif1" down
    Then kernel route "fcbb:1::/128" in namespace "z1" should eventually contain "action End dev sr0"
    And kernel route "fcbb:1:0:0:d6::/128" in namespace "z1" should eventually contain "dev sr0"
    And show command "show isis route" in namespace "z1" should eventually contain "fcbb:1::/128           sr0 "
    When I make namespace "z1" interface "rif1" up
    Then kernel route "fcbb:1::/128" in namespace "z1" should eventually contain "action End dev rif1"
    And kernel route "fcbb:1:0:0:d6::/128" in namespace "z1" should eventually contain "dev rif1"
    And show command "show isis route" in namespace "z1" should eventually contain "fcbb:1::/128           rif1 "

  Scenario: The SIDs follow the interface when it is made again
    Given the test topology exists
    When I execute "ip link del rif1" in namespace "z1"
    Then kernel route "fcbb:1::/128" in namespace "z1" should eventually contain "action End dev sr0"
    And kernel route "fcbb:1:0:0:d6::/128" in namespace "z1" should eventually contain "dev sr0"
    # Another ifindex, the same name.
    When I execute "ip link add rif1 type dummy" in namespace "z1"
    Then kernel route "fcbb:1::/128" in namespace "z1" should eventually contain "action End dev rif1"
    And kernel route "fcbb:1:0:0:d6::/128" in namespace "z1" should eventually contain "dev rif1"
    And kernel route "fcbb:1:0:0:1::/128" in namespace "z1" should eventually contain "dev rif1"

  Scenario: Deleting the leaf puts the SIDs back on sr0
    Given the test topology exists
    When I apply command "delete segment-routing sid-interface rif1" in namespace "z1"
    Then kernel route "fcbb:1::/128" in namespace "z1" should eventually contain "action End dev sr0"
    And kernel route "fcbb:1:0:0:d6::/128" in namespace "z1" should eventually contain "dev sr0"
    And kernel route "fcbb:1:0:0:1::/128" in namespace "z1" should eventually contain "dev sr0"
    And kernel route "fcbb:1:0:0:e6::/128" in namespace "z1" should eventually contain "nh6 2001:db8:12::2 dev rif0"
    And show command "show isis route" in namespace "z1" should eventually contain "fcbb:1::/128           sr0 "

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    Then the test environment should be clean

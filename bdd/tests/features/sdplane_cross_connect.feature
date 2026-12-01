@sdplane_cross_connect
Feature: With feature sdplane a cross-connect SID is on its next hop's interface
  As the operator of an sdplane software router, whose data plane sends
  an End.DX4 or End.DX6 packet out of the device of the SID's route
  I want zebra-rs, started with `--feature sdplane`, to install such a
  SID on the interface its next hop is on, where it is on the `sr0`
  dummy by default,
  so that the data plane sends the packet where the adjacency is.

  The kernel does not read the device: it finds the way to the next hop
  by a route lookup. The ping below goes through the End.DX6 SID, so it
  shows that the kernel forwards as before with the SID on `rif1`.

  Test Topology:
  ```
   z2 ─────────────────── z1 (--feature sdplane) ─────────────────── z3
      z2-z1          rif0                        rif1          z3-z1
      2001:db8:12::/64, 192.0.2.0/24             2001:db8:13::/64    lo 2001:db8:33::3
  ```
  z1's static SIDs, by next hop:
  - `fcbb:1::e2` End.DX6 nh6 2001:db8:12::2, connected on rif0
  - `fcbb:1::e4` End.DX4 nh4 192.0.2.2, connected on rif0
  - `fcbb:1::e6` End.DX6 nh6 2001:db8:13::3, connected on rif1 once z1
    has its address there (a scenario gives it)
  - `fcbb:1::e8` End.DX6 nh6 fe80::2, link-local
  - `fcbb:1::e9` End.DX6 nh6 2001:db8:99::9, behind a gateway
  - `fcbb:1::d6` End.DT6, which has no next hop

  z2 runs without the feature, and reaches 2001:db8:33::3 only by a
  route with the segment `fcbb:1::e6`.

  Scenario: A cross-connect is on the interface its next hop is connected on
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I create namespace "z3"
    And I connect namespace "z1" interface "rif0" to namespace "z2" interface "z2-z1"
    And I connect namespace "z1" interface "rif1" to namespace "z3" interface "z3-z1"
    And I start zebra-rs in namespace "z1" with feature "sdplane"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z1.conf" to namespace "z1"
    And I apply config "z2.conf" to namespace "z2"
    And I apply config "z3.conf" to namespace "z3"
    Then kernel route "fcbb:1::e2/128" in namespace "z1" should eventually contain "action End.DX6 nh6 2001:db8:12::2 dev rif0"
    And kernel route "fcbb:1::e4/128" in namespace "z1" should eventually contain "action End.DX4 nh4 192.0.2.2 dev rif0"
    # No route of z1 covers this next hop yet.
    And kernel route "fcbb:1::e6/128" in namespace "z1" should eventually contain "nh6 2001:db8:13::3 dev sr0"
    # Link-local: every interface has a route for it.
    And kernel route "fcbb:1::e8/128" in namespace "z1" should eventually contain "nh6 fe80::2 dev sr0"
    # Behind a gateway: no adjacency of the gateway's interface.
    And kernel route "2001:db8:99::/64" in namespace "z1" should eventually contain "via 2001:db8:12::2"
    And kernel route "fcbb:1::e9/128" in namespace "z1" should eventually contain "nh6 2001:db8:99::9 dev sr0"
    # Not a cross-connect, and no `sid-interface`.
    And kernel route "fcbb:1::d6/128" in namespace "z1" should eventually contain "dev sr0"

  Scenario: Without the feature it is on sr0
    Given the test topology exists
    Then kernel route "fcbb:2::e6/128" in namespace "z2" should eventually contain "action End.DX6 nh6 2001:db8:12::1 dev sr0"

  Scenario: The SID moves when its next hop becomes connected
    Given the test topology exists
    When I apply command "set interface rif1 ipv6 address 2001:db8:13::1/64" in namespace "z1"
    Then kernel route "fcbb:1::e6/128" in namespace "z1" should eventually contain "action End.DX6 nh6 2001:db8:13::3 dev rif1"
    # The others stay.
    And kernel route "fcbb:1::e2/128" in namespace "z1" should eventually contain "nh6 2001:db8:12::2 dev rif0"
    And kernel route "fcbb:1::e8/128" in namespace "z1" should eventually contain "nh6 fe80::2 dev sr0"
    And show command "show ipv6 route" in namespace "z1" should eventually contain "rif1, seg6local End.DX6"
    # z2 to z3 through the SID: the kernel forwards with it on rif1.
    And kernel route "2001:db8:33::3" in namespace "z2" should eventually contain "segs 1 [ fcbb:1::e6 ]"
    And ping from "z2" to "2001:db8:33::3" should eventually succeed

  Scenario: The SID waits on sr0 while the interface is down
    Given the test topology exists
    When I make namespace "z1" interface "rif1" down
    Then kernel route "fcbb:1::e6/128" in namespace "z1" should eventually contain "nh6 2001:db8:13::3 dev sr0"
    When I make namespace "z1" interface "rif1" up
    Then kernel route "fcbb:1::e6/128" in namespace "z1" should eventually contain "nh6 2001:db8:13::3 dev rif1"
    And ping from "z2" to "2001:db8:33::3" should eventually succeed

  Scenario: The SID goes back to sr0 with the address
    Given the test topology exists
    When I apply command "delete interface rif1 ipv6 address 2001:db8:13::1/64" in namespace "z1"
    Then kernel route "fcbb:1::e6/128" in namespace "z1" should eventually contain "nh6 2001:db8:13::3 dev sr0"
    When I apply command "set interface rif1 ipv6 address 2001:db8:13::1/64" in namespace "z1"
    Then kernel route "fcbb:1::e6/128" in namespace "z1" should eventually contain "nh6 2001:db8:13::3 dev rif1"

  Scenario: sid-interface does not take the cross-connects
    Given the test topology exists
    When I apply command "set segment-routing sid-interface rif0" in namespace "z1"
    Then kernel route "fcbb:1::d6/128" in namespace "z1" should eventually contain "dev rif0"
    And kernel route "fcbb:1::e6/128" in namespace "z1" should eventually contain "nh6 2001:db8:13::3 dev rif1"
    And kernel route "fcbb:1::e8/128" in namespace "z1" should eventually contain "nh6 fe80::2 dev sr0"
    And kernel route "fcbb:1::e9/128" in namespace "z1" should eventually contain "nh6 2001:db8:99::9 dev sr0"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    Then the test environment should be clean

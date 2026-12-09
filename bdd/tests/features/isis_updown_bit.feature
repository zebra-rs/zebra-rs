@isis_updown_bit
@isis
Feature: IS-IS reads the up/down bit of a prefix
  A router that runs both levels can take a prefix it reaches at level
  2 into its level-1 LSP. There the prefix carries the up/down bit: it
  came down, and must not go up into level 2 again. The bit also puts
  the route behind others (RFC 5302 section 3.2, RFC 5308 section 5).
  Best first:

    1. a level-1 route
    2. a level-2 route
    3. a level-2 route to a prefix that came down (IPv6 only)
    4. a level-1 route to a prefix that came down

  Cost decides between routes of one class only. zebra-rs sets the bit
  on no prefix, and neither does FRR: `isis_updown_speaker.py` is the
  router that does. It runs in x's namespace and speaks IS-IS to r1 on
  a point-to-point link, at both levels, as a router `x` with a router
  `y` 10 behind it. r1 is 10 from x.

  ```
    ┌────┐ i1    10    i1 ┌─────┐    10    ┌─────┐
    │ r1 ├────────────────┤  x  ├ ─ ─ ─ ─ ─┤  y  │
    └────┘                └─────┘          └─────┘
                      the script        in its LSPs
  ```

  What x and y advertise, with the cost at r1:

    prefix                          level 1         level 2
    10.9.9.9/32, 2001:db8:9::9/128  x, 30, [bit]    x, 15
    10.9.9.10/32, 2001:db8:9::a/128 -               x, 10, bit; y, 20

  `[bit]` is the up/down bit that the scenarios clear and set. `bit` is
  set throughout.

  Config files: r1.yaml

  Scenario: Both levels reach a prefix that did not come down, and the level-1 route is in use
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "x"
    And I connect namespace "r1" interface "i1" to namespace "x" interface "i1"
    And I start zebra-rs in namespace "r1"
    And I apply config "r1.yaml" to namespace "r1"
    And I spawn "timeout 300 python3 tests/scripts/isis_updown_speaker.py speak i1 /tmp/isis_updown_bit.mode" in namespace "x"
    Then isis neighbor in namespace "r1" at level 1 on interface "i1" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    # Each level has its route: level 1 at 30, level 2 at 15.
    And show command "show isis route" in namespace "r1" should eventually contain "10.9.9.9/32        30"
    And show command "show isis route" in namespace "r1" should eventually contain "10.9.9.9/32        15"
    And show command "show isis route" in namespace "r1" should eventually contain "2001:db8:9::9/128      30"
    And show command "show isis route" in namespace "r1" should eventually contain "2001:db8:9::9/128      15"
    # Level 1 before level 2, at twice the cost.
    And show command "show ip route" in namespace "r1" should contain "L1 *> 10.9.9.9/32 [115/30] via 10.0.1.9, i1" within 10 seconds
    And show command "show ipv6 route" in namespace "r1" should contain "L1 *> 2001:db8:9::9/128 [115/30] via fe80::9, i1" within 10 seconds
    # Nothing is shown down: x's level-1 entries have no bit.
    And show command "show isis database detail" in namespace "r1" should contain "Extended IP Reachability: 10.9.9.9/32 (Metric: 20)"
    And show command "show isis database detail" in namespace "r1" should contain "IPv6 Reachability: 2001:db8:9::9/128 (Metric: 20)"
    And show command "show isis route" in namespace "r1" should not contain "10.9.9.9/32        30 down"
    And show command "show isis route" in namespace "r1" should not contain "2001:db8:9::9/128      30 down"

  Scenario: The level-1 route to a prefix that came down gives way to the level-2 route
    Given the test topology exists
    # x sets the bit on the prefix in its level-1 LSP, and changes
    # nothing else.
    When I execute "python3 tests/scripts/isis_updown_speaker.py set /tmp/isis_updown_bit.mode down" in namespace "x"
    Then show command "show ip route" in namespace "r1" should contain "L2 *> 10.9.9.9/32 [115/15] via 10.0.1.9, i1" within 15 seconds
    And show command "show ipv6 route" in namespace "r1" should contain "L2 *> 2001:db8:9::9/128 [115/15] via fe80::9, i1" within 15 seconds
    # Level 1 has not lost the prefix: its route is behind level 2's,
    # and says why.
    And show command "show isis route" in namespace "r1" should eventually contain "10.9.9.9/32        30 down"
    And show command "show isis route" in namespace "r1" should eventually contain "2001:db8:9::9/128      30 down"
    And show command "show isis route detail" in namespace "r1" should contain "L1 10.9.9.9/32 [metric 30, down]"
    And show command "show isis database detail" in namespace "r1" should contain "Extended IP Reachability: 10.9.9.9/32 (Metric: 20, Down)"
    And show command "show isis database detail" in namespace "r1" should contain "IPv6 Reachability: 2001:db8:9::9/128 (Metric: 20, Down)"

  Scenario: At level 2 an IPv6 prefix that came down is behind one that did not, and IPv4 has no bit there
    Given the test topology exists
    # x, 10 away, says 2001:db8:9::a/128 came down; y, 20 away, does
    # not. The farther one is used.
    Then show command "show isis route" in namespace "r1" should eventually contain "2001:db8:9::a/128      IP6 internal  10"
    And show command "show ipv6 route" in namespace "r1" should contain "L2 *> 2001:db8:9::a/128 [115/20] via fe80::9, i1" within 10 seconds
    # x's entry is shown down, y's is not; y's route is in use.
    And show command "show isis database detail" in namespace "r1" should contain "IPv6 Reachability: 2001:db8:9::a/128 (Metric: 0, Down)"
    And show command "show isis database detail" in namespace "r1" should contain "IPv6 Reachability: 2001:db8:9::a/128 (Metric: 0)"
    And show command "show isis route" in namespace "r1" should contain "2001:db8:9::a/128      20 "
    And show command "show isis route" in namespace "r1" should not contain "2001:db8:9::a/128      20 down"
    # The same for 10.9.9.10/32. An IPv4 prefix has no up/down bit in a
    # level-2 LSP that zebra-rs reads: the nearer one is used.
    And show command "show isis route" in namespace "r1" should eventually contain "10.9.9.10/32           IP TE         20"
    And show command "show ip route" in namespace "r1" should contain "L2 *> 10.9.9.10/32 [115/10] via 10.0.1.9, i1" within 10 seconds
    # The database shows the bit as x sent it; the route, which does not
    # read it, is not down.
    And show command "show isis database detail" in namespace "r1" should contain "Extended IP Reachability: 10.9.9.10/32 (Metric: 0, Down)"
    And show command "show isis route" in namespace "r1" should contain "10.9.9.10/32       10 "
    And show command "show isis route" in namespace "r1" should not contain "10.9.9.10/32       10 down"

  Scenario: The bit is cleared, and the level-1 route is in use again
    Given the test topology exists
    When I execute "python3 tests/scripts/isis_updown_speaker.py set /tmp/isis_updown_bit.mode clear" in namespace "x"
    Then show command "show ip route" in namespace "r1" should contain "L1 *> 10.9.9.9/32 [115/30] via 10.0.1.9, i1" within 15 seconds
    And show command "show ipv6 route" in namespace "r1" should contain "L1 *> 2001:db8:9::9/128 [115/30] via fe80::9, i1" within 15 seconds
    And show command "show isis database detail" in namespace "r1" should contain "Extended IP Reachability: 10.9.9.9/32 (Metric: 20)"
    And show command "show isis route" in namespace "r1" should not contain "10.9.9.9/32        30 down"
    And show command "show isis route" in namespace "r1" should not contain "2001:db8:9::9/128      30 down"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I execute "rm -f /tmp/isis_updown_bit.mode" in namespace "x"
    And I delete namespace "r1"
    And I delete namespace "x"
    Then the test environment should be clean

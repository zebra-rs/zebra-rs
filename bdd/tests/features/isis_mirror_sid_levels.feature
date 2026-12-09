@isis_mirror_sid_levels
@isis
Feature: IS-IS Mirror SID node protection on routers at both levels
  Mirror SID node protection keeps a backup for a protected egress's
  locator: an H.Encaps to the protector's Mirror SID, installed as a
  static route at distance 250 beside the egress's own route. When the
  egress's node fails and its route goes, the backup is what is left
  (see @mirror_sid_node_base, where every router runs level 2 only).

  A protector at both levels advertises its Mirror SID in both, and a
  PLR at both levels wants a backup at each. The routing table has one
  backup for a locator. zebra-rs reconciled each level's by itself: a
  level that no longer wanted a backup withdrew the one the other level
  still counted as installed. The protector leaving level 1 was enough,
  and from then on the egress's locator had no route once the egress
  failed.

  ```
          pea (stub)            pea: protected egress (LOC3 fcbb:bbbb:3::/48)
         /                      peb: protector (LOC4), Mirror SID
       pe1 (PLR)                     fcbb:bbbb:4:1:: for fcbb:bbbb:3::/48
         \
          peb --- ce2           all three in one area, at both levels
  ```

  Config files: pe1.yaml  pea.yaml  peb.yaml

  Scenario: Both levels have the Mirror SID, and the backup is installed
    Given a clean test environment
    When I create namespace "pe1"
    And I create namespace "pea"
    And I create namespace "peb"
    And I create namespace "ce2"
    And I connect namespace "pe1" interface "pe1-pea" to namespace "pea" interface "pea-pe1"
    And I connect namespace "pe1" interface "pe1-peb" to namespace "peb" interface "peb-pe1"
    And I connect namespace "peb" interface "peb-ce2" to namespace "ce2" interface "eth-b"
    And I add address "2001:db8:bc::2/64" to interface "eth-b" in namespace "ce2"
    And I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "pea"
    And I start zebra-rs in namespace "peb"
    And I apply config "pe1.yaml" to namespace "pe1"
    And I apply config "pea.yaml" to namespace "pea"
    And I apply config "peb.yaml" to namespace "peb"
    Then isis neighbor in namespace "pe1" at level 1 on interface "pe1-peb" should be up
    And isis neighbor in namespace "pe1" at level 2 on interface "pe1-peb" should be up
    And isis neighbor in namespace "pe1" at level 1 on interface "pe1-pea" should be up
    And isis neighbor in namespace "pe1" at level 2 on interface "pe1-pea" should be up
    And show command "show isis egress-protection" in namespace "pe1" should eventually contain "fcbb:bbbb:4:1::"
    # The egress's own route is in use, and the backup is beside it.
    And show command "show ipv6 route" in namespace "pe1" should eventually contain "L1 *> fcbb:bbbb:3::/48 [115/1]"
    And show command "show ipv6 route" in namespace "pe1" should eventually contain "L1 *> fcbb:bbbb:4::/48 [115/1]"
    And show command "show ipv6 route" in namespace "pe1" should eventually contain "S     fcbb:bbbb:3::/48 [250/0] via seg6 [fcbb:bbbb:4:1::], pe1-peb"

  Scenario: The protector leaves level 1, and the backup of level 2 stays
    Given the test topology exists
    When I apply command "set router isis is-type level-2-only" in namespace "peb"
    # pe1's level 1 has lost the protector: its route to the protector's
    # locator is level 2's now. Level 2 still has the Mirror SID.
    Then show command "show ipv6 route" in namespace "pe1" should contain "L2 *> fcbb:bbbb:4::/48 [115/1]" within 20 seconds
    And show command "show isis egress-protection" in namespace "pe1" should eventually contain "fcbb:bbbb:4:1::"
    And show command "show ipv6 route" in namespace "pe1" should contain "S     fcbb:bbbb:3::/48 [250/0] via seg6 [fcbb:bbbb:4:1::], pe1-peb" within 10 seconds

  Scenario: The egress fails, and the backup carries its locator
    Given the test topology exists
    When I stop zebra-rs in namespace "pea"
    # What the failure takes away is the egress's own route: that is
    # waited for first, and what is left is the backup.
    Then kernel route "fcbb:bbbb:3::/48" in namespace "pe1" should eventually not contain "dev pe1-pea"
    And kernel route "fcbb:bbbb:3::/48" in namespace "pe1" should eventually contain "seg6"
    And kernel route "fcbb:bbbb:3::/48" in namespace "pe1" should eventually contain "fcbb:bbbb:4:1::"
    And show command "show ipv6 route" in namespace "pe1" should eventually contain "S  *> fcbb:bbbb:3::/48 [250/0] via seg6 [fcbb:bbbb:4:1::], pe1-peb"

  Scenario: The egress returns, and its own route is in use again
    Given the test topology exists
    When I start zebra-rs in namespace "pea"
    And I apply config "pea.yaml" to namespace "pea"
    Then kernel route "fcbb:bbbb:3::/48" in namespace "pe1" should eventually contain "dev pe1-pea"
    And show command "show ipv6 route" in namespace "pe1" should eventually contain "S     fcbb:bbbb:3::/48 [250/0] via seg6 [fcbb:bbbb:4:1::], pe1-peb"

  Scenario: The protector returns to level 1, and the backup stays
    Given the test topology exists
    When I apply command "set router isis is-type level-1-2" in namespace "peb"
    Then show command "show ipv6 route" in namespace "pe1" should contain "L1 *> fcbb:bbbb:4::/48 [115/1]" within 30 seconds
    And show command "show ipv6 route" in namespace "pe1" should contain "S     fcbb:bbbb:3::/48 [250/0] via seg6 [fcbb:bbbb:4:1::], pe1-peb" within 10 seconds

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "pea"
    And I stop zebra-rs in namespace "peb"
    And I delete namespace "pe1"
    And I delete namespace "pea"
    And I delete namespace "peb"
    And I delete namespace "ce2"
    Then the test environment should be clean

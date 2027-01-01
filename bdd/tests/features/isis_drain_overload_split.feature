@isis_drain_overload_split
@isis
Feature: IS-IS Area Proxy does not join two overloaded edges that cannot reach each other
  As a network operator
  I want the Proxy LSP of an area (RFC 9666) to list two edge routers together
  only when each can forward to the other, also when both have the overload
  bit set, so that the backbone does not send traffic for one of them to the
  other, which would drop it.

  The link between r2 and r3 is drained with metric 16777215 on both ends,
  which splits the area for forwarding. r1 and r3 both restart while a
  neighbour of each stays down, and both set the overload bit (RFC 5306
  section 3.1). With every edge overloaded the Proxy LSP used to list all of
  them, and r5 sent traffic for r3 to r1.

  Test Topology:
  ```
        Inside Area 49.0001 (L1L2, area-proxy)
      +---------------------------------------------------+
        r4 ---- r1 ---- r2 --- 16777215 --- r3 ---- r7
                |       (Area Leader)       |
      +---------|---------------------------|-------------+
                r5                          r6      Outside (area 49.0002)
  ```
  All links are point-to-point. On router rI the interface toward rJ is
  named "iJ", and the link is 10.0.IJ.0/30 with I < J, where I has .1 and J
  has .2. The loopback of rI is 10.0.0.I/32.

  Scenario: The Proxy LSP represents the larger side of the split area
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r3"
    And I create namespace "r4"
    And I create namespace "r5"
    And I create namespace "r6"
    And I create namespace "r7"
    And I execute "rm -f /run/zebra-rs-bdd/ckpt/isis_drain_overload_split_r1/isis.cbor" in namespace "r1"
    And I execute "rm -f /run/zebra-rs-bdd/ckpt/isis_drain_overload_split_r3/isis.cbor" in namespace "r3"
    And I connect namespace "r1" interface "i2" to namespace "r2" interface "i1"
    And I connect namespace "r2" interface "i3" to namespace "r3" interface "i2"
    And I connect namespace "r1" interface "i4" to namespace "r4" interface "i1"
    And I connect namespace "r1" interface "i5" to namespace "r5" interface "i1"
    And I connect namespace "r3" interface "i6" to namespace "r6" interface "i3"
    And I connect namespace "r3" interface "i7" to namespace "r7" interface "i3"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I start zebra-rs in namespace "r3"
    And I start zebra-rs in namespace "r4"
    And I start zebra-rs in namespace "r5"
    And I start zebra-rs in namespace "r6"
    And I start zebra-rs in namespace "r7"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r3.yaml" to namespace "r3"
    And I apply config "r4.yaml" to namespace "r4"
    And I apply config "r5.yaml" to namespace "r5"
    And I apply config "r6.yaml" to namespace "r6"
    And I apply config "r7.yaml" to namespace "r7"
    Then show command "show isis area-proxy" in namespace "r2" should eventually contain "5/5 inside routers"
    And show command "show isis area-proxy" in namespace "r2" should eventually contain "Proxy LSP:       originating"
    And kernel route "10.0.0.1" in namespace "r5" should eventually contain "via 10.0.15.1"
    And kernel route "10.0.0.2" in namespace "r5" should eventually contain "via 10.0.15.1"
    And ping from "r5" to "10.0.0.2" should eventually succeed
    And kernel route "10.0.0.3" in namespace "r5" should eventually be gone

  Scenario: Only one of the two overloaded edges is advertised
    Given the test topology exists
    # r3 first, so that r1 is not left as the only overloaded edge.
    When I run "clear isis graceful-restart commit" in namespace "r3"
    And I run "clear isis graceful-restart commit" in namespace "r1"
    # The daemon writes the checkpoint and exits 200 ms later. A new one
    # cannot start before the old one is gone.
    And I wait 3 seconds
    # 1.5 times 30 seconds from the commit to the overload bit, not 180.
    And I execute "tests/scripts/isis_checkpoint_grace.py /run/zebra-rs-bdd/ckpt/isis_drain_overload_split_r3/isis.cbor 30" in namespace "r3"
    And I execute "tests/scripts/isis_checkpoint_grace.py /run/zebra-rs-bdd/ckpt/isis_drain_overload_split_r1/isis.cbor 30" in namespace "r1"
    And I stop zebra-rs in namespace "r7"
    And I stop zebra-rs in namespace "r4"
    And I start zebra-rs in namespace "r3"
    And I start zebra-rs in namespace "r1"
    And I apply config "r3.yaml" to namespace "r3"
    And I apply config "r1.yaml" to namespace "r1"
    Then isis neighbor in namespace "r5" at level 2 on interface "i1" should be up
    And show command "show isis graceful-restart" in namespace "r3" should eventually contain "Overload:  YES"
    And show command "show isis graceful-restart" in namespace "r1" should eventually contain "Overload:  YES"
    # The Proxy LSP in which every edge is overloaded has arrived: r2 is no
    # longer in it.
    And kernel route "10.0.0.2" in namespace "r5" should eventually be gone
    And kernel route "10.0.0.1" in namespace "r5" should eventually contain "via 10.0.15.1"
    And ping from "r5" to "10.0.0.1" should eventually succeed
    # r1 has no path to r3, and is not offered as one.
    And kernel route "10.0.0.3" in namespace "r5" should eventually be gone
    And kernel route "10.0.0.1" in namespace "r6" should eventually be gone
    # All of the above was seen while both bits were set, not after it.
    And show command "show isis graceful-restart" in namespace "r3" should contain "Overload:  YES"
    And show command "show isis graceful-restart" in namespace "r1" should contain "Overload:  YES"

  Scenario: The larger side is complete again when the overload bits are cleared
    Given the test topology exists
    Then show command "show isis graceful-restart" in namespace "r1" should eventually not contain "Overload:  YES"
    And kernel route "10.0.0.2" in namespace "r5" should eventually contain "via 10.0.15.1"
    And kernel route "10.0.0.1" in namespace "r5" should eventually contain "via 10.0.15.1"
    And ping from "r5" to "10.0.0.2" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    # r4 and r7 were stopped in the overload scenario.
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r3"
    And I stop zebra-rs in namespace "r5"
    And I stop zebra-rs in namespace "r6"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r3"
    And I delete namespace "r4"
    And I delete namespace "r5"
    And I delete namespace "r6"
    And I delete namespace "r7"
    Then the test environment should be clean

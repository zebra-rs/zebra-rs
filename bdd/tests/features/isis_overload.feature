@isis_overload
@isis
Feature: IS-IS keeps an overloaded router reachable but routes transit around it
  As a network operator
  I want the routers around one that sets the overload bit to stop sending
  transit traffic through it, and still to reach the router itself and its
  own prefixes (RFC 3787 section 4), so that a router which is not ready to
  forward does not drop traffic that has another way to go.

  zebra-rs has no configuration for the overload bit. It sets the bit for 30
  seconds when a graceful restart runs out of time before every neighbour of
  the checkpoint is back (RFC 5306 section 3.1). r2 restarts here while its
  neighbour r5 stays down, which is such a restart.

  Test Topology:
  ```
              r5 (does not come back)
              |
      r1 ---- r2 ---- r3      r1-r2-r3 costs 20, r1-r4-r3 costs 40
      |       |       |
      |       r6      |       r6 is behind r2 only
      |               |
      +------ r4 -----+
  ```
  All links are point-to-point, level 2 only. On router rI the interface
  toward rJ is named "iJ", and the link is 10.0.IJ.0/30 with I < J, where I
  has .1 and J has .2. The loopback of rI is 10.0.0.I/32.

  Scenario: Transit takes the cheaper path through r2
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r3"
    And I create namespace "r4"
    And I create namespace "r5"
    And I create namespace "r6"
    And I execute "rm -f /run/zebra-rs-bdd/ckpt/isis_overload_r2/isis.cbor" in namespace "r2"
    And I connect namespace "r1" interface "i2" to namespace "r2" interface "i1"
    And I connect namespace "r2" interface "i3" to namespace "r3" interface "i2"
    And I connect namespace "r1" interface "i4" to namespace "r4" interface "i1"
    And I connect namespace "r3" interface "i4" to namespace "r4" interface "i3"
    And I connect namespace "r2" interface "i5" to namespace "r5" interface "i2"
    And I connect namespace "r2" interface "i6" to namespace "r6" interface "i2"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I start zebra-rs in namespace "r3"
    And I start zebra-rs in namespace "r4"
    And I start zebra-rs in namespace "r5"
    And I start zebra-rs in namespace "r6"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r3.yaml" to namespace "r3"
    And I apply config "r4.yaml" to namespace "r4"
    And I apply config "r5.yaml" to namespace "r5"
    And I apply config "r6.yaml" to namespace "r6"
    Then kernel route "10.0.0.3" in namespace "r1" should eventually contain "via 10.0.12.2"
    And kernel route "10.0.0.6" in namespace "r1" should eventually contain "via 10.0.12.2"
    And kernel route "10.0.0.5" in namespace "r1" should eventually contain "via 10.0.12.2"
    And kernel route "10.0.0.1" in namespace "r3" should eventually contain "via 10.0.23.1"
    And ping from "r1" to "10.0.0.3" should eventually succeed
    And ping from "r1" to "10.0.0.6" should eventually succeed

  Scenario: The overload bit moves transit away from r2 and keeps r2 reachable
    Given the test topology exists
    When I run "clear isis graceful-restart commit" in namespace "r2"
    # r2 writes the checkpoint and exits 200 ms later. A new daemon cannot
    # start before the old one is gone.
    And I wait 3 seconds
    # 1.5 times 30 seconds from the commit to the overload bit, not 180.
    And I execute "tests/scripts/isis_checkpoint_grace.py /run/zebra-rs-bdd/ckpt/isis_overload_r2/isis.cbor 30" in namespace "r2"
    And I stop zebra-rs in namespace "r5"
    And I start zebra-rs in namespace "r2"
    And I apply config "r2.yaml" to namespace "r2"
    # r1 and r3 hold their adjacencies to r2 over the restart, so transit
    # does not move before the overload bit is set.
    Then isis neighbor in namespace "r1" at level 2 on interface "i2" should be up
    And isis neighbor in namespace "r3" at level 2 on interface "i2" should be up
    And kernel route "10.0.0.3" in namespace "r1" should eventually contain "via 10.0.12.2"
    And show command "show isis graceful-restart" in namespace "r2" should eventually contain "Overload:  YES"
    # Transit goes around r2, in both directions.
    And kernel route "10.0.0.3" in namespace "r1" should eventually contain "via 10.0.14.2"
    And kernel route "10.0.0.1" in namespace "r3" should eventually contain "via 10.0.34.2"
    # r6 has no other path. It is not reached through an overloaded router.
    And kernel route "10.0.0.6" in namespace "r1" should eventually be gone
    # r2 itself is still the next hop to its own prefix, so the adjacency
    # is there and the overload bit is what moved the transit.
    And kernel route "10.0.0.2" in namespace "r1" should eventually contain "via 10.0.12.2"
    And kernel route "10.0.0.2" in namespace "r3" should eventually contain "via 10.0.23.1"
    And ping from "r1" to "10.0.0.3" should eventually succeed
    And ping from "r1" to "10.0.0.2" should eventually succeed
    # All of the above was seen while the bit was set, not after it.
    And show command "show isis graceful-restart" in namespace "r2" should contain "Overload:  YES"

  Scenario: Transit returns to r2 when the overload bit is cleared
    Given the test topology exists
    Then show command "show isis graceful-restart" in namespace "r2" should eventually not contain "Overload:  YES"
    And kernel route "10.0.0.3" in namespace "r1" should eventually contain "via 10.0.12.2"
    And kernel route "10.0.0.1" in namespace "r3" should eventually contain "via 10.0.23.1"
    And kernel route "10.0.0.6" in namespace "r1" should eventually contain "via 10.0.12.2"
    And ping from "r1" to "10.0.0.3" should eventually succeed
    And ping from "r1" to "10.0.0.6" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    # r5 was stopped in the overload scenario.
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r3"
    And I stop zebra-rs in namespace "r4"
    And I stop zebra-rs in namespace "r6"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r3"
    And I delete namespace "r4"
    And I delete namespace "r5"
    And I delete namespace "r6"
    Then the test environment should be clean

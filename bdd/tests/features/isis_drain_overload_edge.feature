@isis_drain_overload_edge
@isis
Feature: IS-IS Area Proxy keeps the working edge when it is overloaded and the other is drained
  As a network operator
  I want to drain one edge router of an Area Proxy area (RFC 9666) for
  maintenance, and not lose the other one from the backbone when it sets its
  overload bit, so that what it can still deliver stays reachable.

  r3 is drained: metric 16777215, which no path uses, on its outside link and
  on both ends of its inside link. It has no overload bit. r1 carries all
  traffic. Its graceful restart then runs out of time, because its neighbour
  r4 stays down, and it sets the overload bit for 30 seconds (RFC 5306
  section 3.1). The Proxy LSP has to go on representing r1. It used to
  represent r3, which has no way in or out.

  Test Topology:
  ```
        Inside Area 49.0001 (L1L2, area-proxy)
      +------------------------------------------+
        r4 ---- r1 ---- r2 --- 16777215 --- r3
                |       (Area Leader)       |
      +---------|---------------------------|----+
                |                       16777215
                r5                          r6      Outside (area 49.0002)
  ```
  All links are point-to-point. On router rI the interface toward rJ is
  named "iJ", and the link is 10.0.IJ.0/30 with I < J, where I has .1 and J
  has .2. The loopback of rI is 10.0.0.I/32.

  Scenario: The backbone reaches the area through r1 while r3 is drained
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r3"
    And I create namespace "r4"
    And I create namespace "r5"
    And I create namespace "r6"
    And I execute "rm -f /run/zebra-rs-bdd/ckpt/isis_drain_overload_edge_r1/isis.cbor" in namespace "r1"
    And I connect namespace "r1" interface "i2" to namespace "r2" interface "i1"
    And I connect namespace "r2" interface "i3" to namespace "r3" interface "i2"
    And I connect namespace "r1" interface "i4" to namespace "r4" interface "i1"
    And I connect namespace "r1" interface "i5" to namespace "r5" interface "i1"
    And I connect namespace "r3" interface "i6" to namespace "r6" interface "i3"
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
    Then show command "show isis area-proxy" in namespace "r2" should eventually contain "4/4 inside routers"
    And show command "show isis area-proxy" in namespace "r2" should eventually contain "Proxy LSP:       originating"
    And kernel route "10.0.0.1" in namespace "r5" should eventually contain "via 10.0.15.1"
    And kernel route "10.0.0.2" in namespace "r5" should eventually contain "via 10.0.15.1"
    And ping from "r5" to "10.0.0.2" should eventually succeed
    # Nothing in the area has a path to r3.
    And kernel route "10.0.0.3" in namespace "r5" should eventually be gone

  Scenario: The Proxy LSP represents the overloaded r1 and not the drained r3
    Given the test topology exists
    When I run "clear isis graceful-restart commit" in namespace "r1"
    # The daemon writes the checkpoint and exits 200 ms later. A new one
    # cannot start before the old one is gone.
    And I wait 3 seconds
    # 1.5 times 30 seconds from the commit to the overload bit, not 180.
    And I execute "tests/scripts/isis_checkpoint_grace.py /run/zebra-rs-bdd/ckpt/isis_drain_overload_edge_r1/isis.cbor 30" in namespace "r1"
    And I stop zebra-rs in namespace "r4"
    And I start zebra-rs in namespace "r1"
    And I apply config "r1.yaml" to namespace "r1"
    Then isis neighbor in namespace "r5" at level 2 on interface "i1" should be up
    And show command "show isis graceful-restart" in namespace "r1" should eventually contain "Overload:  YES"
    # r2 is behind r1, which carries no transit.
    And kernel route "10.0.0.2" in namespace "r5" should eventually be gone
    # r1 itself stays reachable.
    And kernel route "10.0.0.1" in namespace "r5" should eventually contain "via 10.0.15.1"
    And ping from "r5" to "10.0.0.1" should eventually succeed
    # All of the above was seen while the bit was set, not after it.
    And show command "show isis graceful-restart" in namespace "r1" should contain "Overload:  YES"

  Scenario: The area is complete again when the overload bit is cleared
    Given the test topology exists
    Then show command "show isis graceful-restart" in namespace "r1" should eventually not contain "Overload:  YES"
    And kernel route "10.0.0.2" in namespace "r5" should eventually contain "via 10.0.15.1"
    And kernel route "10.0.0.1" in namespace "r5" should eventually contain "via 10.0.15.1"
    And ping from "r5" to "10.0.0.2" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    # r4 was stopped in the overload scenario.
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
    Then the test environment should be clean

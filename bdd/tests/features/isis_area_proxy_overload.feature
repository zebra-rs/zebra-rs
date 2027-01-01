@isis_area_proxy_overload
@isis
Feature: IS-IS Area Proxy follows an overloaded router inside the area
  As a network operator
  I want the Proxy LSP of an area (RFC 9666) to advertise what the area's
  edge router can forward to, so that an overloaded router inside the area
  neither hides the whole area from the backbone nor attracts traffic for
  destinations that are behind it.

  zebra-rs sets the overload bit for 30 seconds when a graceful restart runs
  out of time before every neighbour of the checkpoint is back (RFC 5306
  section 3.1). r2 restarts here while its neighbour r6 stays down.

  Test Topology:
  ```
        Inside Area 49.0001 (L1L2, area-proxy)     Outside (area 49.0002)
    +-----------------------------------------+   +-----------------------+
      r1 ------------ r2 ------------ r3 ========== r4 ------------ r5
      (Area Leader)   |               (edge)
                      r6 (does not come back)
  ```
  All links are point-to-point. On router rI the interface toward rJ is
  named "iJ", and the link is 10.0.IJ.0/30 with I < J, where I has .1 and J
  has .2. The loopback of rI is 10.0.0.I/32.

  The Area Leader r1 is behind r2, as seen from the edge r3. An r1 that
  advertised what it reaches itself would leave r3 out and with it the only
  exit, and the backbone would lose the area.

  Scenario: The backbone reaches every inside router
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r3"
    And I create namespace "r4"
    And I create namespace "r5"
    And I create namespace "r6"
    And I execute "rm -f /run/zebra-rs-bdd/ckpt/isis_area_proxy_overload_r2/isis.cbor" in namespace "r2"
    And I connect namespace "r1" interface "i2" to namespace "r2" interface "i1"
    And I connect namespace "r2" interface "i3" to namespace "r3" interface "i2"
    And I connect namespace "r3" interface "i4" to namespace "r4" interface "i3"
    And I connect namespace "r4" interface "i5" to namespace "r5" interface "i4"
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
    Then show command "show isis area-proxy" in namespace "r1" should eventually contain "4/4 inside routers"
    And show command "show isis area-proxy" in namespace "r1" should eventually contain "Proxy LSP:       originating"
    And kernel route "10.0.0.1" in namespace "r5" should eventually contain "via 10.0.45.1"
    And kernel route "10.0.0.2" in namespace "r5" should eventually contain "via 10.0.45.1"
    And kernel route "10.0.0.3" in namespace "r5" should eventually contain "via 10.0.45.1"
    And ping from "r5" to "10.0.0.1" should eventually succeed

  Scenario: The Proxy LSP drops what is behind the overloaded router and nothing else
    Given the test topology exists
    When I run "clear isis graceful-restart commit" in namespace "r2"
    # r2 writes the checkpoint and exits 200 ms later. A new daemon cannot
    # start before the old one is gone.
    And I wait 3 seconds
    # 1.5 times 30 seconds from the commit to the overload bit, not 180.
    And I execute "tests/scripts/isis_checkpoint_grace.py /run/zebra-rs-bdd/ckpt/isis_area_proxy_overload_r2/isis.cbor 30" in namespace "r2"
    And I stop zebra-rs in namespace "r6"
    And I start zebra-rs in namespace "r2"
    And I apply config "r2.yaml" to namespace "r2"
    # The restart alone changes nothing for the backbone.
    Then isis neighbor in namespace "r1" at level 1 on interface "i2" should be up
    And isis neighbor in namespace "r3" at level 1 on interface "i2" should be up
    And kernel route "10.0.0.1" in namespace "r5" should eventually contain "via 10.0.45.1"
    And show command "show isis graceful-restart" in namespace "r2" should eventually contain "Overload:  YES"
    # r1 is behind r2, and the area cannot carry traffic to it.
    And kernel route "10.0.0.1" in namespace "r5" should eventually be gone
    # The edge and the overloaded router itself stay reachable.
    And kernel route "10.0.0.3" in namespace "r5" should eventually contain "via 10.0.45.1"
    And kernel route "10.0.0.2" in namespace "r5" should eventually contain "via 10.0.45.1"
    And ping from "r5" to "10.0.0.3" should eventually succeed
    And ping from "r5" to "10.0.0.2" should eventually succeed
    # r1 is still the leader: the election follows flooding, not forwarding.
    And show command "show isis area-proxy" in namespace "r1" should contain "Proxy LSP:       originating"
    # All of the above was seen while the bit was set, not after it.
    And show command "show isis graceful-restart" in namespace "r2" should contain "Overload:  YES"

  Scenario: The Proxy LSP is complete again when the overload bit is cleared
    Given the test topology exists
    Then show command "show isis graceful-restart" in namespace "r2" should eventually not contain "Overload:  YES"
    And kernel route "10.0.0.1" in namespace "r5" should eventually contain "via 10.0.45.1"
    And ping from "r5" to "10.0.0.1" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    # r6 was stopped in the overload scenario.
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r3"
    And I stop zebra-rs in namespace "r4"
    And I stop zebra-rs in namespace "r5"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r3"
    And I delete namespace "r4"
    And I delete namespace "r5"
    And I delete namespace "r6"
    Then the test environment should be clean

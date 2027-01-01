@isis_gr_resume
@isis
Feature: IS-IS computes routes again after a graceful restart
  As a network operator
  I want a router to follow the network again once its graceful restart
  (RFC 5306) is over, whether I called it off or it went through, so that a
  planned restart does not leave it with routes that are never updated.

  During a restart the router computes no routes, so that the kernel keeps
  the ones from before it. Two things used to go wrong. A route computation
  that came due in the restart was dropped, and after it none was ever
  scheduled again. And an edge router of an Area Proxy area (RFC 9666) takes
  the Proxy System ID from the database at the end of a route computation:
  without the ID it sent no Hellos to the backbone, which gave up on it.

  Test Topology:
  ```
        Inside Area 49.0001 (L1L2, area-proxy)
      +-----------------------------------------+
        r2 (Area Leader) ------- r1 (restarts)
      +--------------------------|--------------+
                                 r5      Outside (area 49.0002)
  ```
  All links are point-to-point. On router rI the interface toward rJ is
  named "iJ", and the link is 10.0.IJ.0/30 with I < J, where I has .1 and J
  has .2. The loopback of rI is 10.0.0.I/32. The prefixes 10.9.0.0/24 are
  added to the loopback of r2 one at a time.

  Scenario: The edge router follows the area and the backbone reaches it
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r5"
    And I execute "rm -f /run/zebra-rs-bdd/ckpt/isis_gr_resume_r1/isis.cbor" in namespace "r1"
    And I connect namespace "r1" interface "i2" to namespace "r2" interface "i1"
    And I connect namespace "r1" interface "i5" to namespace "r5" interface "i1"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I start zebra-rs in namespace "r5"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r5.yaml" to namespace "r5"
    Then kernel route "10.0.0.2" in namespace "r1" should eventually contain "via 10.0.12.2"
    And kernel route "10.0.0.2" in namespace "r5" should eventually contain "via 10.0.15.1"
    When I execute "ip addr add 10.9.0.1/32 dev lo" in namespace "r2"
    Then kernel route "10.9.0.1" in namespace "r1" should eventually contain "via 10.0.12.2"

  Scenario: Routes are computed again after a restart that was called off
    Given the test topology exists
    When I run "clear isis graceful-restart begin" in namespace "r1"
    And I execute "ip addr add 10.9.0.2/32 dev lo" in namespace "r2"
    Then show command "show isis database detail" in namespace "r1" should eventually contain "10.9.0.2/32"
    # Time for the computation that the change asks for to come due.
    When I wait 3 seconds
    And I run "clear isis graceful-restart abort" in namespace "r1"
    # The change made in the restart is taken up with no other to follow it.
    Then kernel route "10.9.0.2" in namespace "r1" should eventually contain "via 10.0.12.2"
    When I execute "ip addr add 10.9.0.3/32 dev lo" in namespace "r2"
    Then kernel route "10.9.0.3" in namespace "r1" should eventually contain "via 10.0.12.2"

  Scenario: The edge router comes back to the backbone and follows the area after a restart
    Given the test topology exists
    When I run "clear isis graceful-restart commit" in namespace "r1"
    # The daemon writes the checkpoint and exits 200 ms later. A new one
    # cannot start before the old one is gone.
    And I wait 3 seconds
    And I start zebra-rs in namespace "r1"
    And I apply config "r1.yaml" to namespace "r1"
    Then isis neighbor in namespace "r1" at level 2 on interface "i5" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "i2" should be up
    And show command "show isis graceful-restart" in namespace "r1" should eventually not contain "STAGED"
    # It ended because both neighbours are back, not because time ran out.
    And show command "show isis graceful-restart" in namespace "r1" should not contain "Overload:  YES"
    When I execute "ip addr add 10.9.0.4/32 dev lo" in namespace "r2"
    Then kernel route "10.9.0.4" in namespace "r1" should eventually contain "via 10.0.12.2"
    And kernel route "10.9.0.4" in namespace "r5" should eventually contain "via 10.0.15.1"
    And ping from "r5" to "10.9.0.4" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r5"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r5"
    Then the test environment should be clean

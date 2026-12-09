@vpp_bfd @vpp_cradle @vpp
Feature: BFD Echo and the detection of missing control packets in VPP
  Phase 6 ("Remainder") of docs/design/vpp-zebra-rs-plan.md. zebra-rs runs
  BFD itself, and leaves two things to the engine of its data plane: the
  Echo function (RFC 5880 §6.4), packets to itself which the other end
  sends back without looking at them, and the timer of the control
  packets (`detect-offload`). It asks for them with ArmBfdEcho and
  ArmBfdDetect, and watches with WatchBfd what goes down. The cradle
  plugin does both in VPP: it sends the Echo packets of a session at the
  interface of the session, notes those which come back, and notes the
  control packets of a session on their way to Linux.

  The BFD driver of zebra-rs dials its own socket, not that of `system
  cradle`: the step which starts zebra-rs here names the socket of VPP.

  A classifier of VPP drops the Echo packets which r2 would send back, and
  then the control packets which come to r1, while the rest goes on.

  Prerequisite: a VPP with the cradle plugin, as for the tag @vpp_cradle.

  Test Topology:
  ```
   r1 e0 ──memif── e0 r2
   10.0.12.1/24       10.0.12.2/24
  ```

  Config files:
  - r1.yaml, r2.yaml: IS-IS over IPv4 with BFD on e0, `echo-mode both`
    and `detect-offload`, and `system cradle`.

  Scenario: Two VPP routers come up with BFD in VPP
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I start VPP with the cradle plugin in namespace "r1"
    And I start VPP with the cradle plugin in namespace "r2"
    And I connect VPP in namespace "r1" interface "e0" to VPP in namespace "r2" interface "e0" with memif
    And I create VPP loopback "loop0" in namespace "r1"
    And I create VPP loopback "loop0" in namespace "r2"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r1"
    And I run VPP command "lcp osi-proto enable 0x83" in namespace "r2"
    Then VPP command "show cradle" in namespace "r1" should eventually contain "listening"
    And VPP command "show cradle" in namespace "r2" should eventually contain "listening"
    When I start zebra-rs in namespace "r1" with BFD in VPP
    And I start zebra-rs in namespace "r2" with BFD in VPP
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    Then isis neighbor in namespace "r1" at level 2 on interface "e0" should be up
    And bfd session in namespace "r1" on interface "e0" should be up
    And bfd session in namespace "r2" on interface "e0" should be up
    And ping from "r1" to "10.255.0.2" should eventually succeed

  Scenario: Echo and the timer of the control packets are in VPP, from zebra-rs
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    Then bfd session in namespace "r1" on interface "e0" should have echo both
    And bfd session in namespace "r2" on interface "e0" should have echo both
    And VPP command "show cradle" in namespace "r1" should contain "not sent, 0 went down"
    And VPP command "show cradle" in namespace "r1" should contain "0 failed, 0 went down;"
    And VPP command "show cradle bfd" in namespace "r1" should eventually contain "echo from 10.0.12.1 by 10.0.12.2 at memif1/0"
    And VPP command "show cradle bfd" in namespace "r2" should eventually contain "echo from 10.0.12.2 by 10.0.12.1 at memif1/0"
    And VPP command "show cradle bfd" in namespace "r1" should eventually contain "without a control packet"
    And VPP command "show cradle bfd" in namespace "r1" should contain "1 watch"
    # the Echo packets of r1 come back through r2, which does not look at
    # them, and are noted where they come in
    And VPP command "show errors" in namespace "r1" should eventually contain "cradle-bfd-echo4"
    And VPP command "show interface memif1/0 features" in namespace "r1" should contain "cradle-bfd-echo4"
    And VPP command "show udp ports" in namespace "r1" should contain "cradle-bfd-control4"
    And VPP command "show cradle bfd" in namespace "r1" should eventually not contain "back, down"
    And VPP command "show cradle bfd" in namespace "r1" should eventually not contain "seen, down"
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: Without Echo packets back the session goes down, and comes up again with them
    Given the test topology exists
    And VPP is running in namespace "r1"
    And VPP is running in namespace "r2"
    When I run VPP command "classify table mask l3 ip4 proto l4 dst_port" in namespace "r2"
    And I run VPP command "classify session acl-hit-next deny table-index 0 match l3 ip4 proto 17 l4 dst_port 3785" in namespace "r2"
    And I run VPP command "set interface input acl intfc memif1/0 ip4-table 0" in namespace "r2"
    Then bfd session in namespace "r1" on interface "e0" should be down
    And VPP command "show errors" in namespace "r2" should contain "input ACL session deny drops"
    # the plugin told zebra-rs: the session of the Echo went down there
    And VPP command "show cradle" in namespace "r1" should eventually not contain "not sent, 0 went down"
    And isis neighbor in namespace "r1" at level 2 on interface "e0" should not be up
    When I run VPP command "set interface input acl intfc memif1/0 ip4-table 0 del" in namespace "r2"
    Then bfd session in namespace "r1" on interface "e0" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "e0" should be up
    And bfd session in namespace "r1" on interface "e0" should have echo both
    And ping from "r1" to "10.255.0.2" should eventually succeed

  Scenario: Without control packets the timer in VPP takes the session down
    Given the test topology exists
    And VPP is running in namespace "r1"
    When I run VPP command "classify table mask l3 ip4 proto l4 dst_port" in namespace "r1"
    And I run VPP command "classify session acl-hit-next deny table-index 0 match l3 ip4 proto 17 l4 dst_port 3784" in namespace "r1"
    And I run VPP command "set interface input acl intfc memif1/0 ip4-table 0" in namespace "r1"
    Then bfd session in namespace "r1" on interface "e0" should be down
    # the timer of the plugin, not that of zebra-rs, which waits four times
    # as long while the plugin's is armed
    And VPP command "show cradle" in namespace "r1" should eventually not contain "0 failed, 0 went down;"
    When I run VPP command "set interface input acl intfc memif1/0 ip4-table 0 del" in namespace "r1"
    Then bfd session in namespace "r1" on interface "e0" should be up
    And isis neighbor in namespace "r1" at level 2 on interface "e0" should be up

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop VPP in namespace "r1"
    And I stop VPP in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

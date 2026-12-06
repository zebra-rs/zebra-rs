@isis_metric_style_transition
@isis
Feature: IS-IS moves from narrow to wide metrics through metric-style transition
  A domain moves from narrow metrics to wide ones a router at a time (RFC
  3787 section 5): a router in `transition` says its neighbours and
  prefixes in both styles and reads both, so it reaches a narrow router
  and a wide one alike. A narrow router and a wide one read nothing of
  each other.

    t1 ---p2p--- t2 ---LAN br0--- t3
    narrow       transition       wide, DIS of the LAN

  The domain starts in two halves — t1 and t3 each see t2 and not each
  other, and `show isis summary` names the router whose reachability is
  not used — and is then moved to wide metrics in the order that keeps it
  whole: t3 to transition, t1 to transition, then each to wide.

  t3 is the DIS of the LAN, so the LAN's pseudonode LSP is t3's. When t3
  goes from wide to transition that LSP lists the same members as before,
  in one more TLV: it has to be originated again all the same, or t1,
  which reads narrow metrics, finds no member on the LAN and no way to
  t3.

  Config files: t1.yaml  t2.yaml  t3.yaml

  Scenario: A narrow router and a wide router with a transition router between
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "t1"
    And I create namespace "t2" with loopback and veth interface on the bridge "br0"
    And I create namespace "t3" with loopback and veth interface on the bridge "br0"
    And I connect namespace "t1" interface "t1-t2" to namespace "t2" interface "t2-t1"
    And I start zebra-rs in namespace "t1"
    And I start zebra-rs in namespace "t2"
    And I start zebra-rs in namespace "t3"
    And I apply config "t1.yaml" to namespace "t1"
    And I apply config "t2.yaml" to namespace "t2"
    And I apply config "t3.yaml" to namespace "t3"
    Then show command "show isis route" in namespace "t2" should eventually contain "10.0.92.1/32"
    And show command "show isis route" in namespace "t2" should eventually contain "10.0.92.3/32"
    And show command "show isis route" in namespace "t1" should eventually contain "10.0.92.2/32"
    And show command "show isis route" in namespace "t3" should eventually contain "10.0.92.2/32"

  Scenario: The router in transition says both styles
    Given the test topology exists
    Then show command "show isis summary" in namespace "t2" should contain "Metric style: transition"
    And show command "show isis database detail" in namespace "t1" should contain "Extended IP Reachability: 10.0.92.2/32 (Metric: 10)"
    And show command "show isis database detail" in namespace "t1" should contain "IP Internal Reachability: 10.0.92.2/32 (Metric: 10)"

  Scenario: The narrow router and the wide router do not read each other
    Given the test topology exists
    Then show command "show isis database" in namespace "t1" should eventually contain "t3.00-00"
    And show command "show isis summary" in namespace "t1" should eventually contain "(they advertise wide metrics only): t3"
    And show command "show isis summary" in namespace "t3" should eventually contain "(they advertise narrow metrics only): t1"
    And show command "show isis route" in namespace "t1" should contain "10.0.92.2/32"
    And show command "show isis route" in namespace "t1" should not contain "10.0.92.3/32"
    And show command "show isis route" in namespace "t3" should contain "10.0.92.2/32"
    And show command "show isis route" in namespace "t3" should not contain "10.0.92.1/32"
    And show command "show isis summary" in namespace "t2" should not contain "Warning"

  Scenario: The wide router goes to transition and the narrow router reaches it
    Given the test topology exists
    When I apply command "set router isis metric-style transition" in namespace "t3"
    Then show command "show isis route" in namespace "t1" should eventually contain "10.0.92.3/32"
    And show command "show isis route" in namespace "t3" should eventually contain "10.0.92.1/32"
    And ping from "t1" to "10.0.92.3" should eventually succeed
    And show command "show isis summary" in namespace "t1" should eventually not contain "Warning"
    And show command "show isis summary" in namespace "t3" should eventually not contain "Warning"

  Scenario: The narrow router goes to transition
    Given the test topology exists
    When I apply command "set router isis metric-style transition" in namespace "t1"
    Then show command "show isis database detail" in namespace "t3" should eventually contain "Extended IP Reachability: 10.0.92.1/32 (Metric: 10)"
    And show command "show isis database detail" in namespace "t3" should contain "IP Internal Reachability: 10.0.92.1/32 (Metric: 10)"
    And ping from "t1" to "10.0.92.3" should eventually succeed

  Scenario: Each router goes to wide and the domain stays whole
    Given the test topology exists
    When I apply command "set router isis metric-style wide" in namespace "t1"
    Then show command "show isis route" in namespace "t1" should eventually contain "10.0.92.3/32"
    And ping from "t1" to "10.0.92.3" should eventually succeed
    When I apply command "set router isis metric-style wide" in namespace "t2"
    Then show command "show isis route" in namespace "t1" should eventually contain "10.0.92.3/32"
    And ping from "t1" to "10.0.92.3" should eventually succeed
    When I apply command "delete router isis metric-style" in namespace "t3"
    Then show command "show isis summary" in namespace "t3" should eventually contain "Metric style: wide"
    And show command "show isis database detail" in namespace "t1" should eventually not contain "IP Internal Reachability"
    And show command "show isis route" in namespace "t1" should eventually contain "10.0.92.3/32"
    And ping from "t1" to "10.0.92.3" should eventually succeed
    And ping from "t3" to "10.0.92.1" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "t1"
    And I stop zebra-rs in namespace "t2"
    And I stop zebra-rs in namespace "t3"
    And I delete namespace "t1"
    And I delete namespace "t2"
    And I delete namespace "t3"
    And I delete bridge "br0"
    Then the test environment should be clean

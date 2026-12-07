@isis_metric_style_vrf
@isis
Feature: IS-IS metric-style on a per-VRF instance
  `router isis vrf <name> metric-style` puts the IS-IS instance of one VRF
  on narrow metrics, or in transition, and no other: a provider edge whose
  customer router still runs narrow metrics sets it on that VRF, and its
  default instance and its other VRFs stay as they are.

    v1 [vrf-a: v1-v2 192.168.94.1/30] ---p2p--- v2-v1 192.168.94.2/30 [v2, lo 10.0.94.2/32]
       vrf-a instance: narrow, metric 100,          narrow
       static 203.0.113.0/24 redistributed, external
       default instance: wide

  The per-VRF instance is the IS-IS instance whole, fed the lines of
  `router isis vrf <name>`, so what the style does is what it does in the
  default instance: neighbours and prefixes in the old-style TLVs (2, 128,
  130), a metric above 63 advertised as 63, an external metric read as 64
  more, and a change taken at once.

  What v1's VRF instance sends is read on v2, in `show isis database
  detail`: a per-VRF instance has no `detail` form of its own.

  Config files: v1.yaml  v2.yaml

  Scenario: A VRF instance on narrow metrics next to a narrow router
    Given a clean test environment
    When I create namespace "v1"
    And I create namespace "v2"
    And I connect namespace "v1" interface "v1-v2" to namespace "v2" interface "v2-v1"
    And I start zebra-rs in namespace "v1"
    And I start zebra-rs in namespace "v2"
    And I apply config "v1.yaml" to namespace "v1"
    And I apply config "v2.yaml" to namespace "v2"
    Then show command "show isis vrf vrf-a neighbor" in namespace "v1" should eventually contain "Up"
    And show command "show ip route vrf vrf-a" in namespace "v1" should eventually contain "10.0.94.2/32"
    And show command "show ip route" in namespace "v2" should eventually contain "203.0.113.0/24"

  Scenario: The style is the VRF instance's own
    Given the test topology exists
    Then show command "show isis vrf vrf-a summary" in namespace "v1" should contain "Metric style: narrow"
    And show command "show isis summary" in namespace "v1" should contain "Metric style: wide"

  Scenario: The VRF instance sends the old-style TLVs and no other
    Given the test topology exists
    Then show command "show isis database detail" in namespace "v2" should eventually contain "Neighbor ID: 0000.0000.0002.00, Metric: 63"
    And show command "show isis database detail" in namespace "v2" should contain "IP Internal Reachability: 192.168.94.0/30 (Metric: 63)"
    And show command "show isis database detail" in namespace "v2" should contain "IP External Reachability: 203.0.113.0/24 (Metric: 20, External Metric)"
    And show command "show isis database detail" in namespace "v2" should not contain "Extended IS Reachability"
    And show command "show isis database detail" in namespace "v2" should not contain "Extended IP Reachability"

  Scenario: Routes are computed from the old-style TLVs on both sides
    Given the test topology exists
    Then show command "show ip route vrf vrf-a" in namespace "v1" should eventually contain "10.0.94.2/32 [115/73]"
    And show command "show isis vrf vrf-a route" in namespace "v1" should contain "IP internal"
    And show command "show isis vrf vrf-a route" in namespace "v1" should not contain "TE-IS"
    And show command "show ip route" in namespace "v2" should eventually contain "203.0.113.0/24 [115/94]"
    And show command "show isis route" in namespace "v2" should contain "IP external"

  Scenario: The VRF instance goes to wide and the two stop reading each other
    Given the test topology exists
    When I apply command "set router isis vrf vrf-a metric-style wide" in namespace "v1"
    Then show command "show isis vrf vrf-a summary" in namespace "v1" should eventually contain "(they advertise narrow metrics only): v2"
    And show command "show isis summary" in namespace "v2" should eventually contain "(they advertise wide metrics only)"
    And show command "show ip route vrf vrf-a" in namespace "v1" should eventually not contain "10.0.94.2/32"
    And show command "show ip route" in namespace "v2" should eventually not contain "203.0.113.0/24"
    And show command "show isis database detail" in namespace "v2" should eventually contain "Extended IP Reachability: 192.168.94.0/30 (Metric: 100)"

  Scenario: The VRF instance goes to transition and they read each other again
    Given the test topology exists
    When I apply command "set router isis vrf vrf-a metric-style transition" in namespace "v1"
    Then show command "show ip route vrf vrf-a" in namespace "v1" should eventually contain "10.0.94.2/32 [115/73]"
    And show command "show ip route" in namespace "v2" should eventually contain "203.0.113.0/24 [115/94]"
    And show command "show isis database detail" in namespace "v2" should contain "Extended IP Reachability: 192.168.94.0/30 (Metric: 63)"
    And show command "show isis database detail" in namespace "v2" should contain "IP Internal Reachability: 192.168.94.0/30 (Metric: 63)"
    And show command "show isis vrf vrf-a summary" in namespace "v1" should eventually not contain "Warning"

  Scenario: Deleting the leaf returns the VRF instance to wide
    Given the test topology exists
    When I apply command "delete router isis vrf vrf-a metric-style" in namespace "v1"
    Then show command "show isis vrf vrf-a summary" in namespace "v1" should eventually contain "Metric style: wide"
    And show command "show isis database detail" in namespace "v2" should eventually not contain "192.168.94.0/30 (Metric: 63)"
    And show command "show isis database detail" in namespace "v2" should contain "Extended IP Reachability: 192.168.94.0/30 (Metric: 100)"
    And show command "show isis summary" in namespace "v1" should contain "Metric style: wide"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "v1"
    And I stop zebra-rs in namespace "v2"
    And I delete namespace "v1"
    And I delete namespace "v2"
    Then the test environment should be clean

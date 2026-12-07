@isis_metric_style_one_way
@isis
Feature: IS-IS moves from narrow to wide metrics with no router sending both styles
  `metric-style narrow-transition` and `wide-transition` are the two
  one-way styles: a router sends one style and reads both. A domain moved
  through them has no router that says everything twice, as it has when
  it is moved through `transition`:

    1. every router to `narrow-transition` — nothing changes on the wire,
       each router now reads wide metrics too;
    2. each router to `wide-transition` — it sends wide metrics, which
       the others already read, and still reads their narrow ones;
    3. each router to `wide`.

    m1 (10.0.96.1) ---p2p--- m2 (10.0.96.2) ---LAN br0--- m3 (10.0.96.3)
                                                          DIS of the LAN

  m3 is the first to send wide metrics, and it is the DIS: the LAN's
  pseudonode LSP moves from TLV 2 to TLV 22 with it, and the routers
  still sending narrow metrics have to find the LAN's members there.

  Once m1 is on `narrow-transition` its link is set to metric 100. A
  router that sends old-style TLVs advertises 63, whatever it reads;
  once m1 sends wide metrics it advertises 100, and its route to m3
  goes from 83 to 120.

  That change is also what proves `narrow-transition` sends old-style
  TLVs alone. Going from `narrow` to `narrow-transition` changes nothing
  a router sends, so right after it the database has no wide TLV whether
  the style is right or wrong: an LSP is held back for up to five
  seconds (`lsp-gen-interval`). The LSP that says the new metric is one
  m1 built on `narrow-transition`, and it is that one m3 reads.

  Config files: m1.yaml  m2.yaml  m3.yaml

  Scenario: A domain on narrow metrics
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "m1"
    And I create namespace "m2" with loopback and veth interface on the bridge "br0"
    And I create namespace "m3" with loopback and veth interface on the bridge "br0"
    And I connect namespace "m1" interface "m1-m2" to namespace "m2" interface "m2-m1"
    And I start zebra-rs in namespace "m1"
    And I start zebra-rs in namespace "m2"
    And I start zebra-rs in namespace "m3"
    And I apply config "m1.yaml" to namespace "m1"
    And I apply config "m2.yaml" to namespace "m2"
    And I apply config "m3.yaml" to namespace "m3"
    Then show command "show ip route" in namespace "m1" should eventually contain "10.0.96.3/32 [115/30]"
    And show command "show ip route" in namespace "m3" should eventually contain "10.0.96.1/32"
    And ping from "m1" to "10.0.96.3" should eventually succeed

  Scenario: Every router goes to narrow-transition and keeps its routes
    Given the test topology exists
    When I apply command "set router isis metric-style narrow-transition" in namespace "m1"
    And I apply command "set router isis metric-style narrow-transition" in namespace "m2"
    And I apply command "set router isis metric-style narrow-transition" in namespace "m3"
    Then show command "show isis summary" in namespace "m1" should eventually contain "Metric style: narrow-transition"
    And show command "show isis summary" in namespace "m2" should eventually contain "Metric style: narrow-transition"
    And show command "show isis summary" in namespace "m3" should eventually contain "Metric style: narrow-transition"
    And show command "show ip route" in namespace "m1" should eventually contain "10.0.96.3/32 [115/30]"
    And ping from "m1" to "10.0.96.3" should eventually succeed
    And ping from "m3" to "10.0.96.1" should eventually succeed

  Scenario: A router on narrow-transition sends old-style TLVs alone and a metric above 63 as 63
    Given the test topology exists
    When I apply command "set router isis interface m1-m2 metric 100" in namespace "m1"
    Then show command "show isis database detail" in namespace "m3" should eventually contain "IP Internal Reachability: 192.168.96.0/30 (Metric: 63)"
    And show command "show isis database detail" in namespace "m3" should not contain "Extended IS Reachability"
    And show command "show isis database detail" in namespace "m3" should not contain "Extended IP Reachability"
    And show command "show isis interface detail" in namespace "m1" should contain "Metric: 100 (advertised as 63, metric-style narrow-transition)"
    And show command "show ip route" in namespace "m1" should eventually contain "10.0.96.3/32 [115/83]"
    And ping from "m1" to "10.0.96.3" should eventually succeed

  Scenario: The DIS sends wide metrics and the routers sending narrow ones read it
    Given the test topology exists
    When I apply command "set router isis metric-style wide-transition" in namespace "m3"
    Then show command "show isis database detail" in namespace "m1" should eventually contain "Extended IP Reachability: 10.0.96.3/32 (Metric: 10)"
    And show command "show isis database detail" in namespace "m1" should eventually not contain "IP Internal Reachability: 10.0.96.3/32"
    And show command "show isis database detail" in namespace "m1" should contain "IP Internal Reachability: 10.0.96.2/32 (Metric: 10)"
    And show command "show isis database detail" in namespace "m1" should not contain "Extended IP Reachability: 10.0.96.2/32"
    And show command "show ip route" in namespace "m1" should eventually contain "10.0.96.3/32 [115/83]"
    And show command "show ip route" in namespace "m3" should eventually contain "10.0.96.1/32"
    And ping from "m1" to "10.0.96.3" should eventually succeed
    And ping from "m3" to "10.0.96.1" should eventually succeed
    And show command "show isis summary" in namespace "m1" should not contain "Warning"
    And show command "show isis summary" in namespace "m3" should not contain "Warning"

  Scenario: The other routers go to wide-transition one at a time
    Given the test topology exists
    When I apply command "set router isis metric-style wide-transition" in namespace "m2"
    Then show command "show isis database detail" in namespace "m1" should eventually contain "Extended IP Reachability: 10.0.96.2/32 (Metric: 10)"
    And show command "show ip route" in namespace "m1" should eventually contain "10.0.96.3/32 [115/83]"
    And ping from "m1" to "10.0.96.3" should eventually succeed
    When I apply command "set router isis metric-style wide-transition" in namespace "m1"
    Then show command "show ip route" in namespace "m1" should eventually contain "10.0.96.3/32 [115/120]"
    And show command "show isis interface detail" in namespace "m1" should not contain "advertised as"
    And show command "show isis database detail" in namespace "m3" should eventually contain "Extended IP Reachability: 192.168.96.0/30 (Metric: 100)"
    And show command "show isis database detail" in namespace "m3" should eventually not contain "IP Internal Reachability"
    And ping from "m1" to "10.0.96.3" should eventually succeed
    And ping from "m3" to "10.0.96.1" should eventually succeed

  Scenario: Each router goes to wide
    Given the test topology exists
    When I apply command "set router isis metric-style wide" in namespace "m1"
    Then show command "show ip route" in namespace "m1" should eventually contain "10.0.96.3/32 [115/120]"
    When I apply command "set router isis metric-style wide" in namespace "m2"
    Then show command "show ip route" in namespace "m1" should eventually contain "10.0.96.3/32 [115/120]"
    When I apply command "delete router isis metric-style" in namespace "m3"
    Then show command "show isis summary" in namespace "m3" should eventually contain "Metric style: wide"
    And show command "show ip route" in namespace "m1" should eventually contain "10.0.96.3/32 [115/120]"
    And ping from "m1" to "10.0.96.3" should eventually succeed
    And ping from "m3" to "10.0.96.1" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "m1"
    And I stop zebra-rs in namespace "m2"
    And I stop zebra-rs in namespace "m3"
    And I delete namespace "m1"
    And I delete namespace "m2"
    And I delete namespace "m3"
    And I delete bridge "br0"
    Then the test environment should be clean

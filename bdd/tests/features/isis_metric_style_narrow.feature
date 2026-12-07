@isis_metric_style_narrow
@isis
Feature: IS-IS with narrow metrics (metric-style narrow)
  Three routers configured `metric-style narrow` say their neighbours and
  IPv4 prefixes in the old-style TLVs alone — IS Reachability (2), IP
  Internal Reachability (128) and IP External Reachability (130) — and
  compute their routes from those. They send no TLV 22 and no TLV 135.

    n1 (10.0.90.1) ---p2p--- n2 (10.0.90.2) ---LAN br0--- n3 (10.0.90.3)
        metric 100 on n1                                  static 203.0.113.0/24,
                                                           redistributed, external

  What the topology is there for:

  - n1's link is configured at metric 100. An old-style TLV has six bits
    for a metric, so n1 advertises 63, for the link and for its prefix,
    and says so in `show isis interface detail`.
  - n2 and n3 share a LAN, so the path from n1 to n3 goes through a
    pseudonode, whose LSP must list the LAN's members in TLV 2.
  - n3 redistributes a static route with `metric-type external`, which
    goes in TLV 130 with the I/E bit. An external metric is read as one
    in 64..=127 (RFC 3787 section 5): n1's route costs 73 to n3, plus
    64, plus the 20 n3 advertises.
  - IPv6 reachability (TLV 236) has no old-style form and is used as it
    is: the IPv6 loopbacks are reachable over the narrow topology.
  - Segment Routing and TI-LFA need the wide TLVs. Configured with
    narrow metrics they are accepted, and `show isis summary` says they
    are not advertised.
  - A link's delay is a sub-TLV of the neighbour's entry in TLV 22, so
    it is not advertised either, and the summary says that too. With
    the IPv6 topology of multi-topology the link has an entry in TLV
    222 as well, under every style: the delay is in it, and the summary
    stops naming it.
  - n1's one neighbour is on a point-to-point circuit, which holds no
    DIS election: `show isis interface detail` counts it all the same.

  Config files: n1.yaml  n2.yaml  n3.yaml

  Scenario: Build three narrow-metric routers
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "n1"
    And I create namespace "n2" with loopback and veth interface on the bridge "br0"
    And I create namespace "n3" with loopback and veth interface on the bridge "br0"
    And I connect namespace "n1" interface "n1-n2" to namespace "n2" interface "n2-n1"
    And I start zebra-rs in namespace "n1"
    And I start zebra-rs in namespace "n2"
    And I start zebra-rs in namespace "n3"
    And I apply config "n1.yaml" to namespace "n1"
    And I apply config "n2.yaml" to namespace "n2"
    And I apply config "n3.yaml" to namespace "n3"
    Then show command "show isis route" in namespace "n1" should eventually contain "10.0.90.3/32"
    And show command "show isis route" in namespace "n3" should eventually contain "10.0.90.1/32"

  Scenario: Neighbours and prefixes are in the old-style TLVs and in no other
    Given the test topology exists
    Then show command "show isis summary" in namespace "n1" should contain "Metric style: narrow"
    And show command "show isis database detail" in namespace "n1" should contain "IP Internal Reachability: 10.0.90.2/32 (Metric: 10)"
    And show command "show isis database detail" in namespace "n1" should contain "IP Internal Reachability: 10.0.90.3/32 (Metric: 10)"
    And show command "show isis database detail" in namespace "n1" should contain "IS Reachability:"
    And show command "show isis database detail" in namespace "n1" should not contain "Extended IS Reachability"
    And show command "show isis database detail" in namespace "n1" should not contain "Extended IP Reachability"

  Scenario: Routes are computed from them, across the LAN's pseudonode
    Given the test topology exists
    Then ping from "n1" to "10.0.90.3" should eventually succeed
    And ping from "n3" to "10.0.90.1" should eventually succeed
    And ping from "n1" to "10.0.90.2" should succeed
    And show command "show isis route" in namespace "n1" should contain "pseudo_IS"
    And show command "show isis route" in namespace "n1" should not contain "TE-IS"
    And show command "show isis route" in namespace "n1" should not contain "IP TE"

  Scenario: A metric above 63 is advertised as 63
    Given the test topology exists
    Then show command "show isis interface detail" in namespace "n1" should contain "Metric: 100 (advertised as 63, metric-style narrow), Active neighbors: 1"
    And show command "show isis database detail" in namespace "n2" should contain "Neighbor ID: 0000.0000.0002.00, Metric: 63"
    And show command "show isis database detail" in namespace "n2" should contain "IP Internal Reachability: 192.168.90.0/30 (Metric: 63)"
    And show command "show isis database detail" in namespace "n2" should contain "IPv6 Reachability: 2001:db8:90:a::/64 (Metric: 63)"
    And show command "show ip route" in namespace "n1" should eventually contain "10.0.90.2/32 [115/73]"
    And show command "show ip route" in namespace "n1" should eventually contain "10.0.90.3/32 [115/83]"

  Scenario: A redistributed route with an external metric type is in TLV 130
    Given the test topology exists
    Then show command "show isis database detail" in namespace "n1" should eventually contain "IP External Reachability: 203.0.113.0/24 (Metric: 20, External Metric)"
    And show command "show isis route" in namespace "n1" should eventually contain "203.0.113.0/24"
    And show command "show isis route" in namespace "n1" should contain "IP external"
    And show command "show ip route" in namespace "n1" should eventually contain "203.0.113.0/24 [115/157]"

  Scenario: IPv6 reachability is used under narrow metrics
    Given the test topology exists
    Then show command "show isis database detail" in namespace "n1" should contain "IPv6 Reachability: 2001:db8:90::3/128"
    And ping from "n1" to "2001:db8:90::3" should eventually succeed

  Scenario: Segment Routing and TI-LFA with narrow metrics are accepted and warned about
    Given the test topology exists
    Then show command "show isis summary" in namespace "n1" should not contain "Warning"
    When I apply command "set router isis segment-routing mpls" in namespace "n1"
    And I apply command "set router isis fast-reroute ti-lfa" in namespace "n1"
    Then show command "show isis summary" in namespace "n1" should eventually contain "Warning: configured, and not advertised under metric-style narrow: segment-routing mpls, fast-reroute ti-lfa"
    And ping from "n1" to "10.0.90.3" should eventually succeed

  # Last before the teardown: multi-topology on n1 alone moves its IPv6
  # prefixes to a topology n2 and n3 are not in.
  Scenario: A link's delay with narrow metrics is warned about, until TLV 222 carries it
    Given the test topology exists
    When I apply command "set router isis interface n1-n2 te-metric unidirectional-delay 2000" in namespace "n1"
    Then show command "show isis summary" in namespace "n1" should eventually contain "Warning: configured, and not advertised under metric-style narrow: segment-routing mpls, fast-reroute ti-lfa, interface te-metric"
    When I apply command "set router isis multi-topology ipv6-unicast" in namespace "n1"
    Then show command "show isis database detail" in namespace "n1" should eventually contain "Unidirectional Link Delay: 2000 us"
    And show command "show isis database detail" in namespace "n1" should not contain "Extended IS Reachability"
    And show command "show isis summary" in namespace "n1" should eventually not contain "interface te-metric"
    And show command "show isis summary" in namespace "n1" should contain "Warning: configured, and not advertised under metric-style narrow: segment-routing mpls, fast-reroute ti-lfa"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "n1"
    And I stop zebra-rs in namespace "n2"
    And I stop zebra-rs in namespace "n3"
    And I delete namespace "n1"
    And I delete namespace "n2"
    And I delete namespace "n3"
    And I delete bridge "br0"
    Then the test environment should be clean

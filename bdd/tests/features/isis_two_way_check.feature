@isis_two_way_check
@isis
Feature: IS-IS uses a link only when both ends report it
  A router lists a neighbour in its LSP from the moment its own end of
  the adjacency is up until its own end is down. The two ends of a link
  do not go down together: each holds the other for as long as the
  other's last Hello asked, and the two may have asked for different
  times. Between the two moments one end lists the link and the other
  does not, and a path over it leads into a link that carries nothing.
  The two-way connectivity check is the SPF's guard: a link from one
  system to another is used only when the second lists the first too.

                 w1 (10.0.93.1)
        metric 15 /        \ metric 100
                 w2 ------- w3
                   metric 10

  w3's best path to w1 is through w2, at 35; its own link to w1 costs
  110. w1 asks w2 to hold its adjacency for 300 s, w2 asks w1 for the
  default 30 s. Then the link between w1 and w2 stops carrying frames,
  in both directions, with no change of state an interface could see:
  an nftables rule drops everything that leaves either end. w1 gives w2
  up after 30 s, lists it no more, and says so in an LSP that reaches w3
  and w2 over the other links. w2 goes on listing w1 for 300 s.

  Without the check w2 and w3 kept the path over the dead link for those
  270 s. With it they move to the link both ends report as soon as w1's
  LSP arrives, and move back when the link carries frames again.

  The steps that wait for a route wait a minute at most, well inside the
  300 s: that the route moved is not w2's hold timer running out, and
  the steps after say w2 still has w1 Up and still lists it. The link
  costs 15 at both ends, a metric no other link has, so that an entry of
  the database at that metric is one end of it listing the other: w2
  listing w1 (0000.0000.0001), or w1 listing w2.

  The drop is on the egress of each end. The IS-IS socket takes a frame
  before an ingress hook sees it, so a drop on ingress would hide
  nothing from the daemon.

  Requires nft on the host.

  Config files: w1.yaml  w2.yaml  w3.yaml

  Scenario: Three routers in a triangle, the shortest path over two links
    Given a clean test environment
    When I create namespace "w1"
    And I create namespace "w2"
    And I create namespace "w3"
    And I connect namespace "w1" interface "w1-w2" to namespace "w2" interface "w2-w1"
    And I connect namespace "w2" interface "w2-w3" to namespace "w3" interface "w3-w2"
    And I connect namespace "w1" interface "w1-w3" to namespace "w3" interface "w3-w1"
    And I start zebra-rs in namespace "w1"
    And I start zebra-rs in namespace "w2"
    And I start zebra-rs in namespace "w3"
    And I apply config "w1.yaml" to namespace "w1"
    And I apply config "w2.yaml" to namespace "w2"
    And I apply config "w3.yaml" to namespace "w3"
    Then show command "show ip route" in namespace "w3" should eventually contain "10.0.93.1/32 [115/35] via 192.168.93.5, w3-w2"
    And show command "show ip route" in namespace "w2" should eventually contain "10.0.93.1/32 [115/25] via 192.168.93.1, w2-w1"
    And show command "show isis neighbor" in namespace "w2" should contain "w1"
    And show command "show isis database detail" in namespace "w3" should eventually contain "Neighbor ID: 0000.0000.0002.00, Metric: 15"
    And show command "show isis database detail" in namespace "w3" should contain "Neighbor ID: 0000.0000.0001.00, Metric: 15"

  Scenario: The link dies silently, one end gives it up and the other still holds it
    Given the test topology exists
    When I execute "nft add table netdev cut" in namespace "w1"
    And I execute "nft add chain netdev cut out { type filter hook egress device w1-w2 priority 0 ; }" in namespace "w1"
    And I execute "nft add rule netdev cut out drop" in namespace "w1"
    And I execute "nft add table netdev cut" in namespace "w2"
    And I execute "nft add chain netdev cut out { type filter hook egress device w2-w1 priority 0 ; }" in namespace "w2"
    And I execute "nft add rule netdev cut out drop" in namespace "w2"
    Then show command "show ip route" in namespace "w3" should eventually contain "10.0.93.1/32 [115/110] via 192.168.93.9, w3-w1"
    And show command "show ip route" in namespace "w2" should eventually contain "10.0.93.1/32 [115/120] via 192.168.93.6, w2-w3"
    And show command "show isis interface detail" in namespace "w2" should contain "Adjacency: Up 0000.0000.0001.00"
    And show command "show isis database detail" in namespace "w3" should contain "Neighbor ID: 0000.0000.0001.00, Metric: 15"
    And show command "show isis database detail" in namespace "w3" should not contain "Neighbor ID: 0000.0000.0002.00, Metric: 15"
    And ping from "w3" to "10.0.93.1" should eventually succeed
    And ping from "w2" to "10.0.93.1" should eventually succeed

  Scenario: The link carries frames again and both ends report it
    Given the test topology exists
    When I execute "nft delete table netdev cut" in namespace "w1"
    And I execute "nft delete table netdev cut" in namespace "w2"
    Then show command "show ip route" in namespace "w3" should eventually contain "10.0.93.1/32 [115/35] via 192.168.93.5, w3-w2"
    And show command "show ip route" in namespace "w2" should eventually contain "10.0.93.1/32 [115/25] via 192.168.93.1, w2-w1"
    And show command "show isis database detail" in namespace "w3" should eventually contain "Neighbor ID: 0000.0000.0002.00, Metric: 15"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "w1"
    And I stop zebra-rs in namespace "w2"
    And I stop zebra-rs in namespace "w3"
    And I delete namespace "w1"
    And I delete namespace "w2"
    And I delete namespace "w3"
    Then the test environment should be clean

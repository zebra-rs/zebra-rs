@serial
@bgp_promoted_repair
Feature: BGP traffic while a TI-LFA repair is promoted
  As a network operator
  I want `fast-reroute backup-as-primary` to leave BGP traffic working
  So that I can put traffic on a repair to test it while every link is up.

  A promoted repair is the IGP's route in the kernel, and the first hop of
  a repair delivers only what carries the repair's labels. A VPN route
  takes them, along with its own, and follows the repair. A plain BGP
  route takes an address and an interface and no labels, so it has to keep
  to the shortest path. On the repair's first hop its packets would come
  straight back: here, b has its shortest path to d through s.

  Test Topology (IS-IS metric):
  ```
                 to-n       to-s       to-d       to-n
              ┌───────────────── n ─────────────────┐
              │   10.0.12.0/30 (10)  10.0.24.0/30 (10)
           ┌──┴──┐                               ┌──┴──┐
           │  s  │ AS 65001            AS 65004  │  d  ├── lan0, lan1, cust0
           └──┬──┘                               └──┬──┘
              │   10.0.13.0/30 (10)  10.0.34.0/30 (1000)
              └───────────────── b ─────────────────┘
                 to-b       to-s       to-d       to-b

     lo: s 10.0.0.1, n 10.0.0.2, b 10.0.0.3, d 10.0.0.4 (svc0: 10.0.0.44)
  ```

  - IS-IS level 2 with SR-MPLS and TI-LFA. The Prefix-SID labels are
    16100, 16200, 16300 and 16400. The repair of s for d protects n: to b
    (16300), over the link from b to d (the Adjacency-SID of b).
  - s, n and b each have an eBGP session with d, between the loopbacks. d
    announces 10.99.0.0/24 (lan0) and 10.98.0.0/24 (lan1), and to s also
    10.50.4.0/24 (cust0) as VPNv4.
  - A repair protects the first router of the path, so there is none for a
    router next to s, and d has to be two hops away.

  Config files: s.yaml (the router under test), n.yaml, b.yaml, d.yaml.

  Scenario: Setup topology and establish eBGP between the loopbacks
    Given a clean test environment
    When I create namespace "s"
    And I create namespace "n"
    And I create namespace "b"
    And I create namespace "d"
    And I connect namespace "s" interface "to-n" to namespace "n" interface "to-s"
    And I connect namespace "n" interface "to-d" to namespace "d" interface "to-n"
    And I connect namespace "s" interface "to-b" to namespace "b" interface "to-s"
    And I connect namespace "b" interface "to-d" to namespace "d" interface "to-b"
    And I execute "ip link add svc0 type dummy" in namespace "d"
    And I execute "ip link set svc0 up" in namespace "d"
    And I execute "ip link add lan0 type dummy" in namespace "d"
    And I execute "ip link set lan0 up" in namespace "d"
    And I execute "ip link add lan1 type dummy" in namespace "d"
    And I execute "ip link set lan1 up" in namespace "d"
    And I execute "ip link add cust0 type dummy" in namespace "d"
    And I execute "ip link set cust0 up" in namespace "d"
    And I execute "ip link add cust0 type dummy" in namespace "s"
    And I execute "ip link set cust0 up" in namespace "s"
    And I start zebra-rs in namespace "s"
    And I start zebra-rs in namespace "n"
    And I start zebra-rs in namespace "b"
    And I start zebra-rs in namespace "d"
    And I apply config "s.yaml" to namespace "s"
    And I apply config "n.yaml" to namespace "n"
    And I apply config "b.yaml" to namespace "b"
    And I apply config "d.yaml" to namespace "d"
    Then BGP session in "s" to "10.0.0.4" should eventually be "Established"
    And BGP session in "n" to "10.0.0.4" should eventually be "Established"
    And BGP session in "b" to "10.0.0.4" should eventually be "Established"

  Scenario: Before the promotion everything is on the shortest path
    Given the test topology exists
    Then kernel route "10.0.0.4" in namespace "s" should eventually contain "encap mpls  16400 via 10.0.12.2 dev to-n proto isis metric 30"
    And kernel route "10.99.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And kernel route "10.98.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And command "ip route show vrf cust 10.50.4.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And ping from "s" to "10.99.0.1" should eventually succeed
    And command "ping -c 2 -W 1 -I cust 10.50.4.1" in namespace "s" should eventually contain " 0% packet loss"
    # What the scenarios below rest on: b sends these packets back to s.
    And kernel route "10.99.0.0/24" in namespace "b" should eventually contain "via 10.0.13.1 dev to-s proto bgp"
    And kernel route "10.98.0.0/24" in namespace "b" should eventually contain "via 10.0.13.1 dev to-s proto bgp"

  Scenario: The promoted repair carries the VPN traffic and not the plain BGP traffic
    Given the test topology exists
    When I apply command "set router isis fast-reroute backup-as-primary" in namespace "s"
    And I run "clear isis spf" in namespace "s"
    Then kernel route "10.0.0.4" in namespace "s" should eventually contain "via 10.0.13.2 dev to-b proto isis metric 30"
    And kernel route "10.0.0.4" in namespace "s" should eventually contain "encap mpls  16300/"
    # The VPN route has the labels of the repair in front of its own.
    And command "ip route show vrf cust 10.50.4.0/24" in namespace "s" should eventually contain "encap mpls  16300/"
    And command "ip route show vrf cust 10.50.4.0/24" in namespace "s" should eventually contain "via 10.0.13.2 dev to-b proto bgp"
    And ping from "s" to "10.0.0.4" should succeed
    And command "ping -c 2 -W 1 -I cust 10.50.4.1" in namespace "s" should eventually contain " 0% packet loss"
    # BGP has heard of the promotion: the VPN route moved. A plain route
    # that is going to move as well has done so after this wait.
    When I wait 5 seconds
    Then kernel route "10.99.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And ping from "s" to "10.99.0.1" should succeed
    And ping from "s" to "10.98.0.1" should succeed

  Scenario: A BGP route that arrives while the repair is promoted
    Given the test topology exists
    When I apply command "delete router bgp afi-safi ipv4 network 10.99.0.0/24" in namespace "d"
    Then kernel route "10.99.0.0/24" in namespace "s" should eventually be gone
    When I apply command "set router bgp afi-safi ipv4 network 10.99.0.0/24" in namespace "d"
    Then kernel route "10.99.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And ping from "s" to "10.99.0.1" should eventually succeed

  Scenario: A BGP route to its own next hop
    Given the test topology exists
    # d announces the loopback of the session too. The route is preferred
    # to that of IS-IS, and is what its own next hop resolves through.
    When I apply command "set router bgp afi-safi ipv4 network 10.0.0.4/32" in namespace "d"
    Then kernel route "10.0.0.4" in namespace "s" should eventually contain "proto bgp"
    And kernel route "10.0.0.4" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    When I wait 5 seconds
    Then kernel route "10.0.0.4" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And ping from "s" to "10.0.0.4" should succeed
    And ping from "s" to "10.99.0.1" should succeed
    And BGP session in "s" to "10.0.0.4" should be "Established"
    When I apply command "delete router bgp afi-safi ipv4 network 10.0.0.4/32" in namespace "d"
    Then kernel route "10.0.0.4" in namespace "s" should eventually contain "via 10.0.13.2 dev to-b proto isis metric 30"
    And kernel route "10.99.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"

  Scenario: The next hop a table-map sets
    Given the test topology exists
    # The table-map moves 10.98.0.0/24 to 10.0.0.44, which no route came
    # with. It is two hops away: the kernel can only reach it by the first
    # of them, and that is the one of the shortest path.
    When I apply command "set router bgp afi-safi ipv4 table-map TM" in namespace "s"
    Then kernel route "10.0.0.44" in namespace "s" should eventually contain "via 10.0.13.2 dev to-b proto isis metric 30"
    And show command "show ip route" in namespace "s" should eventually contain "via 10.0.0.44 (recursive)"
    And kernel route "10.98.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And ping from "s" to "10.98.0.1" should eventually succeed

  Scenario: After the promotion ends everything is on the shortest path again
    Given the test topology exists
    When I apply command "delete router isis fast-reroute backup-as-primary" in namespace "s"
    And I run "clear isis spf" in namespace "s"
    Then kernel route "10.0.0.4" in namespace "s" should eventually contain "encap mpls  16400 via 10.0.12.2 dev to-n proto isis metric 30"
    And command "ip route show vrf cust 10.50.4.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And kernel route "10.99.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And kernel route "10.98.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And ping from "s" to "10.99.0.1" should eventually succeed
    And ping from "s" to "10.98.0.1" should eventually succeed
    And command "ping -c 2 -W 1 -I cust 10.50.4.1" in namespace "s" should eventually contain " 0% packet loss"

  Scenario: The next hop of the table-map follows the IGP and is let go with the map
    Given the test topology exists
    # The link to n stays up; IS-IS just prefers the way through b now, on
    # s and on b.
    When I apply command "set router isis interface to-n metric 2000" in namespace "s"
    Then kernel route "10.98.0.0/24" in namespace "s" should eventually contain "via 10.0.13.2 dev to-b proto bgp"
    And ping from "s" to "10.98.0.1" should eventually succeed
    When I apply command "set router isis interface to-n metric 10" in namespace "s"
    Then kernel route "10.98.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And ping from "s" to "10.98.0.1" should eventually succeed
    When I apply command "delete router bgp afi-safi ipv4 table-map TM" in namespace "s"
    Then show command "show ip route" in namespace "s" should eventually not contain "via 10.0.0.44 (recursive)"
    And kernel route "10.98.0.0/24" in namespace "s" should eventually contain "via 10.0.12.2 dev to-n proto bgp"
    And ping from "s" to "10.98.0.1" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "s"
    And I stop zebra-rs in namespace "n"
    And I stop zebra-rs in namespace "b"
    And I stop zebra-rs in namespace "d"
    And I delete namespace "s"
    And I delete namespace "n"
    And I delete namespace "b"
    And I delete namespace "d"
    Then the test environment should be clean

@serial
@bgp_vrf_srv6_throw
Feature: A VRF's SRv6 routes forward though its IPv6 table ends in an unreachable default
  As a network operator
  I want what a VRF has no route for to stay out of the global table
  And the SRv6 routes of the VRF to forward all the same

  A packet a route of the VRF encapsulates is looked up again by its
  outer destination, the SID of the remote PE, and that lookup starts in
  the VRF's IPv6 table. The way to the SID is in the main table. For each
  SID the VRF's routes send to, zebra-rs therefore puts

      throw SID/128 metric 1

  into the VRF's IPv6 table: for that address, and no other, the lookup
  goes on to the main table. The routes of one table share it, IPv4 and
  IPv6 ones alike, and it goes with the last of them. The SIDs the main
  table's SRv6 routes send to have one as well.

      ceA eth0 --- ce1 [vrf-cust] z1 ==== z2 [vrf-cust] ce2 --- eth0 ceB
                                  z1 g1 --- eth0 hg

  hg is a host of z1's global table. That table is given a route back to
  ceA by hand, so that a packet from ceA which the global table forwarded
  to hg would be answered.

  Config files:
  - z1.yaml, z2.yaml: the two PEs, one SID for each VRF.
  - z1-ce.yaml: z1 with a BGP session to ceA in the VRF.
  - ceA.yaml: ceA announces the address of z2's SID with MED 1.
  - ceA-default.yaml: ceA announces default routes with the metric of the
    VRF's unreachable default.
  - z1-steer.yaml: z1 with a static SRv6 route in the global table.
  - z1-list.yaml, z1-bsid.yaml, z2-bsid.yaml: the way to z2's SID goes
    through a SID of z1 itself.
  - z1-inside.yaml: z1 with an SRv6 route to a SID behind ceA.
  - z1-upgrade.yaml: z1 without BGP, with a static route of metric 1.
  - z1-nobgp.yaml: z1 without BGP.
  - z1-novrf.yaml: z1 without BGP and without the VRF.

  Scenario: Setup two SRv6 PEs and a host in the global table
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I create namespace "ceA"
    And I create namespace "ceB"
    And I create namespace "hg"
    And I connect namespace "z1" interface "z1-z2" to namespace "z2" interface "z2-z1"
    And I connect namespace "z1" interface "ce1" to namespace "ceA" interface "eth0"
    And I connect namespace "z2" interface "ce2" to namespace "ceB" interface "eth0"
    And I connect namespace "z1" interface "g1" to namespace "hg" interface "eth0"
    And I add address "10.1.1.2/24" to interface "eth0" in namespace "ceA"
    And I add address "2001:db8:a::2/64" to interface "eth0" in namespace "ceA"
    And I add address "10.2.2.2/24" to interface "eth0" in namespace "ceB"
    And I add address "2001:db8:b::2/64" to interface "eth0" in namespace "ceB"
    And I add address "2001:db8:99::2/64" to interface "eth0" in namespace "hg"
    And I add route "0.0.0.0/0" via "10.1.1.1" in namespace "ceA"
    And I add route "::/0" via "2001:db8:a::1" in namespace "ceA"
    And I add route "0.0.0.0/0" via "10.2.2.1" in namespace "ceB"
    And I add route "::/0" via "2001:db8:b::1" in namespace "ceB"
    And I add route "::/0" via "2001:db8:99::1" in namespace "hg"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "2001:db8::2" should eventually be "Established"
    And ping from "z1" to "2001:db8:99::2" should eventually succeed
    When I execute "ip -6 route add 2001:db8:a::/64 dev ce1" in namespace "z1"

  Scenario: The VRF's table ends, but for the SID its routes send to
    Given the test topology exists
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    And command "ip route show vrf vrf-cust" in namespace "z1" should eventually contain "segs 1 [ fcbb:bbbb:2:40:: ]"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "segs 1 [ fcbb:bbbb:2:40:: ]"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: dev lo proto zebra metric 1 "
    # It is the kernel's affair, and not a route of the RIB.
    And show command "show ipv6 route vrf vrf-cust" in namespace "z1" should eventually contain "2001:db8:b::/64"
    And show command "show ipv6 route vrf vrf-cust" in namespace "z1" should not contain "fcbb:bbbb:2:40::/128"

  Scenario: The VRF's SRv6 routes forward, for both families
    Given the test topology exists
    Then ping from "ceA" to "2001:db8:b::2" should eventually succeed
    And ping from "ceA" to "10.2.2.2" should eventually succeed
    And ping from "ceB" to "2001:db8:a::2" should eventually succeed
    And ping from "ceB" to "10.1.1.2" should eventually succeed

  # The ping above shows that ceA's packets arrive in the VRF. Left open,
  # the VRF's table lets this one on to hg, which answers.
  Scenario: What the VRF has no route for does not reach the global table
    Given the test topology exists
    Then command "tests/scripts/ping_once.sh 2001:db8:99::2" in namespace "ceA" should eventually contain "From 2001:db8:a::1 icmp_seq=1 Destination unreachable: No route"
    And command "tests/scripts/ping_once.sh 2001:db8:99::2" in namespace "ceA" should not contain "1 received"

  Scenario: The throw route stays as long as one route sends to the SID
    Given the test topology exists
    When I apply command "delete router bgp vrf vrf-cust afi-safi ipv4 network 10.2.2.0/24" in namespace "z2"
    Then command "ip route show vrf vrf-cust" in namespace "z1" should eventually not contain "10.2.2.0/24"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed
    When I apply command "delete router bgp vrf vrf-cust afi-safi ipv6 network 2001:db8:b::/64" in namespace "z2"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "2001:db8:b::/64"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "throw "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"

  Scenario: An IPv4 route alone brings the throw route back
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-cust afi-safi ipv4 network 10.2.2.0/24" in namespace "z2"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    And ping from "ceA" to "10.2.2.2" should eventually succeed

  Scenario: The IPv6 route shares it again
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-cust afi-safi ipv6 network 2001:db8:b::/64" in namespace "z2"
    Then ping from "ceA" to "2001:db8:b::2" should eventually succeed

  # A route of the global table can encapsulate in its turn on the way to
  # the VRF's SID (a TI-LFA repair, a Mirror SID). The lookup by its SID
  # starts in the VRF's table again. That such a packet arrives is shown
  # by `mirror_sid_node_vpn.feature`.
  Scenario: The SIDs the global table's routes send to have a throw route too
    Given the test topology exists
    When I apply config "z1-steer.yaml" to namespace "z1"
    Then command "ip -6 route show 2001:db8:77::/64" in namespace "z1" should eventually contain "segs 1 [ fcbb:bbbb:2:: ]"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:: dev lo proto zebra metric 1 "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    When I apply config "z1.yaml" to namespace "z1"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "throw fcbb:bbbb:2:: "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed

  # The global table's route to z2's SID sends to a SID of z1 first. That
  # goes on to the next segment, by a lookup in the VRF's table again.
  Scenario: A SID of this node goes on to the next segment of the list
    Given the test topology exists
    When I execute "ip -6 route add fcbb:bbbb:2:d::/128 encap seg6local action End.DT6 table 254 dev sr0" in namespace "z2"
    And I apply config "z1-list.yaml" to namespace "z1"
    Then command "ip -6 route show fcbb:bbbb:2:40::/128" in namespace "z1" should eventually contain "segs 2 [ fcbb:bbbb:1:: fcbb:bbbb:2:d:: ]"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:1:: "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:d:: "
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed
    And ping from "ceA" to "10.2.2.2" should eventually succeed

  Scenario: A Binding SID of this node sends to the segments of its policy
    Given the test topology exists
    When I execute "ip -6 route add fcbb:bbbb:2:e::/128 encap seg6local action End.DT6 table 254 dev sr0" in namespace "z2"
    And I apply config "z2-bsid.yaml" to namespace "z2"
    And I apply config "z1-bsid.yaml" to namespace "z1"
    Then command "ip -6 route show fcbb:bbbb:2:40::/128" in namespace "z1" should eventually contain "segs 2 [ fcbb:bbbb:1:b6:: fcbb:bbbb:2:d:: ]"
    And command "ip -6 route show fcbb:bbbb:1:b6::/128" in namespace "z1" should eventually contain "action End.B6.Encaps"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:1:b6:: "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:e:: "
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed
    And ping from "ceA" to "10.2.2.2" should eventually succeed

  Scenario: The throw routes go with the Binding SID
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "throw fcbb:bbbb:1:b6:: "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "throw fcbb:bbbb:2:e:: "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed

  # ceB's packet comes out of the tunnel in z1's VRF and is encapsulated
  # there, to a SID that only the VRF has a route to.
  Scenario: A SID behind a customer is reached in the VRF
    Given the test topology exists
    When I execute "sysctl -w net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.eth0.seg6_enabled=1" in namespace "ceA"
    And I execute "ip -6 addr add 2001:db8:77:1::1/128 dev lo" in namespace "ceA"
    And I execute "ip -6 route add fcbb:bbbb:77::1/128 encap seg6local action End.DT6 table 255 dev eth0" in namespace "ceA"
    And I apply command "set router static vrf vrf-cust ipv6 route fcbb:bbbb:77::/48 nexthop 2001:db8:a::2" in namespace "z1"
    And I apply config "z1-inside.yaml" to namespace "z1"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "segs 1 [ fcbb:bbbb:77::1 ]"
    And ping from "ceB" to "2001:db8:77:1::1" should eventually succeed
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should not contain "throw fcbb:bbbb:77::1 "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "

  # The kernel has one route for an address and a metric, and the MED of a
  # BGP route is its metric: at 1 the customer's would replace the throw
  # route, draw the encapsulated packets to ceA, and leave nothing behind
  # when it goes.
  Scenario: A customer's route to the SID's address does not replace the throw route
    Given the test topology exists
    When I apply config "z1-ce.yaml" to namespace "z1"
    And I start zebra-rs in namespace "ceA"
    And I apply config "ceA.yaml" to namespace "ceA"
    Then command "ip -6 route show vrf vrf-cust proto bgp" in namespace "z1" should eventually contain "via 2001:db8:a::2 dev ce1 metric "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: dev lo proto zebra metric 1 "
    And ping from "ceA" to "10.2.2.2" should eventually succeed

  Scenario: Nor does it take the throw route along when it goes
    Given the test topology exists
    When I apply command "delete router static ipv6 route fcbb:bbbb:2:40::/128" in namespace "ceA"
    Then command "ip -6 route show vrf vrf-cust proto bgp" in namespace "z1" should eventually not contain "via 2001:db8:a::2 dev ce1 metric "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: dev lo proto zebra metric 1 "
    And ping from "ceA" to "10.2.2.2" should eventually succeed

  # The same of the route the table ends in, which has a metric of its own.
  Scenario: A customer's default route does not replace the unreachable default
    Given the test topology exists
    When I apply config "ceA-default.yaml" to namespace "ceA"
    Then command "ip -6 route show vrf vrf-cust default" in namespace "z1" should eventually contain "dev ce1 "
    And command "ip route show vrf vrf-cust default" in namespace "z1" should eventually contain "dev ce1 "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    And command "ip route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default metric 4278198272"

  Scenario: The customer goes, and the VRF's tables still end
    Given the test topology exists
    When I stop zebra-rs in namespace "ceA"
    And I apply config "z1.yaml" to namespace "z1"
    Then command "ip -6 route show vrf vrf-cust default" in namespace "z1" should eventually not contain "dev ce1 "
    And command "ip route show vrf vrf-cust default" in namespace "z1" should eventually not contain "dev ce1 "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    And command "ip route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default metric 4278198272"
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed

  # The kernel drops the routes of a link that goes down itself. The
  # throw route, which goes through no link, is there when they are back.
  Scenario: The link between the PEs goes down and comes back
    Given the test topology exists
    When I execute "ip link set z2-z1 down" in namespace "z2"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "segs 1"
    When I execute "ip link set z2-z1 up" in namespace "z2"
    Then ping from "ceA" to "10.2.2.2" should eventually succeed
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "

  # The kernel has the IPv6 routes without a next hop on the loopback, and
  # drops them when it goes down.
  Scenario: The loopback goes down and comes back
    Given the test topology exists
    When I execute "ip link set lo down" in namespace "z1"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "unreachable default"
    When I execute "ip link set lo up" in namespace "z1"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    And BGP session in "z1" to "2001:db8::2" should eventually be "Established"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed
    And command "tests/scripts/ping_once.sh 2001:db8:99::2" in namespace "ceA" should not contain "1 received"

  # Killed, the daemon takes nothing away. Started again with the same
  # configuration it takes its own throw route over, and the sweep of
  # what was left leaves it alone.
  Scenario: A throw route a killed daemon left is taken over
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    Then command "ip -6 route show table all" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    When I start zebra-rs in namespace "z1" sweeping leftovers after 25 seconds
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "2001:db8::2" should eventually be "Established"
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed
    When I wait 30 seconds
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed
    And ping from "ceA" to "10.2.2.2" should eventually succeed

  Scenario: A throw route a killed daemon left and no route needs is swept
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    Then command "ip -6 route show table all" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    When I start zebra-rs in namespace "z1" sweeping leftovers after 10 seconds
    And I apply config "z1-nobgp.yaml" to namespace "z1"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "2001:db8:a::/64"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "throw "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"

  Scenario: BGP is back before the daemon is killed once more
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then ping from "ceA" to "2001:db8:b::2" should eventually succeed

  # As a zebra-rs without the throw routes leaves it: its SRv6 routes go on
  # forwarding, also when the new one ends the VRF's table. The way back
  # is made by hand, since z2 withdraws it with the session.
  Scenario: The SRv6 routes an earlier version left forward until the sweep
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I execute "ip -6 route del throw fcbb:bbbb:2:40:: vrf vrf-cust metric 1" in namespace "z1"
    And I execute "ip -6 route del unreachable default vrf vrf-cust metric 4278198272" in namespace "z1"
    And I execute "ip -6 route add 2001:db8:66::/64 via 2001:db8:a::2 dev ce1 vrf vrf-cust proto static metric 1" in namespace "z1"
    And I execute "ip -6 route add throw fcbb:bbbb:1:40:: vrf vrf-cust metric 3" in namespace "z2"
    And I execute "ip -6 route add 2001:db8:a::/64 encap seg6 mode encap segs fcbb:bbbb:1:40:: dev z2-z1 vrf vrf-cust metric 9999" in namespace "z2"
    And I start zebra-rs in namespace "z1" sweeping leftovers after 60 seconds
    And I apply config "z1-upgrade.yaml" to namespace "z1"
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "
    And ping from "ceA" to "2001:db8:b::2" should eventually succeed

  # A static route of metric 1 is installed at 2, where it does not replace
  # the one the earlier version had at 1.
  Scenario: A static route of metric 1 an earlier version left is taken over
    Given the test topology exists
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "via 2001:db8:a::3 dev ce1 proto zebra metric 2 "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should not contain "proto static"

  Scenario: With the SRv6 routes the sweep takes their throw routes
    Given the test topology exists
    When I wait 55 seconds
    Then command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "segs "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually not contain "throw "
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "unreachable default dev lo metric 4278198272"
    When I execute "ip -6 route del throw fcbb:bbbb:1:40:: vrf vrf-cust metric 3" in namespace "z2"
    And I execute "ip -6 route del 2001:db8:a::/64 vrf vrf-cust metric 9999" in namespace "z2"

  Scenario: BGP is back, and with it the throw route
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then ping from "ceA" to "2001:db8:b::2" should eventually succeed
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "

  Scenario: A deleted VRF leaves neither behind
    Given the test topology exists
    When I apply config "z1-novrf.yaml" to namespace "z1"
    Then command "ip -d link show type vrf" in namespace "z1" should eventually not contain "vrf-cust"
    And command "ip -6 route show table all" in namespace "z1" should eventually not contain "throw "
    And command "ip -6 route show table all" in namespace "z1" should eventually not contain "unreachable default"

  Scenario: The VRF is made again
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then ping from "ceA" to "2001:db8:b::2" should eventually succeed
    And command "ip -6 route show vrf vrf-cust" in namespace "z1" should eventually contain "throw fcbb:bbbb:2:40:: "

  # Asked to stop, as its service does it (SIGINT), it takes both along.
  Scenario: A stopped daemon leaves neither behind
    Given the test topology exists
    When I execute "tests/scripts/interrupt_daemon.sh" in namespace "z1"
    Then command "ip -6 route show table all" in namespace "z1" should eventually not contain "throw "
    And command "ip -6 route show table all" in namespace "z1" should eventually not contain "unreachable default"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "ceA"
    And I delete namespace "ceB"
    And I delete namespace "hg"
    Then the test environment should be clean

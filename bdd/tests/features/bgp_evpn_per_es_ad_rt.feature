@bgp_evpn_per_es_ad_rt
Feature: A per-ES Ethernet A-D route carries the route targets of its EVIs
  As a network operator
  I want the per-ES Ethernet A-D routes of an Ethernet Segment to carry the
  route target of every EVI on the segment (RFC 7432 §8.2.1.1)
  So that a PE which imports them by route target, as FRR does, uses this PE
  for the segment

  FRR activates a PE on a segment when a VNI has imported both its per-ES and
  its per-EVI Ethernet A-D. zebra-rs sent the per-ES one with the ES-Import
  route target alone: FRR left the PE out, had no FDB entry for the MACs
  behind the segment, and flooded what was for them.

  Under VXLAN the Type-4 and the per-ES A-D name the encapsulation (ET:8), and
  the label of the per-EVI A-D is the VNI (RFC 8365 §5.1.3).

  Test Topology:
  ```
        z1 (PE) ──────────── z2 (EVPN neighbor)
   host1 │  │ ce2       192.168.0.0/24
        es1 es2
  ```
  - es1, all-active, is host1: a port of br10, the bridge of VNI 10.
  - es2, single-active, is ce2: the AC of the VPWS service eline1, EVI 100.
  - z2 has no segment and no VNI. `show bgp evpn` there is what z1 sent. The
    redundancy mode in the ESI Label tells the segment of a per-ES A-D.

  Scenario: Build the topology with a bridged and a VPWS segment
    Given a clean test environment
    When I create namespace "z1"
    And I create namespace "z2"
    And I connect namespace "z1" interface "z1-z2" to namespace "z2" interface "z2-z1"
    And I add address "192.168.0.1/24" to interface "z1-z2" in namespace "z1"
    And I add address "192.168.0.2/24" to interface "z2-z1" in namespace "z2"
    And I execute "ip link add host1 type dummy" in namespace "z1"
    And I execute "ip link set host1 up" in namespace "z1"
    And I execute "ip link add ce2 type dummy" in namespace "z1"
    And I execute "ip link set ce2 up" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"

  Scenario: Each per-ES A-D has the route target of its segment's EVI
    Given the test topology exists
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:10 ET:8 esi-label:all-active:0"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:100 ET:8 esi-label:single-active:0"

  Scenario: The Type-4 names VXLAN, and the per-EVI A-D has the VNI
    Given the test topology exists
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: ET:8 es-import:11:22:33:44:55:66 df-election:alg0"
    # The policy of z2 gives local preference 310 to the route with the VNI.
    And show command "show bgp evpn" in namespace "z2" should eventually contain " 310 "

  Scenario: A policy tells the Ethernet Segment routes from the MAC/IP ones
    Given the test topology exists
    # A dummy port learns nothing: a static MAC gives z1 a MAC/IP route.
    When I execute "bridge fdb add aa:bb:cc:dd:ee:01 dev host1 master static" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z1" should eventually contain "aa:bb:cc:dd:ee:01"
    # `route-type es` is the Type-4, and `ead` the Type-1 above. The policy of
    # z2 denies `macip`, which is neither (the next scenario looks for it).
    And show command "show bgp evpn" in namespace "z2" should eventually contain " 320 "
    And show command "show bgp evpn" in namespace "z2" should contain "esi-label:all-active:0"

  Scenario: The route targets follow the EVIs of the bridge
    Given the test topology exists
    When I apply command "set router bgp afi-safi evpn evi 500 bridge br10" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:10 RT:65001:500 ET:8 esi-label:all-active:0"
    # Sent after the MAC, so that would be here had z2 taken it.
    And show command "show bgp evpn" in namespace "z2" should not contain "aa:bb:cc:dd:ee:01"

  Scenario: An EVI that goes takes its route target along
    Given the test topology exists
    When I apply command "delete router bgp afi-safi evpn evi 500" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:10 ET:8 esi-label:all-active:0"

  Scenario: The route target follows the EVI of the VPWS service
    Given the test topology exists
    When I apply command "set router bgp afi-safi evpn vpws eline1 evi 200" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:200 ET:8 esi-label:single-active:0"
    # The other segment is as it was.
    And show command "show bgp evpn" in namespace "z2" should contain "Extended community: RT:65001:10 ET:8 esi-label:all-active:0"

  Scenario: The Ethernet Tag of another Type-1 is refused as a VPWS service id
    Given the test topology exists
    Then applying command "set router bgp afi-safi evpn vpws eline1 local-service-id 4294967295" in namespace "z1" should be rejected with "MAX-ET"
    And applying command "set router bgp afi-safi evpn vpws eline1 remote-service-id 0" in namespace "z1" should be rejected with "a VPWS service id is not 0"

  Scenario: A segment without an EVI still says it is up
    Given the test topology exists
    When I apply command "delete router bgp afi-safi evpn vpws eline1" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: ET:8 esi-label:single-active:0"

  Scenario: A port that goes down withdraws the segment's routes
    Given the test topology exists
    When I execute "ip link set host1 down" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually not contain "esi-label:all-active"
    # Those of the other segment stay.
    And show command "show bgp evpn" in namespace "z2" should contain "esi-label:single-active:0"

  Scenario: The port comes back, and the route targets with it
    Given the test topology exists
    When I execute "ip link set host1 up" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:10 ET:8 esi-label:all-active:0"

  Scenario: Under MPLS the routes name no encapsulation
    Given the test topology exists
    When I apply command "set router bgp afi-safi evpn encapsulation mpls" in namespace "z1"
    # The ESI label is one of the dynamic range now.
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:10 esi-label:all-active:"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: es-import:11:22:33:44:55:66 df-election:alg0"

  Scenario: Back under VXLAN they name it again
    Given the test topology exists
    When I apply command "set router bgp afi-safi evpn encapsulation vxlan" in namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:10 ET:8 esi-label:all-active:0"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: ET:8 es-import:11:22:33:44:55:66 df-election:alg0"

  Scenario: More route targets than one UPDATE has room for go in two routes
    Given the test topology exists
    # VNI 10 and EVIs 1001 to 1256. The first route takes 256 of them.
    When I apply config "z1-257-evis.yaml" to namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "RT:65001:1255 ET:8 esi-label:all-active:0"
    And show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:1256 ET:8 esi-label:all-active:0"

  Scenario: The second route goes with its last EVI
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then show command "show bgp evpn" in namespace "z2" should eventually contain "Extended community: RT:65001:10 ET:8 esi-label:all-active:0"
    And show command "show bgp evpn" in namespace "z2" should eventually not contain "Extended community: RT:65001:1256 ET:8 esi-label"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    Then the test environment should be clean

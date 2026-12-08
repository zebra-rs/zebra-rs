@serial
@bgp_bmp_vrf
Feature: BGP Monitoring Protocol — the neighbors of a VRF
  As a network operator
  I want the monitoring station to be told of the BGP sessions inside a VRF
  (BMP, RFC 7854 §4.2), each named so that the station can tell the
  neighbors of one VRF from those of another when their addresses are the
  same.

  The stations are configured once, under `router bgp bmp`. A VRF is
  reported to one of them when it says so: `router bgp vrf <name> bmp
  target <target>`. Its neighbors then go to the station with peer type 1
  and the VRF's route distinguisher, or, for a VRF that has none, with peer
  type 2 and the number of the VRF's kernel routing table. A VRF that does
  not name a target is not reported.

  So far the station is told of the sessions of a VRF — a Peer Up and a
  Peer Down — and not of its routes.

  The station is tests/scripts/bmp_collector.py on h1, as in @bgp_bmp. It
  writes one line per message to /tmp/bgp_bmp_vrf.log, with `rd=` for the
  eight octets of a distinguisher that is not zero.

  Test Topology:
  ```
   ce1 ────────── pe1 ────────── ce2
   AS 65001     AS 65000       AS 65002
   10.1.0.2    vrf-a | vrf-b   10.1.0.2
                RD   | no RD
             65000:1 | table 2
                     │
                     h1   the station, 192.168.50.3, TCP 5000
  ```
  Both CEs are 10.1.0.2, each on its own link in its own VRF.

  Scenario: The neighbor of a VRF that reports is announced with the VRF's route distinguisher
    Given a clean test environment
    When I create namespace "ce1"
    And I create namespace "pe1"
    And I create namespace "ce2"
    And I create namespace "h1"
    And I connect namespace "ce1" interface "pe1" to namespace "pe1" interface "ce1"
    And I connect namespace "pe1" interface "ce2" to namespace "ce2" interface "pe1"
    And I connect namespace "pe1" interface "h1" to namespace "h1" interface "pe1"
    And I execute "ip addr add 192.168.50.3/24 dev pe1" in namespace "h1"
    And I execute "ip link set pe1 up" in namespace "h1"
    And I start zebra-rs in namespace "ce1"
    And I start zebra-rs in namespace "pe1"
    And I start zebra-rs in namespace "ce2"
    And I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp_vrf.log" in namespace "h1"
    And I apply config "ce1.yaml" to namespace "ce1"
    And I apply config "ce2.yaml" to namespace "ce2"
    And I apply config "pe1.yaml" to namespace "pe1"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And BGP session in "ce2" to "10.1.0.1" should eventually be "Established"
    And command "head -1 /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    # RFC 7854 §4.2: peer type 1, and the route distinguisher 65000:1 as a
    # VPN route carries it — type 0, the AS in two octets, the number in four.
    And command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001 local=10.1.0.1"
    And command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "rcvd_as=65001 rcvd_id=10.0.1.1"
    And show command "show bgp bmp" in namespace "pe1" should eventually contain "VRF vrf-a: 1 peers reported up to c1, as peer type 1 with distinguisher 65000:1"
    # The default instance has no neighbor of its own.
    And show command "show bgp bmp" in namespace "pe1" should contain "Peers reported up: 0"
    # ce2 is up in vrf-b, which names no target: the station is not told.
    And command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should not contain "as=65002"
    And show command "show bgp bmp" in namespace "pe1" should not contain "vrf-b"

  # vrf-b has no route distinguisher. Its neighbor is told apart from
  # vrf-a's, which has the same address, by the VRF's kernel table. The
  # session is up when the VRF starts to report: it is announced, and it
  # is not restarted for that.
  Scenario: A VRF without a route distinguisher is announced with its kernel table
    Given the test topology exists
    Then command "ip -d link show vrf-b" in namespace "pe1" should eventually contain "vrf table 2"
    When I apply command "set router bgp vrf vrf-b bmp target c1" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002 local=10.1.0.1"
    And show command "show bgp bmp" in namespace "pe1" should eventually contain "VRF vrf-b: 1 peers reported up to c1, as peer type 2 with distinguisher 2"
    And BGP session in "ce2" to "10.1.0.1" should be "Established"
    And command "grep -c type=peer_up /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "2"

  # RFC 7854 §4.9, reason 4: the neighbor closed the connection and sent no
  # NOTIFICATION. The Peer Down names vrf-a's neighbor, not the one in
  # vrf-b at the same address.
  Scenario: A session of a VRF that ends is reported down
    Given the test topology exists
    When I apply command "set router bgp neighbor 10.1.0.1 enabled false" in namespace "ce1"
    Then command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001 reason=4"
    And show command "show bgp bmp" in namespace "pe1" should eventually contain "VRF vrf-a: 0 peers reported up to c1"
    And show command "show bgp bmp" in namespace "pe1" should contain "VRF vrf-b: 1 peers reported up to c1"
    When I apply command "set router bgp neighbor 10.1.0.1 enabled true" in namespace "ce1"
    Then BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    # Up, down and up again.
    And command "grep -c peer_type=1 /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "3"
    And show command "show bgp bmp" in namespace "pe1" should eventually contain "VRF vrf-a: 1 peers reported up to c1"

  # BMP has no resume: a new session starts with the Initiation and every
  # neighbor that is up, those of the VRFs among them.
  Scenario: A station that comes back is told the neighbors of the VRFs again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp_vrf.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=2 type=initiation sys_descr=zebra-rs"
    And command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=2 type=peer_up peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001"
    And command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=2 type=peer_up peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002"

  # Reason 5: the session goes on, and the station is no longer told of it.
  Scenario: A VRF that stops reporting takes its neighbor back
    Given the test topology exists
    When I apply command "delete router bgp vrf vrf-b bmp target c1" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=10.1.0.2 peer_type=2 as=65002 bgp_id=10.0.2.1 time=set rd=0000000000000002 reason=5"
    And show command "show bgp bmp" in namespace "pe1" should eventually not contain "vrf-b"
    And BGP session in "ce2" to "10.1.0.1" should be "Established"

  # A new route distinguisher starts the VRF's BGP again, and every session
  # in it. The station reads the end of the neighbor it knew — reason 2,
  # closed by this router without a NOTIFICATION — and then the neighbor
  # under the new distinguisher. Nothing about BMP was configured in
  # between: the VRF's new task reports because the VRF still says so.
  Scenario: A VRF that is started again is reported down and up again
    Given the test topology exists
    When I apply command "set router bgp vrf vrf-a rd 65000:9" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000001 reason=2 fsm_event=2"
    And BGP session in "ce1" to "10.1.0.1" should eventually be "Established"
    And command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=2 type=peer_up peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000009"
    And show command "show bgp bmp" in namespace "pe1" should eventually contain "VRF vrf-a: 1 peers reported up to c1, as peer type 1 with distinguisher 65000:9"

  # The VRF's BGP is deleted, and its sessions with it.
  Scenario: A VRF that is deleted has its neighbor reported down
    Given the test topology exists
    When I apply command "delete router bgp vrf vrf-a" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=10.1.0.2 peer_type=1 as=65001 bgp_id=10.0.1.1 time=set rd=0000fde800000009 reason=2 fsm_event=2"
    And show command "show bgp bmp" in namespace "pe1" should eventually not contain "vrf-a"

  Scenario: A deleted target says goodbye for good
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1" in namespace "pe1"
    Then command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=2 type=termination reason=4"
    And command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should eventually contain "conn=2 type=closed"
    And command "cat /tmp/bgp_bmp_vrf.log" in namespace "h1" should not contain "type=error"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp_vrf.log /tmp/bgp_bmp_vrf.log.close /tmp/bgp_bmp_vrf.log.rib /tmp/bgp_bmp_vrf.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "ce1"
    And I stop zebra-rs in namespace "pe1"
    And I stop zebra-rs in namespace "ce2"
    And I delete namespace "ce1"
    And I delete namespace "pe1"
    And I delete namespace "ce2"
    And I delete namespace "h1"
    Then the test environment should be clean

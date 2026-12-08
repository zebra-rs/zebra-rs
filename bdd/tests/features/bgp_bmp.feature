@serial
@bgp_bmp
Feature: BGP Monitoring Protocol — the session to a monitoring station
  As a network operator
  I want the router to tell a monitoring station about its BGP sessions
  (BMP, RFC 7854) — which neighbors are up, with the OPEN each side sent,
  and how each session ended — without the station having to log in and ask.

  The router connects to the station (`router bgp bmp target`). Each session
  opens with an Initiation that names the router, then a Peer Up for every
  neighbor that is Established, then a Peer Up or a Peer Down as sessions
  come and go. BMP is one way: the station sends nothing.

  The station is tests/scripts/bmp_collector.py on h1. It writes one line
  per message it receives to /tmp/bgp_bmp.log, numbering the connections
  from 1, closes its connections when /tmp/bgp_bmp.log.close is touched,
  and exits when its log is removed.

  The target here names no `afi-safi`, so the station is told of sessions
  and of no route. The Loc-RIB is @bgp_bmp_loc_rib.

  Test Topology:
  ```
  ┌─────────────────────────────────────────────────────────┐
  │                          br0                            │
  └───────┬────────────────────┬────────────────────┬───────┘
     ┌────┴────┐          ┌────┴────┐          ┌────┴────┐
     │   z1    │          │   z2    │          │   h1    │
     │  (DUT)  │◀──eBGP──▶│ zebra-rs│          │ station │
     │ AS65001 │          │ AS65002 │          │ BMP     │
     │ .50.1/24│          │ .50.2/24│          │ .50.3/24│
     └────┬────┘          └─────────┘          └────▲────┘
          └───────────────── BMP, TCP 5000 ─────────┘
  ```

  Scenario: The session opens with an Initiation, then names the neighbor that is up
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.50.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.50.2/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.50.3/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z2.yaml" to namespace "z2"
    And I spawn "timeout 600 python3 tests/scripts/bmp_collector.py 192.168.50.3 5000 /tmp/bgp_bmp.log" in namespace "h1"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    # RFC 7854 §4.3: the first message, with the sysName and the sysDescr.
    And command "head -1 /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "conn=1 type=initiation"
    And command "head -1 /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "sys_name=z1"
    And command "head -1 /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "sys_descr=zebra-rs"
    # §4.10: the neighbor by address, AS and BGP identifier; the session by
    # its ports; and both OPENs, which the station reads the AS, the
    # identifier and the capabilities out of.
    And command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "conn=1 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set local=192.168.50.1"
    And command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "sent_as=65001 sent_id=1.1.1.1"
    And command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "rcvd_as=65002 rcvd_id=2.2.2.2"
    And command "cat /tmp/bgp_bmp.log" in namespace "h1" should not contain "type=error"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "State: up"
    And show command "show bgp bmp" in namespace "z1" should contain "Peers reported up: 1"
    And show command "show bgp bmp" in namespace "z1" should contain "Monitoring station: 192.168.50.3 port 5000"

  # RFC 7854 §4.9, reason 4: the neighbor closed the connection and sent no
  # NOTIFICATION, which is how zebra-rs ends a session it shuts down.
  Scenario: A session the neighbor closes is reported down
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 enabled false" in namespace "z2"
    Then command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "conn=1 type=peer_down peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set reason=4"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Peers reported up: 0"
    When I apply command "set router bgp neighbor 192.168.50.1 enabled true" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "grep -c type=peer_up /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "2"

  # Reason 2: this router closed the session and sent no NOTIFICATION. The
  # Peer Down names the FSM event that did it, ManualStop (2).
  Scenario: A session cleared here is reported down as closed by this router
    Given the test topology exists
    When I run "clear bgp ipv4 neighbor 192.168.50.2" in namespace "z1"
    Then command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "bgp_id=2.2.2.2 time=set reason=2 fsm_event=2"
    And BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "grep -c type=peer_up /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "3"

  # A station that restarts gets everything again: BMP has no resume. The
  # router waits `min-retry`, connects, and starts with the Initiation and
  # the neighbor that is up.
  Scenario: A station that closes the session is dialed again and told everything again
    Given the test topology exists
    When I execute "touch /tmp/bgp_bmp.log.close" in namespace "h1"
    Then command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "conn=1 type=closed"
    And command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "conn=2 type=initiation sys_descr=zebra-rs"
    And command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "conn=2 type=peer_up peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Sessions: 2 opened"
    And show command "show bgp bmp" in namespace "z1" should contain "the monitoring station closed the connection"

  # Reason 3: the neighbor ended the session with a NOTIFICATION, and the
  # Peer Down carries it. z2 accepts one route from z1; the second makes it
  # send Cease / Maximum Number of Prefixes Reached (6/1).
  Scenario: A session the neighbor ends with a NOTIFICATION is reported down with it
    Given the test topology exists
    When I apply command "set router bgp neighbor 192.168.50.1 afi-safi ipv4 maximum-prefix limit 1" in namespace "z2"
    And I apply command "set router bgp afi-safi ipv4 network 10.1.0.0/24" in namespace "z1"
    And I apply command "set router bgp afi-safi ipv4 network 10.2.0.0/24" in namespace "z1"
    Then command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "conn=2 type=peer_down peer=192.168.50.2 peer_type=0 as=65002 bgp_id=2.2.2.2 time=set reason=3 notification=6/1"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Peers reported up: 0"

  # Reason 1: this router ended the session with a NOTIFICATION, and the
  # Peer Down carries the one it sent. The limit is now z1's, and z2's
  # second route goes over it.
  Scenario: A session this router ends with a NOTIFICATION is reported down with it
    Given the test topology exists
    When I apply command "delete router bgp afi-safi ipv4 network 10.1.0.0/24" in namespace "z1"
    And I apply command "delete router bgp afi-safi ipv4 network 10.2.0.0/24" in namespace "z1"
    And I apply command "delete router bgp neighbor 192.168.50.1 afi-safi ipv4 maximum-prefix" in namespace "z2"
    Then BGP session in "z1" to "192.168.50.2" should eventually be "Established"
    And command "grep -c type=peer_up /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "5"
    When I apply command "set router bgp neighbor 192.168.50.2 afi-safi ipv4 maximum-prefix limit 1" in namespace "z1"
    And I apply command "set router bgp afi-safi ipv4 network 10.3.0.0/24" in namespace "z2"
    And I apply command "set router bgp afi-safi ipv4 network 10.4.0.0/24" in namespace "z2"
    Then command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "time=set reason=1 notification=6/1"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "Peers reported up: 0"

  # RFC 7854 §4.5, reason 4: the router will not connect again.
  Scenario: A deleted target says goodbye for good
    Given the test topology exists
    When I apply command "delete router bgp bmp target c1" in namespace "z1"
    Then command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "conn=2 type=termination reason=4"
    And command "cat /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "conn=2 type=closed"
    And show command "show bgp bmp" in namespace "z1" should eventually contain "No BMP target is configured"
    And I wait 3 seconds
    And command "grep -c type=initiation /tmp/bgp_bmp.log" in namespace "h1" should eventually contain "2"
    And command "cat /tmp/bgp_bmp.log" in namespace "h1" should not contain "type=error"
    # Routes came and went on both routers; a target with no `afi-safi`
    # was told of none. (@bgp_bmp_loc_rib is the same station with one.)
    And command "cat /tmp/bgp_bmp.log" in namespace "h1" should not contain "type=route_monitoring"

  # Removing its log is what stops the station.
  Scenario: Teardown
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_bmp.log /tmp/bgp_bmp.log.close /tmp/bgp_bmp.log.rib /tmp/bgp_bmp.log.stats" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

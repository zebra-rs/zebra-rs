@vpp_gtp @vpp_cradle @vpp
Feature: GTP-U tunnels of a UPF in VPP, from the MUP controller of zebra-rs
  Phase 6 ("Remainder") of docs/design/vpp-zebra-rs-plan.md. A BGP VRF with
  `afi-safi mup dataplane gtp` makes zebra-rs a UPF whose tunnels are
  those of the Session-Transformed routes of its sessions (BGP MUP): the
  Type 1 route of a UE is a nexthop with a GTP-U tunnel to the gNB
  (SetNexthop with `gtp_src`, `gtp_dst` and `gtp_teid`) and the route of
  the UE through it, and the Type 2 route a tunnel which comes in to the
  UPF (AddGtpPdr). VPP's own gtpu plugin is not used; the cradle plugin
  puts a packet in a tunnel, and takes one out, with nodes of its own.

  r1 is the UPF and the MUP controller of its sessions; pfcp-inject plays
  the SMF and sets up the session of UE 10.60.1.5. The gNB g1 is a host
  with no GTP-U of its own: tests/scripts/gtpu_ping.py sends a ping of the
  UE in a G-PDU to r1, and prints what comes back. r1 takes the ping out
  of the tunnel and sends it on in VRF mobile to d1; d1's answer, to the
  UE, goes back to g1 in the tunnel of the UE.

  Prerequisite: a VPP with the cradle plugin, as for the tag @vpp_cradle,
  and `pfcp-inject` on the PATH, as for the features of BGP MUP.

  Test Topology:
  ```
   g1 eth0 ─tap─ e1 r1 e2 ─tap─ eth0 d1
   10.0.1.1/24 (gNB)     (vrf mobile)  10.70.0.2/24 (data network)
          10.0.1.254 (N3)   10.70.0.1
   UE 10.60.1.5: down TEID 0x12345678 to 10.0.1.1, up TEID 0x500 to 10.0.1.254
  ```

  Config files:
  - r1.yaml: VRF mobile with `dataplane gtp`, the MUP controller with its
    PFCP listener on 127.0.0.1, and `system cradle`.

  Scenario: A VPP router comes up as a UPF
    Given a clean test environment
    When I create namespace "g1"
    And I create namespace "r1"
    And I create namespace "d1"
    And I start VPP with the cradle plugin in namespace "r1"
    And I connect VPP in namespace "r1" interface "e1" to namespace "g1" interface "eth0" with a tap
    And I connect VPP in namespace "r1" interface "e2" to namespace "d1" interface "eth0" with a tap
    And I create VPP loopback "loop0" in namespace "r1"
    And I add address "10.0.1.1/24" to interface "eth0" in namespace "g1"
    And I add address "10.70.0.2/24" to interface "eth0" in namespace "d1"
    And I add route "0.0.0.0/0" via "10.70.0.1" in namespace "d1"
    Then VPP command "show cradle" in namespace "r1" should eventually contain "listening"
    When I start zebra-rs in namespace "r1"
    And I apply config "r1.yaml" to namespace "r1"
    Then VPP command "show cradle" in namespace "r1" should eventually contain ", 1 sessions"
    And VPP command "show cradle ports" in namespace "r1" should eventually contain "port e2"
    And ping from "g1" to "10.0.1.254" should eventually succeed
    And ping from "d1" to "10.70.0.1" should eventually succeed

  Scenario: A session of the SMF makes both tunnels of the UE in VPP
    Given the test topology exists
    And VPP is running in namespace "r1"
    When I execute "pfcp-inject --target 127.0.0.1 --port 8805 --ue-ipv4 10.60.1.5 --teid 0x12345678 --endpoint 10.0.1.1 --n3-endpoint 10.0.1.254 --n3-teid 0x500 --network-instance access" in namespace "r1"
    Then show command "show bgp mup-c session" in namespace "r1" should eventually contain "10.60.1.5"
    And VPP command "show cradle gtp" in namespace "r1" should eventually contain "GTP-U TEID 305419896 from 10.0.1.254 to 10.0.1.1, by 10.0.1.1 at tap"
    And VPP command "show cradle gtp" in namespace "r1" should eventually contain "tunnel to 10.0.1.254 TEID 1280 in table 0: looked up in table"
    And VPP command "show udp ports" in namespace "r1" should contain "cradle-gtp4-decap"
    And VPP command "show cradle" in namespace "r1" should contain ", 0 failed, 0 refused, 0 invalid"

  Scenario: A ping of the UE goes up in its tunnel, and the answer comes down in the other
    Given the test topology exists
    And VPP is running in namespace "r1"
    When I run VPP command "clear trace" in namespace "r1"
    And I run VPP command "trace add tap-input 50" in namespace "r1"
    Then command "python3 tests/scripts/gtpu_ping.py 10.0.1.254 0x500 10.60.1.5 10.70.0.2 0x12345678" in namespace "g1" should eventually contain "an Echo Reply in the tunnel of the UE"
    And VPP command "show trace max 50" in namespace "r1" should contain "cradle-gtp-decap: the tunnel to 10.0.1.254 TEID 1280, the IPv4 packet in it is looked up in table"
    And VPP command "show trace max 50" in namespace "r1" should contain "ICMP: 10.60.1.5 -> 10.70.0.2"
    And VPP command "show trace max 50" in namespace "r1" should contain "cradle-gtp-encap: nexthop"
    And VPP command "show trace max 50" in namespace "r1" should contain "in the tunnel to 10.0.1.1 TEID 305419896, by its neighbour"
    # a TEID nobody has set goes to Linux, as a packet to a port nobody has
    When I run VPP command "clear trace" in namespace "r1"
    And I run VPP command "trace add tap-input 50" in namespace "r1"
    Then command "python3 tests/scripts/gtpu_ping.py 10.0.1.254 0x501 10.60.1.5 10.70.0.2 0x12345678" in namespace "g1" should eventually contain "no answer"
    And VPP command "show trace max 50" in namespace "r1" should contain "TEID 1281, which is not set"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop VPP in namespace "r1"
    And I delete namespace "g1"
    And I delete namespace "r1"
    And I delete namespace "d1"
    Then the test environment should be clean

@isis_gre_tunnel
@isis
Feature: IS-IS over GRE tunnels, as other routers run it
  On a GRE tunnel there is no Ethernet header and no LLC header: an
  IS-IS PDU is the payload itself, under GRE protocol type 0x00FE (OSI,
  RFC 1701). FRR sends that and takes nothing else: a frame under any
  other protocol type is a "protocol mismatch" and is dropped.

    r1 (10.0.94.1) ==== gre1 ==== r2 (10.0.94.2) ==== gre2 ==== r3 (10.0.94.3)
                   GRE over IPv4                 GRE over IPv6 (ip6gre)

  Three things kept IS-IS from working on such a tunnel, and each has a
  step here that fails without its fix:

  - The circuit type had two answers. With no `network-type` a Hello
    was built for a LAN and read as for a point-to-point circuit, the
    kernel's POINTOPOINT flag deciding the second and not the first, so
    two routers never saw each other. None of the three configs has a
    `network-type`: the circuits are `p2p` and the adjacencies come Up.
  - PDUs were sent as on Ethernet: `FE FE 03` before the PDU and the
    frame's length where the protocol type goes. Another zebra-rs read
    that, which is why the adjacency alone proves nothing: the script
    `isis_gre_recv.py` reads r1's frames in r2's namespace by FRR's
    rule, and wants a Hello padded to the tunnel's MTU, 1476 octets,
    with nothing before it.
  - On an ip6gre tunnel nothing was sent at all. The kernel refuses a
    frame whose destination address is given less room than the
    device's own hardware address, which for ip6gre is an IPv6 address,
    and the error went unseen. r3 is reached over one.

  Config files: r1.yaml  r2.yaml  r3.yaml

  Scenario: Three routers over a GRE and an ip6gre tunnel
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I create namespace "r3"
    And I connect namespace "r1" interface "e12" to namespace "r2" interface "e21"
    And I connect namespace "r2" interface "e23" to namespace "r3" interface "e32"
    And I execute "ip addr add 10.0.95.1/30 dev e12" in namespace "r1"
    And I execute "ip addr add 10.0.95.2/30 dev e21" in namespace "r2"
    And I execute "ip tunnel add gre1 mode gre local 10.0.95.1 remote 10.0.95.2 ttl 64" in namespace "r1"
    And I execute "ip tunnel add gre1 mode gre local 10.0.95.2 remote 10.0.95.1 ttl 64" in namespace "r2"
    And I execute "ip link set gre1 up" in namespace "r1"
    And I execute "ip link set gre1 up" in namespace "r2"
    And I execute "ip -6 addr add fd00:95::2/64 dev e23 nodad" in namespace "r2"
    And I execute "ip -6 addr add fd00:95::3/64 dev e32 nodad" in namespace "r3"
    And I execute "ip -6 tunnel add gre2 mode ip6gre local fd00:95::2 remote fd00:95::3 hoplimit 64" in namespace "r2"
    And I execute "ip -6 tunnel add gre2 mode ip6gre local fd00:95::3 remote fd00:95::2 hoplimit 64" in namespace "r3"
    And I execute "ip link set gre2 up" in namespace "r2"
    And I execute "ip link set gre2 up" in namespace "r3"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I start zebra-rs in namespace "r3"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    And I apply config "r3.yaml" to namespace "r3"
    Then show command "show isis interface detail" in namespace "r1" should eventually contain "Adjacency: Up 0000.0000.0002.00"
    And show command "show isis interface detail" in namespace "r3" should eventually contain "Adjacency: Up 0000.0000.0002.00"

  Scenario: A tunnel with no network-type is a point-to-point circuit
    Given the test topology exists
    Then show command "show isis interface detail" in namespace "r1" should contain "Type: p2p, Level: L2, SNPA: 00:00:00:00:00:00, MTU: 1476"
    And show command "show isis interface detail" in namespace "r3" should contain "Type: p2p, Level: L2, SNPA: 00:00:00:00:00:00, MTU: 1448"
    And show command "show isis interface detail" in namespace "r2" should contain "Type: p2p, Level: L2, SNPA: 00:00:00:00:00:00, MTU: 1476"
    And show command "show isis interface detail" in namespace "r2" should contain "Type: p2p, Level: L2, SNPA: 00:00:00:00:00:00, MTU: 1448"

  Scenario: What is sent on a GRE tunnel is the PDU, under protocol type 0x00FE
    Given the test topology exists
    When I execute "tests/scripts/isis_gre_recv.py gre1 0000.0000.0001 15 1476" in namespace "r2"
    And I execute "tests/scripts/isis_gre_recv.py gre1 0000.0000.0002 15 1476" in namespace "r1"
    Then show command "show isis interface detail" in namespace "r1" should contain "Adjacency: Up 0000.0000.0002.00"

  Scenario: And on an ip6gre tunnel, where nothing was sent
    Given the test topology exists
    When I execute "tests/scripts/isis_gre_recv.py gre2 0000.0000.0002 15 1448" in namespace "r3"
    And I execute "tests/scripts/isis_gre_recv.py gre2 0000.0000.0003 15 1448" in namespace "r2"
    Then show command "show isis interface detail" in namespace "r2" should contain "Adjacency: Up 0000.0000.0003.00"

  Scenario: Routes are computed across both tunnels
    Given the test topology exists
    Then show command "show ip route" in namespace "r1" should eventually contain "10.0.94.3/32"
    And show command "show ip route" in namespace "r3" should eventually contain "10.0.94.1/32"
    And ping from "r1" to "10.0.94.3" should eventually succeed
    And ping from "r3" to "10.0.94.1" should eventually succeed
    And ping from "r1" to "2001:db8:94::3" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I stop zebra-rs in namespace "r3"
    And I delete namespace "r1"
    And I delete namespace "r2"
    And I delete namespace "r3"
    Then the test environment should be clean

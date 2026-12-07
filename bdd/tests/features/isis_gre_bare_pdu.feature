@isis_gre_bare_pdu
@isis
Feature: IS-IS reads the PDUs a GRE tunnel delivers without an LLC header
  On Ethernet an IS-IS PDU follows an 802.2 LLC header, FE FE 03. On a
  GRE tunnel OSI is carried under protocol type 0x00FE and there is no
  LLC header: the frame is the PDU, first octet 0x83 (RFC 1701). The
  socket filter passes both, and the reader has to take the three octets
  off the first kind only.

  It took them off every frame. A PDU from a GRE peer never parsed, and
  a GRE frame of two octets — the filter asks no more of one than a
  first octet of 0x83 — was a slice out of range: a panic that ended the
  link's read task, after which the link heard nothing.

    g1 (zebra-rs) e1 10.0.98.1 ---------------- e2 10.0.98.2 g2 (a script)
                  gre1 10.0.99.1 ==== GRE ==== gre1

  g2 runs no daemon. `isis_gre_send.py` sends from it what a router
  running IS-IS over GRE sends.

  The tunnel has a key and a checksum, which make its GRE header twelve
  octets. The kernel's GRE demux hands on nothing shorter than twelve
  octets after the IP header, so on a tunnel with neither a frame of two
  octets is dropped before any socket sees it, and never reaches the
  reader this feature is about.

  Config files: g1.yaml

  The daemon is started in the scenario that reads its log. The log file
  is appended to from one run to the next, and only the scenario that
  starts the daemon knows where this run's lines begin: read in a later
  scenario, "len 2" is found in what an earlier run wrote.

  Scenario: A GRE frame of two octets is refused and the Hello after it is heard
    Given a clean test environment
    When I create namespace "g1"
    And I create namespace "g2"
    And I connect namespace "g1" interface "e1" to namespace "g2" interface "e2"
    And I execute "ip addr add 10.0.98.1/30 dev e1" in namespace "g1"
    And I execute "ip addr add 10.0.98.2/30 dev e2" in namespace "g2"
    And I execute "ip tunnel add gre1 mode gre local 10.0.98.1 remote 10.0.98.2 ttl 64 key 1 csum" in namespace "g1"
    And I execute "ip link set gre1 up" in namespace "g1"
    And I execute "ip tunnel add gre1 mode gre local 10.0.98.2 remote 10.0.98.1 ttl 64 key 1 csum" in namespace "g2"
    And I execute "ip link set gre1 up" in namespace "g2"
    And I start zebra-rs in namespace "g1"
    And I apply config "g1.yaml" to namespace "g1"
    Then show command "show isis interface" in namespace "g1" should eventually contain "gre1"
    When I execute "tests/scripts/isis_gre_send.py gre1 short" in namespace "g2"
    Then daemon log in namespace "g1" should eventually contain "len 2"
    When I execute "tests/scripts/isis_gre_send.py gre1 hello 0000.0000.0099" in namespace "g2"
    Then show command "show isis neighbor" in namespace "g1" should eventually contain "0000.0000.0099"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "g1"
    And I delete namespace "g1"
    And I delete namespace "g2"
    Then the test environment should be clean

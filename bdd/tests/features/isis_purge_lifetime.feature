@isis_purge_lifetime
@isis
Feature: IS-IS sends a purge with no lifetime left
  A purge is an LSP with a Remaining Lifetime of zero. A router that
  holds one keeps it for a minute, so that it reaches every neighbor,
  and then forgets the LSP.

  zebra-rs sent a purge with what was left of that minute as its
  Remaining Lifetime: 59 seconds, 58, 50. What the next router was sent
  was an LSP with a minute to live, not a purge. Where the purge had a
  sequence number of its own that LSP still took the place of the one
  purged. Where it had the sequence number of the LSP it purges, the
  next router held that sequence number already and kept its LSP: the
  purge went one router far and no further.

    q1 ====== q2 ====== q3
        LAN       LAN

  q2 is the DIS of the LAN it shares with q1, and q3 of the other.

  `isis_purge_send.py` runs in q3's namespace and sends out of q3's
  interface the LSPs of systems that do not exist, and their purges
  with the same sequence number. q2 and q3 read them there; q1 is sent
  them by q2 and by nobody else.

  What q2 sends to q1 is read from a capture of q2's interface, because
  q1's database cannot tell: an LSP that arrived with 58 seconds left
  and a purge that is kept for 60 look the same in it.

  Requires tcpdump on the host.

  Config files: q1.yaml  q1-dis.yaml  q2.yaml  q3.yaml

  Scenario: Three routers in a row
    Given a clean test environment
    When I create namespace "q1"
    And I create namespace "q2"
    And I create namespace "q3"
    And I connect namespace "q1" interface "q1-q2" to namespace "q2" interface "q2-q1"
    And I connect namespace "q2" interface "q2-q3" to namespace "q3" interface "q3-q2"
    And I start zebra-rs in namespace "q1"
    And I start zebra-rs in namespace "q2"
    And I start zebra-rs in namespace "q3"
    And I apply config "q1.yaml" to namespace "q1"
    And I apply config "q2.yaml" to namespace "q2"
    And I apply config "q3.yaml" to namespace "q3"
    Then show command "show ip route" in namespace "q1" should eventually contain "10.0.92.3/32 [115/30]"
    And show command "show ip route" in namespace "q3" should eventually contain "10.0.92.1/32 [115/30]"
    # q2's pseudonode LSP for the LAN it shares with q1.
    And show command "show isis database" in namespace "q1" should eventually contain "q2.02-00"

  Scenario: A purge that is passed on has no lifetime left
    Given the test topology exists
    When I start capturing IS-IS frames sent on interface "q2-q1" in namespace "q2"
    And I execute "tests/scripts/isis_purge_send.py q3-q2 lsp 0000.0000.0099.00-00 5 ghost" in namespace "q3"
    Then show command "show isis database" in namespace "q1" should contain "ghost.00-00" within 5 seconds
    When I execute "tests/scripts/isis_purge_send.py q3-q2 purge 0000.0000.0099.00-00 5" in namespace "q3"
    Then show command "show isis database detail" in namespace "q2" should contain "Purge Originator: 0000.0000.0099" within 5 seconds
    And the LSP "0000.0000.0099.00-00" should be sent on interface "q2-q1" in namespace "q2" with no remaining lifetime
    And show command "show isis database detail" in namespace "q1" should contain "Purge Originator: 0000.0000.0099" within 5 seconds
    And show command "show isis database" in namespace "q1" should not contain "ghost.00-00"

  Scenario: A purge with a checksum of zero is passed on as well
    Given the test topology exists
    When I execute "tests/scripts/isis_purge_send.py q3-q2 lsp 0000.0000.0098.00-00 5 wraith" in namespace "q3"
    Then show command "show isis database" in namespace "q1" should contain "wraith.00-00" within 5 seconds
    When I execute "tests/scripts/isis_purge_send.py q3-q2 purge 0000.0000.0098.00-00 5 zero" in namespace "q3"
    Then show command "show isis database detail" in namespace "q1" should contain "Purge Originator: 0000.0000.0098" within 5 seconds
    And show command "show isis database" in namespace "q1" should not contain "wraith.00-00"

  Scenario: A purge this router originates has no lifetime left
    Given the test topology exists
    When I start capturing IS-IS frames sent on interface "q2-q1" in namespace "q2"
    # q1 becomes the DIS; q2 stops being it and purges its pseudonode LSP.
    And I apply config "q1-dis.yaml" to namespace "q1"
    Then the LSP "0000.0000.0002.02-00" should be sent on interface "q2-q1" in namespace "q2" with no remaining lifetime
    And show command "show isis database" in namespace "q1" should eventually contain "q1.02-00"
    And show command "show ip route" in namespace "q1" should eventually contain "10.0.92.3/32 [115/30]"
    And show command "show ip route" in namespace "q3" should eventually contain "10.0.92.1/32 [115/30]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "q1"
    And I stop zebra-rs in namespace "q2"
    And I stop zebra-rs in namespace "q3"
    And I delete namespace "q1"
    And I delete namespace "q2"
    And I delete namespace "q3"
    Then the test environment should be clean

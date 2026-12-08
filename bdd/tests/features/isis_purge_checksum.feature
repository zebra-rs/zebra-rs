@isis_purge_checksum
@isis
Feature: IS-IS takes a purge whatever its checksum
  A purge is the header of the LSP it purges, with no lifetime left. In
  ISO 10589 it keeps the checksum of that LSP, which was computed over
  the whole LSP and does not check over the header alone, and the
  standard has the check succeed for a purge (7.3.16.4). A purge may
  also come with a checksum of zero, or with one computed over the
  header, which is what FRR and zebra-rs send.

  A router checked the checksum of every LSP. It took a purge with a
  checksum computed over the header and dropped the others without a
  word: the LSP they purged stayed in the database until its own
  lifetime ran out, up to twenty minutes later.

  An LSP that has lifetime left is checked as before, and one with a
  checksum of zero is dropped (RFC 3719, section 7): zero is no
  checksum, and the LSP is not read as a purge either.

    y1 ====== y2
        LAN

  `isis_purge_send.py` runs in y2's namespace and sends out of y2's
  interface the LSPs of systems that do not exist, and their purges:

  - 0000.0000.0099, host name `ghost`, then its purge with a checksum
    of zero;
  - 0000.0000.0098, host name `wraith`, then its purge with the
    checksum the LSP had;
  - 0000.0000.0097, host name `shade`, with lifetime and a checksum of
    zero, then 0000.0000.0096, host name `sprite`, as it should be.
    `sprite` is held and `shade` is not.

  A purge that is taken shows in the database as the system that purged
  the LSP, which the script names in it; the host name goes with the
  LSP. y2's router reads what the script sends out of its interface as
  well as y1 does.

  Config files: y1.yaml  y2.yaml

  Scenario: Two routers on a LAN
    Given a clean test environment
    When I create namespace "y1"
    And I create namespace "y2"
    And I connect namespace "y1" interface "y1-y2" to namespace "y2" interface "y2-y1"
    And I start zebra-rs in namespace "y1"
    And I start zebra-rs in namespace "y2"
    And I apply config "y1.yaml" to namespace "y1"
    And I apply config "y2.yaml" to namespace "y2"
    Then show command "show ip route" in namespace "y1" should eventually contain "10.0.95.2/32 [115/20]"
    And show command "show ip route" in namespace "y2" should eventually contain "10.0.95.1/32 [115/20]"

  Scenario: A purge with a checksum of zero is taken
    Given the test topology exists
    When I execute "tests/scripts/isis_purge_send.py y2-y1 lsp 0000.0000.0099.00-00 5 ghost" in namespace "y2"
    Then show command "show isis database" in namespace "y1" should contain "ghost.00-00" within 3 seconds
    When I execute "tests/scripts/isis_purge_send.py y2-y1 purge 0000.0000.0099.00-00 5 zero" in namespace "y2"
    Then show command "show isis database detail" in namespace "y1" should contain "Purge Originator: 0000.0000.0099" within 3 seconds
    And show command "show isis database detail" in namespace "y2" should contain "Purge Originator: 0000.0000.0099" within 3 seconds
    And show command "show isis database" in namespace "y1" should not contain "ghost.00-00"

  Scenario: A purge with the checksum of the LSP it purges is taken
    Given the test topology exists
    When I execute "tests/scripts/isis_purge_send.py y2-y1 lsp 0000.0000.0098.00-00 5 wraith" in namespace "y2"
    Then show command "show isis database" in namespace "y1" should contain "wraith.00-00" within 3 seconds
    When I execute "tests/scripts/isis_purge_send.py y2-y1 purge 0000.0000.0098.00-00 5 kept wraith" in namespace "y2"
    Then show command "show isis database detail" in namespace "y1" should contain "Purge Originator: 0000.0000.0098" within 3 seconds
    And show command "show isis database detail" in namespace "y2" should contain "Purge Originator: 0000.0000.0098" within 3 seconds
    And show command "show isis database" in namespace "y1" should not contain "wraith.00-00"

  Scenario: An LSP with lifetime and a checksum of zero is dropped
    Given the test topology exists
    When I execute "tests/scripts/isis_purge_send.py y2-y1 lsp 0000.0000.0097.00-00 5 shade zero" in namespace "y2"
    # The LSP sent after it is held, so the one before it has been read.
    And I execute "tests/scripts/isis_purge_send.py y2-y1 lsp 0000.0000.0096.00-00 5 sprite" in namespace "y2"
    Then show command "show isis database" in namespace "y1" should contain "sprite.00-00" within 3 seconds
    And show command "show isis database" in namespace "y1" should not contain "shade.00-00"
    And show command "show isis database" in namespace "y1" should not contain "0000.0000.0097"
    And show command "show isis database" in namespace "y2" should not contain "0000.0000.0097"
    # y1 and y2 go on as before.
    And show command "show ip route" in namespace "y1" should contain "10.0.95.2/32 [115/20]"
    And show command "show ip route" in namespace "y2" should contain "10.0.95.1/32 [115/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "y1"
    And I stop zebra-rs in namespace "y2"
    And I delete namespace "y1"
    And I delete namespace "y2"
    Then the test environment should be clean

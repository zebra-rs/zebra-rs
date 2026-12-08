@isis_purge_same_sequence
@isis
Feature: IS-IS takes a purge that has the sequence number of the LSP it purges
  A purge is an LSP with no lifetime left and nothing but its header.
  The router that purges an LSP whose lifetime has run out is not its
  source and cannot give it a new sequence number, and there are routers
  that purge their own LSPs the same way: the purge has the sequence
  number of the LSP it purges. It is the newer of the two.

  A router compared the sequence numbers and nothing else. Such a purge
  read as the LSP it held arriving again: the LSP stayed in the database
  until its own lifetime ran out, up to twenty minutes later. And a
  purge of one of the router's own LSPs left the other routers without
  that LSP until its next refresh, a quarter of an hour at most.

    x1 ====== x2
        LAN

  `isis_purge_send.py` runs in x2's namespace and sends out of x2's
  interface:

  - version 5 of the LSP of 0000.0000.0099, a system that does not
    exist, with the host name `ghost`; x1 holds it. Then the purge of
    version 5: x1 holds the purge, and the LSP is gone.
  - the purge of x1's own LSP, with the sequence number the LSP has at
    x1, which the script asks x1 for first. x1 originates the LSP again
    with the next sequence number, and the script waits for that.

  x2's router reads what the script sends out of its interface as well
  as x1 does, and takes the purges the same way.

  Config files: x1.yaml  x2.yaml

  Scenario: Two routers on a LAN
    Given a clean test environment
    When I create namespace "x1"
    And I create namespace "x2"
    And I connect namespace "x1" interface "x1-x2" to namespace "x2" interface "x2-x1"
    And I start zebra-rs in namespace "x1"
    And I start zebra-rs in namespace "x2"
    And I apply config "x1.yaml" to namespace "x1"
    And I apply config "x2.yaml" to namespace "x2"
    Then show command "show ip route" in namespace "x1" should eventually contain "10.0.97.2/32 [115/20]"
    And show command "show ip route" in namespace "x2" should eventually contain "10.0.97.1/32 [115/20]"

  Scenario: x1 holds the LSP of a system that does not exist
    Given the test topology exists
    When I execute "tests/scripts/isis_purge_send.py x2-x1 lsp 0000.0000.0099.00-00 5 ghost" in namespace "x2"
    Then show command "show isis database" in namespace "x1" should contain "ghost.00-00" within 3 seconds
    And show command "show isis database" in namespace "x2" should contain "ghost.00-00" within 3 seconds

  Scenario: A purge with the sequence number of that LSP is taken
    Given the test topology exists
    When I execute "tests/scripts/isis_purge_send.py x2-x1 purge 0000.0000.0099.00-00 5" in namespace "x2"
    # The purge names its source, the system whose LSP it is.
    Then show command "show isis database detail" in namespace "x1" should contain "Purge Originator: 0000.0000.0099" within 3 seconds
    And show command "show isis database detail" in namespace "x2" should contain "Purge Originator: 0000.0000.0099" within 3 seconds
    # The LSP is gone, and its host name with it.
    And show command "show isis database" in namespace "x1" should not contain "ghost.00-00"
    And show command "show isis database" in namespace "x2" should not contain "ghost.00-00"

  Scenario: x1 originates its own LSP again when it is purged
    Given the test topology exists
    # Nothing else is on its way, and x1 has not just originated an LSP.
    When I wait 12 seconds
    And I execute "tests/scripts/isis_purge_send.py x2-x1 purge-held 0000.0000.0002 0000.0000.0001.00-00 8000" in namespace "x2"
    Then show command "show ip route" in namespace "x2" should eventually contain "10.0.97.1/32 [115/20]"
    And show command "show ip route" in namespace "x1" should contain "10.0.97.2/32 [115/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "x1"
    And I stop zebra-rs in namespace "x2"
    And I delete namespace "x1"
    And I delete namespace "x2"
    Then the test environment should be clean

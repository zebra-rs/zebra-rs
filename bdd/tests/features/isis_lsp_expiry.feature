@isis_lsp_expiry
@isis
Feature: IS-IS purges an LSP whose lifetime runs out
  An LSP says how long it lives. Its source sends a new version before
  that time is up; when none arrives, the LSP runs out. A router then
  no longer routes by it, tells its neighbors with a purge (the header
  of the LSP with no lifetime left, ISO 10589 7.3.16.4), and keeps the
  purge for a minute before it forgets the LSP.

  zebra-rs dropped the LSP and did nothing else. It sent no purge, and
  it did not compute its routes again: the routes it had computed from
  the LSP stayed until something else made it compute them.

    e1 ====== e2 ====== e3
        LAN       LAN

  e3's LSPs live 20 seconds, and it sends a new one every second. Its
  Hellos promise 300 seconds, so e2 keeps e3 as a neighbor long after
  e3 has gone silent. e3 is silenced with an nft rule that drops every
  IS-IS frame it sends: 20 seconds later its LSP runs out at e1 and e2,
  and nothing else says that e3 is gone.

  The LSP runs out at e1 and at e2 within a second of each other, and
  which is first is not fixed. The purge is read where it is sent in
  both cases: on e2's interface to e3, where e2 sends the purge it made
  or the one it took from e1. A router does not know the name of a
  router it holds only a purge of: the purge is listed under the
  system ID, 0000.0000.0003.

  Requires nft and tcpdump on the host.

  Config files: e1.yaml  e2.yaml  e3.yaml

  Scenario: Three routers in a row
    Given a clean test environment
    When I create namespace "e1"
    And I create namespace "e2"
    And I create namespace "e3"
    And I connect namespace "e1" interface "e1-e2" to namespace "e2" interface "e2-e1"
    And I connect namespace "e2" interface "e2-e3" to namespace "e3" interface "e3-e2"
    And I start zebra-rs in namespace "e1"
    And I start zebra-rs in namespace "e2"
    And I start zebra-rs in namespace "e3"
    And I apply config "e1.yaml" to namespace "e1"
    And I apply config "e2.yaml" to namespace "e2"
    And I apply config "e3.yaml" to namespace "e3"
    Then show command "show ip route" in namespace "e1" should eventually contain "10.0.90.3/32 [115/30]"
    And show command "show ip route" in namespace "e3" should eventually contain "10.0.90.1/32 [115/30]"
    And show command "show isis database" in namespace "e1" should contain "e3.00-00"
    # e3 sends a new version every second, and they arrive: e1 has the
    # fifth. No other LSP here gets that far.
    And show command "show isis database" in namespace "e1" should eventually contain "0x00000005"

  Scenario: The routes of an LSP that runs out go, and its purge is sent
    Given the test topology exists
    When I start capturing IS-IS frames sent on interface "e2-e3" in namespace "e2"
    # e3 goes silent.
    And I execute "nft add table netdev isis_silent" in namespace "e3"
    And I execute "nft add chain netdev isis_silent egress { type filter hook egress device e3-e2 priority 0 ; }" in namespace "e3"
    And I execute "nft add rule netdev isis_silent egress @ll,112,32 0xfefe0383 drop" in namespace "e3"
    Then show command "show ip route" in namespace "e1" should not contain "10.0.90.3/32" within 30 seconds
    And show command "show ip route" in namespace "e2" should not contain "10.0.90.3/32" within 5 seconds
    # e2 has not given e3 up: the LSP is all that has run out.
    And show command "show isis neighbor" in namespace "e2" should contain "e2-e3"
    And the LSP "0000.0000.0003.00-00" should be sent on interface "e2-e3" in namespace "e2" with no remaining lifetime
    # The header is kept, at both routers.
    And show command "show isis database" in namespace "e1" should contain "0000.0000.0003.00-00"
    And show command "show isis database" in namespace "e2" should contain "0000.0000.0003.00-00"
    And show command "show isis database" in namespace "e1" should not contain "e3.00-00"

  Scenario: The purge is forgotten a minute later
    Given the test topology exists
    Then show command "show isis database" in namespace "e1" should contain "0000.0000.0003.00-00"
    And show command "show isis database" in namespace "e1" should not contain "0000.0000.0003.00-00" within 90 seconds
    And show command "show isis database" in namespace "e2" should not contain "0000.0000.0003.00-00" within 5 seconds
    And show command "show ip route" in namespace "e1" should not contain "10.0.90.3/32" within 1 seconds

  Scenario: The router is back when its LSPs arrive again
    Given the test topology exists
    When I execute "nft delete table netdev isis_silent" in namespace "e3"
    Then show command "show isis database" in namespace "e1" should eventually contain "e3.00-00"
    And show command "show ip route" in namespace "e1" should eventually contain "10.0.90.3/32 [115/30]"
    And show command "show ip route" in namespace "e2" should eventually contain "10.0.90.3/32 [115/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "e1"
    And I stop zebra-rs in namespace "e2"
    And I stop zebra-rs in namespace "e3"
    And I delete namespace "e1"
    And I delete namespace "e2"
    And I delete namespace "e3"
    Then the test environment should be clean

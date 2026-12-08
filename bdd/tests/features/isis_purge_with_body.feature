@isis_purge_with_body
@isis
Feature: IS-IS does not route by an LSP that has no lifetime left
  An LSP with no Remaining Lifetime is a purge: it says that the LSP is
  gone. ISO 10589 keeps the header of such an LSP for a minute, so that
  it reaches every neighbor (7.3.16.4), and computes its routes from
  the LSPs that have lifetime left (7.2.5). Not every router sends the
  header alone. FRR sends an LSP whose lifetime runs out there with no
  lifetime and all its TLVs.

  zebra-rs kept such a purge for its minute, as it should, and went on
  reading its TLVs for that minute: the neighbors, the prefixes and the
  host name of the router that was purged. Its routes through that
  router stayed a minute longer than at the router that sent the purge.

    g1 ====== g2 ====== g3
        LAN       LAN

  g3's Hellos promise 300 seconds, so g2 keeps g3 as a neighbor, and g3
  is silenced with an nft rule that drops every IS-IS frame it sends.
  Its LSP has twenty minutes to live at g1 and g2. Then
  `isis_purge_send.py`, in g2's namespace, asks g1 for that LSP and
  sends it back as it is, with no Remaining Lifetime. g1 takes it
  across the wire, and g2 reads it off its own interface.

  A router does not know the name of a router it holds only a purge
  of: the purge is listed under the system ID, 0000.0000.0003.

  Requires nft on the host.

  Config files: g1.yaml  g2.yaml  g3.yaml

  Scenario: Three routers in a row
    Given a clean test environment
    When I create namespace "g1"
    And I create namespace "g2"
    And I create namespace "g3"
    And I connect namespace "g1" interface "g1-g2" to namespace "g2" interface "g2-g1"
    And I connect namespace "g2" interface "g2-g3" to namespace "g3" interface "g3-g2"
    And I start zebra-rs in namespace "g1"
    And I start zebra-rs in namespace "g2"
    And I start zebra-rs in namespace "g3"
    And I apply config "g1.yaml" to namespace "g1"
    And I apply config "g2.yaml" to namespace "g2"
    And I apply config "g3.yaml" to namespace "g3"
    Then show command "show ip route" in namespace "g1" should eventually contain "10.0.88.3/32 [115/30]"
    And show command "show ip route" in namespace "g2" should eventually contain "10.0.88.3/32 [115/20]"
    And show command "show ip route" in namespace "g3" should eventually contain "10.0.88.1/32 [115/30]"
    And show command "show isis database" in namespace "g1" should contain "g3.00-00"

  Scenario: The routes of an LSP go when it arrives with no lifetime and all its TLVs
    Given the test topology exists
    # Nothing else is on its way, and no router has just originated an LSP.
    When I wait 12 seconds
    # g3 goes silent.
    And I execute "nft add table netdev isis_silent" in namespace "g3"
    And I execute "nft add chain netdev isis_silent egress { type filter hook egress device g3-g2 priority 0 ; }" in namespace "g3"
    And I execute "nft add rule netdev isis_silent egress @ll,112,32 0xfefe0383 drop" in namespace "g3"
    And I execute "tests/scripts/isis_purge_send.py g2-g1 expire 0000.0000.0002 0000.0000.0003.00-00" in namespace "g2"
    # The purge is held, by both routers, with the prefix g3's LSP lists.
    Then show command "show isis database detail" in namespace "g1" should contain "Purge Originator" within 3 seconds
    And show command "show isis database detail" in namespace "g2" should contain "Purge Originator" within 3 seconds
    And show command "show isis database detail" in namespace "g1" should contain "10.0.88.3/32"
    And show command "show isis database detail" in namespace "g2" should contain "10.0.88.3/32"
    # Nothing is routed by it.
    And show command "show ip route" in namespace "g1" should not contain "10.0.88.3/32" within 5 seconds
    And show command "show ip route" in namespace "g2" should not contain "10.0.88.3/32" within 5 seconds
    # g2 has not given g3 up: the purge is all that says it is gone.
    And show command "show isis neighbor" in namespace "g2" should contain "g2-g3"
    # The name g3's LSP gave is forgotten with the rest.
    And show command "show isis database" in namespace "g1" should contain "0000.0000.0003.00-00"
    And show command "show isis database" in namespace "g1" should not contain "g3.00-00"

  Scenario: The router is back when its LSPs arrive again
    Given the test topology exists
    When I execute "nft delete table netdev isis_silent" in namespace "g3"
    Then show command "show isis database" in namespace "g1" should eventually contain "g3.00-00"
    And show command "show ip route" in namespace "g1" should eventually contain "10.0.88.3/32 [115/30]"
    And show command "show ip route" in namespace "g2" should eventually contain "10.0.88.3/32 [115/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "g1"
    And I stop zebra-rs in namespace "g2"
    And I stop zebra-rs in namespace "g3"
    And I delete namespace "g1"
    And I delete namespace "g2"
    And I delete namespace "g3"
    Then the test environment should be clean

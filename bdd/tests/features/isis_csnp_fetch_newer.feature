@isis_csnp_fetch_newer
@isis
Feature: IS-IS fetches a newer LSP it learns of from a CSNP
  On a LAN an LSP is sent once and nobody acknowledges it. What makes
  up for one that is lost is the CSNP of the DIS: it lists what the DIS
  holds, and a router that sees a newer LSP there than its own asks for
  it with a PSNP. The PSNP lists the LSP as the router holds it, with
  its older sequence number, and that is what makes the DIS send its
  own.

  The PSNP listed the LSP with the sequence number the CSNP had given.
  The DIS read that the router had the LSP and sent nothing, at every
  CSNP, until the LSP was next refreshed, a quarter of an hour later.

    t1 ====== t2
        LAN

  t1 is the DIS. A packet filter on t1's interface drops the level-2
  LSPs on their way out to the LAN, and with it in place t1's metric
  for the LAN is set to 77: t1's new LSP does not reach t2. The filter
  is taken away, and nothing is sent again by itself. t1's next CSNP,
  at most ten seconds on, lists the new LSP; t2 asks for it a second
  later and has it.

  The filter is on the way out of t1 because one on the way in to t2
  would be too late: the socket IS-IS reads from is handed a frame
  before a filter on the receiving interface sees it.

  Requires nft on the host.

  Config files: t1.yaml (`priority 127`: the DIS)  t2.yaml

  Scenario: Two routers on a LAN, t1 the DIS
    Given a clean test environment
    When I create namespace "t1"
    And I create namespace "t2"
    And I connect namespace "t1" interface "t1-t2" to namespace "t2" interface "t2-t1"
    And I start zebra-rs in namespace "t1"
    And I start zebra-rs in namespace "t2"
    And I apply config "t1.yaml" to namespace "t1"
    And I apply config "t2.yaml" to namespace "t2"
    Then show command "show ip route" in namespace "t1" should eventually contain "10.0.99.2/32 [115/20]"
    And show command "show ip route" in namespace "t2" should eventually contain "10.0.99.1/32 [115/20]"
    # t1 is the DIS: the CSNPs are its.
    And show command "show isis interface" in namespace "t2" should eventually contain "0000.0000.0001."
    And namespace "t1" should eventually have a pseudonode LSP from "t1"

  Scenario: t2 misses a new LSP of t1
    Given the test topology exists
    When I wait 12 seconds
    # Level-2 LSPs that leave t1: an IS-IS PDU (FE FE 03 83 after the
    # 802.3 header) of type 20.
    And I execute "nft add table netdev isis_lsp_lost" in namespace "t1"
    And I execute "nft add chain netdev isis_lsp_lost egress { type filter hook egress device t1-t2 priority 0 ; }" in namespace "t1"
    And I execute "nft add rule netdev isis_lsp_lost egress @ll,112,32 0xfefe0383 @ll,168,8 0x14 drop" in namespace "t1"
    And I apply command "set router isis interface t1-t2 metric 77" in namespace "t1"
    Then show command "show isis database detail" in namespace "t1" should contain "Metric: 77" within 3 seconds
    # Past a CSNP of t1: t2 has asked, and what t1 sent then was dropped
    # too.
    When I wait 12 seconds
    Then show command "show isis database detail" in namespace "t2" should not contain "Metric: 77"

  Scenario: t1's next CSNP has t2 fetch it
    Given the test topology exists
    When I execute "nft delete table netdev isis_lsp_lost" in namespace "t1"
    # A CSNP every ten seconds, the PSNP a second after it.
    Then show command "show isis database detail" in namespace "t2" should contain "Metric: 77" within 15 seconds
    And show command "show ip route" in namespace "t2" should eventually contain "10.0.99.1/32 [115/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "t1"
    And I stop zebra-rs in namespace "t2"
    And I delete namespace "t1"
    And I delete namespace "t2"
    Then the test environment should be clean

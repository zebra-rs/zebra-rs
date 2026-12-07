@isis_p2p_lsp_retransmit
@isis
Feature: IS-IS sends an LSP on a point-to-point link again until it is acknowledged
  On a point-to-point link the neighbor acknowledges each LSP with a
  PSNP. An LSP that is not acknowledged is sent again, five seconds
  after it was last sent (ISO 10589 7.3.15.5,
  minimumLSPTransmissionInterval), until it is.

  An LSP was sent once. If it was lost, the neighbor had the old one
  until the next CSNP showed the difference, and a CSNP is not a part
  of every point-to-point configuration.

    u1 ------ u2
       p2p

  Both routers send a CSNP when the adjacency starts and, with
  `csnp-interval 600`, none in the ten minutes after it. A packet
  filter on u1's interface drops the level-2 LSPs on their way out to
  the link, and with it in place u1's metric for the link is set to 77:
  u1's new LSP does not reach u2. The filter is taken away. u1 has had
  no acknowledgement and sends the LSP again, five seconds after the
  time before.

  The filter is on the way out of u1 because one on the way in to u2
  would be too late: the socket IS-IS reads from is handed a frame
  before a filter on the receiving interface sees it.

  Requires nft on the host.

  Config files: u1.yaml  u2.yaml

  Scenario: Two routers on a point-to-point link
    Given a clean test environment
    When I create namespace "u1"
    And I create namespace "u2"
    And I connect namespace "u1" interface "u1-u2" to namespace "u2" interface "u2-u1"
    And I start zebra-rs in namespace "u1"
    And I start zebra-rs in namespace "u2"
    And I apply config "u1.yaml" to namespace "u1"
    And I apply config "u2.yaml" to namespace "u2"
    Then isis neighbor in namespace "u1" at level 2 on interface "u1-u2" should be up
    And show command "show ip route" in namespace "u1" should eventually contain "10.0.100.2/32 [115/20]"
    And show command "show ip route" in namespace "u2" should eventually contain "10.0.100.1/32 [115/20]"

  Scenario: u2 misses a new LSP of u1
    Given the test topology exists
    When I wait 12 seconds
    # Level-2 LSPs that leave u1: an IS-IS PDU (FE FE 03 83 after the
    # 802.3 header) of type 20.
    And I execute "nft add table netdev isis_lsp_lost" in namespace "u1"
    And I execute "nft add chain netdev isis_lsp_lost egress { type filter hook egress device u1-u2 priority 0 ; }" in namespace "u1"
    And I execute "nft add rule netdev isis_lsp_lost egress @ll,112,32 0xfefe0383 @ll,168,8 0x14 drop" in namespace "u1"
    And I apply command "set router isis interface u1-u2 metric 77" in namespace "u1"
    Then show command "show isis database detail" in namespace "u1" should contain "Metric: 77" within 3 seconds
    When I wait 2 seconds
    Then show command "show isis database detail" in namespace "u2" should not contain "Metric: 77"

  Scenario: u1 sends it again
    Given the test topology exists
    When I execute "nft delete table netdev isis_lsp_lost" in namespace "u1"
    # Five seconds after it was last sent, at the most.
    Then show command "show isis database detail" in namespace "u2" should contain "Metric: 77" within 8 seconds
    And show command "show ip route" in namespace "u1" should eventually contain "10.0.100.2/32 [115/87]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "u1"
    And I stop zebra-rs in namespace "u2"
    And I delete namespace "u1"
    And I delete namespace "u2"
    Then the test environment should be clean

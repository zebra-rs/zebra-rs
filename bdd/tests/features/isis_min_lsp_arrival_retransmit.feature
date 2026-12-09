@isis_min_lsp_arrival_retransmit
@isis
Feature: IS-IS does not acknowledge an LSP that min-lsp-arrival-time has it ignore
  `min-lsp-arrival-time` is a limit on how often a router takes a new
  version of one LSP: a version that arrives within that time of the
  last one taken is ignored. Ignored means not stored, not sent on, and
  not acknowledged, so that on a point-to-point link the neighbor, who
  has no acknowledgement, sends it again five seconds later.

  The version was not stored and was acknowledged all the same. The
  neighbor took it for delivered, and the router kept the old version
  until the next CSNP showed the difference.

    v1 ------ v2
       p2p

  v2 has `min-lsp-arrival-time 4000`. Both routers send a CSNP when the
  adjacency starts and, with `csnp-interval 600`, none in the ten
  minutes after it.

  v1's metric for the link is set to 77, and to 78 once v2 has 77. v1
  generates a new LSP for the first at once and for the second 200 ms
  after the change (`lsp-gen-interval`), about a second after the
  first, within v2's four: v2 takes 77 and ignores 78. v1 sends 78
  again five seconds after that, and v2 takes it.

  Config files: v1.yaml  v2.yaml (`min-lsp-arrival-time 4000`)

  Scenario: Two routers on a point-to-point link, one with a limit of four seconds
    Given a clean test environment
    When I create namespace "v1"
    And I create namespace "v2"
    And I connect namespace "v1" interface "v1-v2" to namespace "v2" interface "v2-v1"
    And I start zebra-rs in namespace "v1"
    And I start zebra-rs in namespace "v2"
    And I apply config "v1.yaml" to namespace "v1"
    And I apply config "v2.yaml" to namespace "v2"
    Then isis neighbor in namespace "v1" at level 2 on interface "v1-v2" should be up
    # The limit does not keep v2 from the LSP of v1 that lists v2.
    And show command "show isis database detail" in namespace "v2" should contain "Neighbor ID: 0000.0000.0002.00" within 25 seconds
    And show command "show ip route" in namespace "v2" should eventually contain "10.0.101.1/32 [115/20]"
    And show command "show ip route" in namespace "v1" should eventually contain "10.0.101.2/32 [115/20]"

  Scenario: A version that arrives too soon is ignored, and taken when it is sent again
    Given the test topology exists
    When I wait 15 seconds
    And I apply command "set router isis interface v1-v2 metric 77" in namespace "v1"
    Then show command "show isis database detail" in namespace "v2" should contain "Metric: 77" within 3 seconds
    When I apply command "set router isis interface v1-v2 metric 78" in namespace "v1"
    # v1 generates it 200 ms after the change.
    Then show command "show isis database detail" in namespace "v1" should contain "Metric: 78" within 3 seconds
    # v2 has been sent it and has ignored it.
    When I wait 1 seconds
    Then show command "show isis database detail" in namespace "v2" should not contain "Metric: 78"
    # v1 sends it again five seconds after the first time.
    And show command "show isis database detail" in namespace "v2" should contain "Metric: 78" within 8 seconds
    And show command "show ip route" in namespace "v1" should eventually contain "10.0.101.2/32 [115/88]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "v1"
    And I stop zebra-rs in namespace "v2"
    And I delete namespace "v1"
    And I delete namespace "v2"
    Then the test environment should be clean

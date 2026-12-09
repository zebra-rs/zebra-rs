@isis_lsp_gen_interval
@isis
Feature: IS-IS builds the second LSP of a burst 200 ms after the first
  `lsp-gen-interval` spaces the versions of a router's own LSP. With
  nothing configured, the first change after a quiet spell is in an LSP
  50 ms later. A change after that waits 200 ms, the next one 400 ms,
  and so on up to five seconds. A spell is quiet when no LSP was built
  for ten seconds.

  The second wait was five seconds, the default of classic IOS: every
  change after the first of a burst was five seconds late in the LSP,
  and so were the routes that follow it, the router's own among them.

    10.0.1.1/24        P2P        10.0.1.2/24
       (i1)──────────────────────────(i1)
    ┌───┴───┐                     ┌───┴───┐
    │  r1   │                     │  r2   │
    └───────┘                     └───────┘
   lo 10.255.0.1/32              lo 10.255.0.2/32

  After a quiet spell r1 gives the link the metric 20, and 30 right
  after r2 has the first change. r2 must hold the LSP that says 20
  within two seconds of the change, and the one that says 30 within
  two seconds of that change too. r1's own route to r2 follows its own
  LSP, in as little time.

  Config files: r1.yaml  r2.yaml

  Scenario: Two routers on a point-to-point link
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I connect namespace "r1" interface "i1" to namespace "r2" interface "i1"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    Then isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    And show command "show isis database detail" in namespace "r2" should eventually contain "Neighbor ID: 0000.0000.0002.00, Metric: 10"
    And show command "show ip route" in namespace "r1" should eventually contain "10.255.0.2/32 [115/20]"

  Scenario: The first change after a quiet spell is in the LSP at once
    Given the test topology exists
    # Ten seconds with no LSP built end a burst.
    When I wait 12 seconds
    And I apply command "set router isis interface i1 metric 20" in namespace "r1"
    Then show command "show isis database detail" in namespace "r2" should contain "Neighbor ID: 0000.0000.0002.00, Metric: 20" within 2 seconds

  Scenario: The next change waits 200 ms, not five seconds
    Given the test topology exists
    When I apply command "set router isis interface i1 metric 30" in namespace "r1"
    Then show command "show isis database detail" in namespace "r2" should contain "Neighbor ID: 0000.0000.0002.00, Metric: 30" within 2 seconds
    And show command "show ip route" in namespace "r1" should contain "10.255.0.2/32 [115/40]" within 2 seconds

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

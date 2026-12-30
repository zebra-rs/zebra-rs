@serial
@bgp_out_policy_as_path
Feature: An outbound policy sees the AS_PATH before this router changes it
  As a network operator who moves a configuration from FRR
  I want an outbound policy to run before the router puts its own AS in
  the AS_PATH, and before it takes private ASes out of it
  So that `match as-path ^$` is "originated here", as it is on FRR, and
  no route of a customer passes for one of mine.

  FRR runs the outbound route-map first, then `remove-private-AS` and
  `as-override`, and puts its own AS in front of the path last. zebra-rs
  did all of it before the policy: `^$` matched no route toward an eBGP
  neighbor, and an AS that the policy prepended was in front of the
  router's own, which a neighbor with `enforce-first-as` refuses. The
  paths below are what FRR 10.3.1 sends for the same policies.

  Test Topology (on each link an IPv4 session for IPv4 unicast and an
  IPv6 session for IPv6 unicast):
  ```
   ┌─────────┐  10.1.0.0/24  ┌─────────┐  10.2.0.0/24  ┌─────────┐
   │    c    │ i1─────────i1 │    r    │ i2─────────i1 │    n    │
   │ AS64512 │               │ AS65001 │               │ AS65002 │
   │  .1     │               │ .2   .1 │               │  .2     │
   └─────────┘               └─────────┘               └─────────┘
   10.64.0.0/24              10.65.0.0/24              enforce-first-as
   2001:db8:64::/48          2001:db8:65::/48
  ```

  Config files:
  - c.yaml, n.yaml: the customer and the neighbor.
  - r.yaml: r without a policy.
  - r-own.yaml: `match as-path ^$` toward n.
  - r-prepend.yaml: `set as-path-prepend 65099` toward n.
  - r-remove-own.yaml: r-own.yaml with `remove-private-as all`.
  - r-remove-customer.yaml: `match as-path _64512$`, with
    `remove-private-as all`.

  Scenario: Without a policy n gets both routes, with r's AS first
    Given a clean test environment
    When I create namespace "c"
    And I create namespace "r"
    And I create namespace "n"
    And I connect namespace "c" interface "i1" to namespace "r" interface "i1"
    And I connect namespace "r" interface "i2" to namespace "n" interface "i1"
    And I start zebra-rs in namespace "c"
    And I start zebra-rs in namespace "r"
    And I start zebra-rs in namespace "n"
    And I apply config "c.yaml" to namespace "c"
    And I apply config "r.yaml" to namespace "r"
    And I apply config "n.yaml" to namespace "n"
    Then BGP route in "n" should eventually have "10.65.0.0/24"
    And BGP route in "n" should eventually have "2001:db8:65::/48"
    And BGP route in "n" should eventually have "10.64.0.0/24"
    And BGP route in "n" should eventually have "2001:db8:64::/48"
    And BGP route in "n" has "10.65.0.0/24" with "as_path" value "65001"
    And BGP route in "n" has "2001:db8:65::/48" with "as_path" value "65001"
    And BGP route in "n" has "10.64.0.0/24" with "as_path" value "65001 64512"
    And BGP route in "n" has "2001:db8:64::/48" with "as_path" value "65001 64512"

  Scenario: An empty path is a route that r originates
    Given the test topology exists
    When I apply config "r-own.yaml" to namespace "r"
    Then BGP route in "n" should eventually not have "10.64.0.0/24"
    And BGP route in "n" should eventually not have "2001:db8:64::/48"
    # The routes of r stay: they are there after the others have gone.
    When I wait 3 seconds for BGP to operate
    Then BGP route in "n" has "10.65.0.0/24" with "as_path" value "65001"
    And BGP route in "n" has "2001:db8:65::/48" with "as_path" value "65001"

  # n takes the routes, with its `enforce-first-as`: r's AS is the first.
  Scenario: What the policy prepends goes behind r's AS
    Given the test topology exists
    When I apply config "r-prepend.yaml" to namespace "r"
    Then BGP route in "n" should eventually have "10.64.0.0/24"
    And BGP route in "n" should eventually have "2001:db8:64::/48"
    When I wait 3 seconds for BGP to operate
    Then BGP route in "n" has "10.65.0.0/24" with "as_path" value "65001 65099"
    And BGP route in "n" has "2001:db8:65::/48" with "as_path" value "65001 65099"
    And BGP route in "n" has "10.64.0.0/24" with "as_path" value "65001 65099 64512"
    And BGP route in "n" has "2001:db8:64::/48" with "as_path" value "65001 65099 64512"

  # Only the AS changes in the second commit. The count went back to 1.
  Scenario: Another AS is prepended as many times as the one before it
    Given the test topology exists
    When I apply command "set policy TO-N-PREPEND entry 10 set as-path-prepend repeat 2" in namespace "r"
    Then show command "show bgp ipv4" in namespace "n" should eventually contain "65001 65099 65099 64512"
    When I apply command "set policy TO-N-PREPEND entry 10 set as-path-prepend asn 65098" in namespace "r"
    Then show command "show bgp ipv4" in namespace "n" should eventually contain "65001 65098"
    When I wait 3 seconds for BGP to operate
    Then BGP route in "n" has "10.65.0.0/24" with "as_path" value "65001 65098 65098"
    And BGP route in "n" has "10.64.0.0/24" with "as_path" value "65001 65098 65098 64512"

  # With AS 64512 taken out, the path of c's route is empty too. The policy
  # has seen it before that. The two scenarios are each other's control:
  # each lets in the route the other keeps back.
  Scenario: With private ASes removed, c's route is still not one of r
    Given the test topology exists
    When I apply config "r-remove-own.yaml" to namespace "r"
    And I run "clear bgp ipv4 neighbor 10.2.0.2" in namespace "r"
    And I run "clear bgp ipv6 neighbor 2001:db8:a2::2" in namespace "r"
    And I wait 15 seconds for BGP to operate
    Then BGP route in "n" should eventually have "10.65.0.0/24"
    And BGP route in "n" should eventually have "2001:db8:65::/48"
    And BGP route in "r" has "10.64.0.0/24"
    And BGP route in "n" does not have "10.64.0.0/24"
    And BGP route in "n" does not have "2001:db8:64::/48"
    And BGP route in "n" has "10.65.0.0/24" with "as_path" value "65001"
    And BGP route in "n" has "2001:db8:65::/48" with "as_path" value "65001"

  Scenario: The policy matches on the private AS that is then removed
    Given the test topology exists
    When I apply config "r-remove-customer.yaml" to namespace "r"
    Then BGP route in "n" should eventually have "10.64.0.0/24"
    And BGP route in "n" should eventually have "2001:db8:64::/48"
    And BGP route in "n" should eventually not have "10.65.0.0/24"
    And BGP route in "n" should eventually not have "2001:db8:65::/48"
    And BGP route in "n" has "10.64.0.0/24" with "as_path" value "65001"
    And BGP route in "n" has "2001:db8:64::/48" with "as_path" value "65001"

  # Pure P2P topology (no bridge): deleting each namespace destroys the veth
  # pair it holds, so only the daemons and namespaces need teardown.
  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "c"
    And I stop zebra-rs in namespace "r"
    And I stop zebra-rs in namespace "n"
    And I delete namespace "c"
    And I delete namespace "r"
    And I delete namespace "n"
    Then the test environment should be clean

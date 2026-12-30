@serial
@bgp_policy_match_removed
Feature: A match taken out of a policy is no longer in force
  As a network operator
  I want a `match` that I delete from a policy to end with the commit
  So that a running router does what its configuration says, and not what
  it said before.

  A `match` on a prefix-set, community-set, ext-community-set,
  large-community-set or as-path-set names a set that the commit looks up.
  Deleting the `match` took the name away and left the set, so the entry
  went on matching on it until the policy or the daemon was started anew.

  Test Topology:
  ```
  ┌─────────────────────────────────────────┐
  │                   br0                   │
  └─────────────┬───────────────┬───────────┘
                │               │
           ┌────┴────┐     ┌────┴────┐
           │   z1    │     │   z2    │
           │ AS65001 │     │ AS65002 │
           │192.168. │     │192.168. │
           │  0.1/24 │     │  0.2/24 │
           └─────────┘     └─────────┘
  ```

  z1 originates 10.0.0.1/32 and 10.0.0.2/32. The first one carries a
  community of each kind and AS 65099 in its path, the second one nothing.

  Config files:
  - z1.yaml: the two routes.
  - z2-base.yaml: no policy. Each scenario starts from it, so none of them
    depends on what the one before left.
  - z2-prefix-set.yaml, z2-community.yaml, z2-ext-community.yaml,
    z2-large-community.yaml, z2-as-path.yaml: an inbound policy with one
    `match`, which 10.0.0.1/32 alone passes.
  - z2-no-match.yaml: the same policy without the `match`.

  Scenario: Without a policy z2 has both routes
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2-base.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.1/32"
    And BGP route in "z2" should eventually have "10.0.0.2/32"

  Scenario: A removed `match prefix-set` lets the other route in
    Given the test topology exists
    When I apply config "z2-base.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    When I apply config "z2-prefix-set.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually not have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"
    When I apply config "z2-no-match.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"

  Scenario: A removed `match community` lets the other route in
    Given the test topology exists
    When I apply config "z2-base.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    When I apply config "z2-community.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually not have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"
    When I apply config "z2-no-match.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"

  Scenario: A removed `match ext-community` lets the other route in
    Given the test topology exists
    When I apply config "z2-base.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    When I apply config "z2-ext-community.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually not have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"
    When I apply config "z2-no-match.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"

  Scenario: A removed `match large-community` lets the other route in
    Given the test topology exists
    When I apply config "z2-base.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    When I apply config "z2-large-community.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually not have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"
    When I apply config "z2-no-match.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"

  Scenario: A removed `match as-path` lets the other route in
    Given the test topology exists
    When I apply config "z2-base.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    When I apply config "z2-as-path.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually not have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"
    When I apply config "z2-no-match.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

@serial
@bgp_policy_set_update
Feature: An edited set reaches every policy that uses it
  As a network operator
  I want an edit of a prefix-set or a community set to take effect in each
  policy that uses the set, also through a `call` and in a `set` action
  So that a prefix I take out of a set is not let in any longer, wherever
  the set is used.

  A policy has its sets, and the policies it calls, looked up at the
  commit. When a set alone was edited, the policies with a `match` or a
  `set community` on it were looked up anew, and two kinds were not: a
  policy that calls one of them, and a policy that uses the set in
  `set ext-community` or `set large-community`. They ran with the old set
  until the policy itself was edited.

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

  Config files:
  - z1.yaml: originates 10.0.0.1/32 and 10.0.0.2/32.
  - z2-call-first.yaml: the inbound policy CALLER calls CALLEE, which
    matches a prefix-set with 10.0.0.1/32.
  - z2-call-both.yaml, z2-call-second.yaml: only the prefix-set differs.
  - z2-stamp.yaml: the inbound policy stamps rt:65002:100 and 65002:1:100
    from two sets.
  - z2-stamp-ext.yaml, z2-stamp-large.yaml: only the one set differs.

  Scenario: The called policy lets in what is in its prefix-set
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2-call-first.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.1/32"
    And BGP route in "z2" does not have "10.0.0.2/32"

  Scenario: A prefix added to the set of the called policy is let in
    Given the test topology exists
    When I apply config "z2-call-both.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually have "10.0.0.2/32"
    And BGP route in "z2" has "10.0.0.1/32"

  Scenario: A prefix taken out of the set of the called policy is refused
    Given the test topology exists
    When I apply config "z2-call-second.yaml" to namespace "z2"
    Then BGP route in "z2" should eventually not have "10.0.0.1/32"
    And BGP route in "z2" has "10.0.0.2/32"

  Scenario: An edited ext-community-set is stamped as it is now
    Given the test topology exists
    When I apply config "z2-stamp.yaml" to namespace "z2"
    And I wait 3 seconds for BGP to operate
    Then BGP route in "z2" has "10.0.0.1/32" with "ext_community" value "rt:65002:100"
    When I apply config "z2-stamp-ext.yaml" to namespace "z2"
    And I wait 3 seconds for BGP to operate
    Then BGP route in "z2" has "10.0.0.1/32" with "ext_community" value "rt:65002:200"

  Scenario: An edited large-community-set is stamped as it is now
    Given the test topology exists
    When I apply config "z2-stamp.yaml" to namespace "z2"
    And I wait 3 seconds for BGP to operate
    Then BGP route in "z2" has "10.0.0.1/32" with "large_community" value "65002:1:100"
    When I apply config "z2-stamp-large.yaml" to namespace "z2"
    And I wait 3 seconds for BGP to operate
    Then BGP route in "z2" has "10.0.0.1/32" with "large_community" value "65002:1:200"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

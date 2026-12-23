@isis_vrf_keychain
@isis
Feature: IS-IS authentication on a per-VRF instance
  `router isis vrf <name>` takes `area-password`, `domain-password` and, on
  an interface, `hello-authentication`, as the default instance does. The
  keys of a key-chain come from the policy task, which answers the
  instance that asks: the one of a VRF has to ask in its own name.

  An inline `password` wins over the key-chain next to it, and an
  interface without `hello-authentication` signs nothing. Either way the
  neighbour, which has the key-chain, refuses the Hellos.

  Test Topology:
  ```
    v1 [vrf-a: v1-v2 192.168.95.1/30] ---p2p--- v2-v1 192.168.95.2/30 [v2, lo 10.0.95.2/32]
       vrf-a instance: HELLO, LSP                 default instance: HELLO, LSP
       static 203.0.113.0/24 redistributed
  ```

  Config files:
  - v1.yaml: the instance of vrf-a with the key-chains HELLO and LSP.
  - v1-rekeyed.yaml: v1 with another key in HELLO.
  - v2.yaml: the neighbour, with v1's keys in its default instance.

  Scenario: The VRF instance and its neighbour authenticate each other
    Given a clean test environment
    When I create namespace "v1"
    And I create namespace "v2"
    And I connect namespace "v1" interface "v1-v2" to namespace "v2" interface "v2-v1"
    And I start zebra-rs in namespace "v1"
    And I start zebra-rs in namespace "v2"
    And I apply config "v1.yaml" to namespace "v1"
    And I apply config "v2.yaml" to namespace "v2"
    Then show command "show isis vrf vrf-a neighbor" in namespace "v1" should eventually contain "Up"
    And show command "show isis neighbor" in namespace "v2" should eventually contain "Up"

  Scenario: Each takes the LSPs the other signed
    Given the test topology exists
    Then show command "show ip route vrf vrf-a" in namespace "v1" should eventually contain "10.0.95.2/32"
    And show command "show ip route" in namespace "v2" should eventually contain "203.0.113.0/24"

  Scenario: A new key in the chain reaches the VRF instance
    Given the test topology exists
    When I apply config "v1-rekeyed.yaml" to namespace "v1"
    Then show command "show isis neighbor" in namespace "v2" should eventually not contain "Up"
    And show command "show ip route" in namespace "v2" should eventually not contain "203.0.113.0/24"
    And show command "show ip route vrf vrf-a" in namespace "v1" should eventually not contain "10.0.95.2/32"

  Scenario: And the old key again
    Given the test topology exists
    When I apply config "v1.yaml" to namespace "v1"
    Then show command "show isis vrf vrf-a neighbor" in namespace "v1" should eventually contain "Up"
    And show command "show ip route vrf vrf-a" in namespace "v1" should eventually contain "10.0.95.2/32"
    And show command "show ip route" in namespace "v2" should eventually contain "203.0.113.0/24"

  Scenario: An inline password wins over the key-chain
    Given the test topology exists
    When I apply command "set router isis vrf vrf-a interface v1-v2 hello-authentication password another-secret" in namespace "v1"
    Then show command "show isis neighbor" in namespace "v2" should eventually not contain "Up"

  Scenario: And the key-chain is used again without it
    Given the test topology exists
    When I apply command "delete router isis vrf vrf-a interface v1-v2 hello-authentication password" in namespace "v1"
    Then show command "show isis neighbor" in namespace "v2" should eventually contain "Up"
    And show command "show ip route" in namespace "v2" should eventually contain "203.0.113.0/24"

  Scenario: Hellos without authentication are refused
    Given the test topology exists
    When I apply command "delete router isis vrf vrf-a interface v1-v2 hello-authentication" in namespace "v1"
    Then show command "show isis neighbor" in namespace "v2" should eventually not contain "Up"
    And show command "show ip route" in namespace "v2" should eventually not contain "203.0.113.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "v1"
    And I stop zebra-rs in namespace "v2"
    And I delete namespace "v1"
    And I delete namespace "v2"
    Then the test environment should be clean

@serial
@isis_redist_policy
@isis
Feature: IS-IS runs redistributed routes through a policy

  `router isis afi-safi <af> redistribute <source> policy <name>` leaves a
  route the policy denies out of the LSP, and `set med` replaces the metric
  of one it permits. The name used to be stored and nothing read it, so
  every route was advertised.

  Test Topology:
  ```
    a (10.0.12.1) ──── b (10.0.12.2)
                       redistribute static metric 20 policy ISIS-OUT
  ```

  b has the static routes 10.71.1.0/24 and 10.71.2.0/24, 2001:db8:71:1::/64 and 2001:db8:71:2::/64.
  The metric on a is that of b's LSP and 10 for the link.

  Configuration files:
  - b.yaml: the policy permits the first route of each family, the IPv4 one
    with metric 55.
  - b-both.yaml: its prefix-sets have the second one too.
  - b-undefined.yaml: the name of a policy that does not exist.
  - b-nopolicy.yaml: `redistribute static` without a policy.
  - b-noredist.yaml: no `redistribute`.

  Scenario: The policy leaves a route out and sets the metric
    Given a clean test environment
    When I create namespace "a"
    And I create namespace "b"
    And I connect namespace "a" interface "eth0" to namespace "b" interface "eth0"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "10.71.1.0/24 [115/65]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:71:1::/64 [115/30]"
    And show command "show ip route" in namespace "b" should contain "S  *> 10.71.2.0/24"
    And show command "show ip route" in namespace "a" should not contain "10.71.2.0/24"
    And show command "show ipv6 route" in namespace "a" should not contain "2001:db8:71:2::/64"

  Scenario: A change of a prefix-set takes effect
    Given the test topology exists
    When I apply config "b-both.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "10.71.2.0/24 [115/65]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:71:2::/64 [115/30]"
    When I apply config "b.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually not contain "10.71.2.0/24"
    And show command "show ipv6 route" in namespace "a" should eventually not contain "2001:db8:71:2::/64"
    And show command "show ip route" in namespace "a" should contain "10.71.1.0/24 [115/65]"
    And show command "show ipv6 route" in namespace "a" should contain "2001:db8:71:1::/64 [115/30]"

  Scenario: Without the policy every route is advertised
    Given the test topology exists
    When I apply config "b-nopolicy.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "10.71.1.0/24 [115/30]"
    And show command "show ip route" in namespace "a" should eventually contain "10.71.2.0/24 [115/30]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:71:2::/64 [115/30]"

  Scenario: A name no policy has denies every route
    Given the test topology exists
    When I apply config "b-undefined.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually not contain "10.71."
    And show command "show ipv6 route" in namespace "a" should eventually not contain "2001:db8:71:"

  Scenario: A source taken away and configured again is redistributed again
    Given the test topology exists
    When I apply config "b-nopolicy.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "10.71.1.0/24 [115/30]"
    When I apply config "b-noredist.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually not contain "10.71."
    And show command "show ipv6 route" in namespace "a" should eventually not contain "2001:db8:71:"
    When I apply config "b-nopolicy.yaml" to namespace "b"
    Then show command "show ip route" in namespace "a" should eventually contain "10.71.1.0/24 [115/30]"
    And show command "show ipv6 route" in namespace "a" should eventually contain "2001:db8:71:1::/64 [115/30]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I delete namespace "a"
    And I delete namespace "b"
    Then the test environment should be clean

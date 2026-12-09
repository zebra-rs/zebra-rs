@serial
@bgp_redistribute_policy
Feature: BGP redistribute policy and metric

  `afi-safi <af> redistribute <source> policy <name>` names the policy a
  redistributed route is run through before BGP originates it: a route
  the policy denies is not originated, a route it permits is originated
  with what its set clauses made of it. `metric <n>` is the MED of the
  routes of the row, in place of the RIB's cost. The policy name used to
  be stored and never read: every route went out.

  A name that does not resolve keeps every route of the row out, as a
  neighbor's policy does. A change of the policy, of its binding or of the
  metric runs the routes of the row again.

  z1 redistributes four static routes, two of each family, into IPv4 and
  IPv6 unicast through REDIST, metric 20. REDIST denies the routes of the
  prefix-set KEEP-OUT (10.50.1.0/24 and 2001:db8:50:1::/64) and sets MED
  55 on the others. z1 runs 4 shards: its IPv4 routes are originated in
  the worker pool. z2 shows what z1 sends it.

  Test Topology:
  ```
  z1 (AS65001, 4 shards) ──── z2 (AS65002)
   192.168.0.1/24              192.168.0.2/24
   2001:db8:60::1/64           2001:db8:60::2/64
  ```
  Both on bridge br0; one session per family.

  Configuration files:
  - z1.yaml: the static routes, KEEP-OUT, REDIST bound to both rows,
    metric 20.
  - z1-permit.yaml: REDIST without its deny entry.
  - z1-no-policy.yaml: neither row bound to a policy.
  - z1-metric.yaml: z1-no-policy.yaml with metric 30.
  - z1-undefined.yaml: both rows bound to UNDEFINED, which no policy is.
  - z2.yaml: AS 65002.

  Scenario: Setup topology and establish the sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I add address "2001:db8:60::1/64" to interface "vz1ns" in namespace "z1"
    And I add address "2001:db8:60::2/64" to interface "vz2ns" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "2001:db8:60::2" should eventually be "Established"

  Scenario: The policy keeps out what it denies and sets the MED of what it permits
    Given the test topology exists
    Then BGP route in "z2" should eventually have "10.50.2.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:50:2::/64"
    And show command "show bgp ipv4 10.50.2.0/24" in namespace "z2" should contain "metric 55"
    And show command "show bgp ipv6 2001:db8:50:2::/64" in namespace "z2" should contain "metric 55"
    And BGP route in "z2" does not have "10.50.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:50:1::/64"
    # z1 does not originate them at all.
    And show command "show bgp" in namespace "z1" should contain "10.50.2.0/24"
    And show command "show bgp" in namespace "z1" should not contain "10.50.1.0/24"
    And show command "show bgp ipv6" in namespace "z1" should not contain "2001:db8:50:1::/64"

  Scenario: A changed policy runs the redistributed routes again
    Given the test topology exists
    When I apply config "z1-permit.yaml" to namespace "z1"
    Then BGP route in "z2" should eventually have "10.50.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:50:1::/64"
    And show command "show bgp ipv4 10.50.1.0/24" in namespace "z2" should contain "metric 55"
    And show command "show bgp ipv6 2001:db8:50:1::/64" in namespace "z2" should contain "metric 55"

  Scenario: Without a policy every route goes out with the metric as its MED
    Given the test topology exists
    When I apply config "z1-no-policy.yaml" to namespace "z1"
    Then show command "show bgp ipv4 10.50.2.0/24" in namespace "z2" should eventually contain "metric 20"
    And show command "show bgp ipv6 2001:db8:50:2::/64" in namespace "z2" should eventually contain "metric 20"
    And show command "show bgp ipv4 10.50.1.0/24" in namespace "z2" should eventually contain "metric 20"
    And show command "show bgp ipv6 2001:db8:50:1::/64" in namespace "z2" should eventually contain "metric 20"

  Scenario: A changed metric runs the redistributed routes again
    Given the test topology exists
    When I apply config "z1-metric.yaml" to namespace "z1"
    Then show command "show bgp ipv4 10.50.1.0/24" in namespace "z2" should eventually contain "metric 30"
    And show command "show bgp ipv4 10.50.2.0/24" in namespace "z2" should eventually contain "metric 30"
    And show command "show bgp ipv6 2001:db8:50:1::/64" in namespace "z2" should eventually contain "metric 30"
    And show command "show bgp ipv6 2001:db8:50:2::/64" in namespace "z2" should eventually contain "metric 30"

  Scenario: A policy that is not defined keeps every route out
    Given the test topology exists
    When I apply config "z1-undefined.yaml" to namespace "z1"
    Then BGP route in "z2" should eventually not have "10.50.2.0/24"
    And BGP route in "z2" should eventually not have "10.50.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:50:2::/64"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:50:1::/64"
    And show command "show bgp" in namespace "z1" should not contain "10.50.2.0/24"

  Scenario: Binding the defined policy again brings back what it permits
    Given the test topology exists
    When I apply config "z1.yaml" to namespace "z1"
    Then BGP route in "z2" should eventually have "10.50.2.0/24"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:50:2::/64"
    And show command "show bgp ipv4 10.50.2.0/24" in namespace "z2" should contain "metric 55"
    And BGP route in "z2" does not have "10.50.1.0/24"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:50:1::/64"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

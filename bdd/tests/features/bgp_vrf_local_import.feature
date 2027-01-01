@serial
@bgp_vrf_local_import
Feature: Explicit local imports follow the selected route of each source VRF

  Scenario: Subscribe after the source has originated both families
    Given a clean test environment
    When I create namespace "pe1"
    And I start zebra-rs in namespace "pe1"
    And I apply config "pe1.yaml" to namespace "pe1"
    Then show command "show bgp vrf red" in namespace "pe1" should eventually contain "10.1.0.0/24"
    When I apply command "set router bgp vrf blue afi-safi ipv4 import-vrf red" in namespace "pe1"
    Then show command "show bgp vrf blue" in namespace "pe1" should eventually contain "Local import from red"
    And show command "show bgp vrf blue ipv6" in namespace "pe1" should not contain "2001:db8:1::/64"
    When I apply command "set router bgp vrf blue afi-safi ipv6 import-vrf red" in namespace "pe1"
    Then show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually contain "2001:db8:1::/64"
    And show command "show bgp vrf blue ipv6" as JSON in namespace "pe1" should eventually contain '"source_vrf": "red"'
    And show command "show bgp vrf blue ipv6" as JSON in namespace "pe1" should eventually contain '"forwarding_ready": false'

  Scenario: Policy edits replay the original path
    Given the test topology exists
    When I apply command "set router bgp vrf blue afi-safi ipv4 policy import allow-red" in namespace "pe1"
    Then show command "show bgp vrf blue" in namespace "pe1" should eventually not contain "10.1.0.0/24"
    When I apply command "set policy allow-red entry 10 action deny" in namespace "pe1"
    And I apply command "set policy allow-red entry 10 match source-vrf red" in namespace "pe1"
    And I apply command "set policy allow-red entry 10 action permit" in namespace "pe1"
    Then show command "show bgp vrf blue" in namespace "pe1" should eventually contain "10.1.0.0/24"
    When I apply command "delete router bgp vrf blue afi-safi ipv4 policy import" in namespace "pe1"
    Then show command "show bgp vrf blue" in namespace "pe1" should eventually contain "forwarding pending"

  Scenario: Reciprocal and chained bindings cannot pass a local path on
    Given the test topology exists
    When I apply command "set router bgp vrf red afi-safi ipv4 import-vrf blue" in namespace "pe1"
    And I apply command "set router bgp vrf green afi-safi ipv4 import-vrf blue" in namespace "pe1"
    And I apply command "set router bgp vrf red afi-safi ipv4 import-vrf green" in namespace "pe1"
    Then show command "show bgp vrf green" in namespace "pe1" should not contain "10.1.0.0/24"
    And show command "show bgp vrf red" in namespace "pe1" should not contain "Local import from blue"

  Scenario: Two sources withdraw independently
    Given the test topology exists
    When I apply command "set router bgp vrf blue afi-safi ipv4 import-vrf green" in namespace "pe1"
    And I apply command "set router bgp vrf green afi-safi ipv4 network 10.1.0.0/24" in namespace "pe1"
    Then show command "show bgp vrf blue" in namespace "pe1" should eventually contain "Local import from green"
    And show command "show bgp vrf blue" in namespace "pe1" should contain "Local import from red"
    When I apply command "delete router bgp vrf green afi-safi ipv4 network 10.1.0.0/24" in namespace "pe1"
    Then show command "show bgp vrf blue" in namespace "pe1" should eventually not contain "Local import from green"
    And show command "show bgp vrf blue" in namespace "pe1" should contain "Local import from red"
    When I apply command "delete router bgp vrf blue afi-safi ipv4 import-vrf red" in namespace "pe1"
    Then show command "show bgp vrf blue" in namespace "pe1" should eventually not contain "10.1.0.0/24"
    And show command "show bgp vrf blue ipv6" in namespace "pe1" should contain "2001:db8:1::/64"

  Scenario: A second subscriber receives the snapshot and both follow source recreation
    Given the test topology exists
    When I apply command "set router bgp vrf green afi-safi ipv6 import-vrf red" in namespace "pe1"
    Then show command "show bgp vrf green ipv6" in namespace "pe1" should eventually contain "2001:db8:1::/64"
    When I apply command "delete router bgp vrf red" in namespace "pe1"
    Then show command "show bgp vrf green ipv6" in namespace "pe1" should eventually not contain "2001:db8:1::/64"
    And show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually not contain "2001:db8:1::/64"
    When I apply command "set router bgp vrf red rd 65000:1" in namespace "pe1"
    And I apply command "set router bgp vrf red afi-safi ipv6 network 2001:db8:2::/64" in namespace "pe1"
    Then show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually contain "2001:db8:2::/64"
    And show command "show bgp vrf green ipv6" in namespace "pe1" should eventually contain "2001:db8:2::/64"
    And show command "show bgp vrf blue ipv6" in namespace "pe1" should not contain "2001:db8:1::/64"

  Scenario: Bindings follow the kernel lifetime of both endpoints
    Given the test topology exists
    When I apply command "delete vrf red" in namespace "pe1"
    Then show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually not contain "2001:db8:2::/64"
    When I apply command "set vrf red" in namespace "pe1"
    Then show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually contain "2001:db8:2::/64"
    When I apply command "delete vrf blue" in namespace "pe1"
    Then show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually not contain "2001:db8:2::/64"
    When I apply command "set vrf blue" in namespace "pe1"
    Then show command "show bgp vrf blue ipv6" in namespace "pe1" should eventually contain "2001:db8:2::/64"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "pe1"
    And I delete namespace "pe1"
    Then the test environment should be clean

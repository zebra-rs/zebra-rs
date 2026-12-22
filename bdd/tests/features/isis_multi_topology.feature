@isis_multi_topology
@isis
Feature: IS-IS multi-topology (RFC 5120)
  As a network operator
  I want two zebra-rs instances to participate in IS-IS multi-topology
  routing for IPv6 unicast (MT 2), exchanging TLV 229 / 222 / 237 in
  their LSPs and installing IPv6 reachability through the per-MT SPF
  result, so dual-stack networks can run independent IPv4 and IPv6
  topologies.

  Test Topology (same shape as isis_ipv6 but both sides emit MT TLVs):
  ```
  ┌────────────────────────────────────────┐
  │                  br0                   │
  └────────────┬───────────────┬───────────┘
               │               │
       2001:db8:1::1/64   2001:db8:1::2/64
            (vz1ns)             (vz2ns)
          ┌────┴────┐     ┌────┴────┐
          │   z1    │     │   z2    │
          │ +MT 2   │     │ +MT 2   │
          └─────────┘     └─────────┘
   lo: 2001:db8:0:ffff::1   lo: 2001:db8:0:ffff::2
              /128                  /128
  ```

  Both configs add `multi-topology ipv6-unicast;` under `router/isis/`
  so the LSPs carry TLV 229 (capability), TLV 222 (MT IS Reach), and
  TLV 237 (MT IPv6 Reach).

  Both vzXns interfaces set a base `metric 55` and a per-MT override
  `multi-topology ipv6-unicast metric 77`. Because IPv6 rides MT 2, the
  connected prefix 2001:db8:1::/64 must be advertised in TLV 237 with the
  per-MT metric 77 — not the base 55 and not a fixed 10. The loopback
  leaves both unset, so it falls all the way back to the default 10: a
  built-in check of the per-MT → base → default fallback chain.

  Scenario: Setup IS-IS L2 with MT 2 over a shared bridge and confirm the link is up
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with loopback and veth interface on the bridge "br0"
    And I create namespace "z2" with loopback and veth interface on the bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1-1.yaml" to namespace "z1"
    And I apply config "z2-1.yaml" to namespace "z2"
    And I wait 20 seconds
    Then ping from "z1" to "2001:db8:1::2" should succeed
    And ping from "z2" to "2001:db8:1::1" should succeed

  Scenario: MT 2 SPF installs reciprocal IPv6 routes to peer loopbacks
    Given the test topology exists
    Then ping from "z1" to "2001:db8:0:ffff::2" should succeed
    And ping from "z2" to "2001:db8:0:ffff::1" should succeed

  Scenario: LSPs carry the multi-topology TLVs
    Given the test topology exists
    Then show command "show isis database detail" in namespace "z1" should contain "MT Router Info: ipv6-unicast"
    And show command "show isis database detail" in namespace "z1" should contain "MT IPv6 Reachability:"
    And show command "show isis database detail" in namespace "z2" should contain "MT Router Info: ipv6-unicast"
    And show command "show isis database detail" in namespace "z2" should contain "MT IPv6 Reachability:"

  Scenario: MT IPv6 Reachability carries the per-MT interface metric
    Given the test topology exists
    Then show command "show isis database detail" in namespace "z1" should contain "MT IPv6 Reachability: 2001:db8:1::/64 (Metric: 77)"
    And show command "show isis database detail" in namespace "z2" should contain "MT IPv6 Reachability: 2001:db8:1::/64 (Metric: 77)"

  Scenario: MT metric falls back to the default for an interface without an override
    Given the test topology exists
    Then show command "show isis database detail" in namespace "z1" should contain "MT IPv6 Reachability: 2001:db8:0:ffff::1/128 (Metric: 10)"

  Scenario: A changed per-MT metric is advertised at once
    Given the test topology exists
    When I apply command "set router isis interface vz1ns multi-topology ipv6-unicast metric 88" in namespace "z1"
    Then show command "show isis database detail" in namespace "z2" should eventually contain "MT IPv6 Reachability: 2001:db8:1::/64 (Metric: 88)"

  Scenario: Multi-topology turned off and on again on running routers is advertised at once
    Given the test topology exists
    When I apply command "delete router isis multi-topology" in namespace "z1"
    And I apply command "delete router isis multi-topology" in namespace "z2"
    Then show command "show isis database detail" in namespace "z1" should eventually not contain "MT Router Info"
    And show command "show isis database detail" in namespace "z2" should eventually not contain "MT Router Info"
    And ping from "z1" to "2001:db8:0:ffff::2" should eventually succeed
    And ping from "z2" to "2001:db8:0:ffff::1" should eventually succeed
    When I apply command "set router isis multi-topology ipv6-unicast" in namespace "z1"
    And I apply command "set router isis multi-topology ipv6-unicast" in namespace "z2"
    Then show command "show isis database detail" in namespace "z1" should eventually contain "MT IPv6 Reachability: 2001:db8:0:ffff::2/128"
    And show command "show isis database detail" in namespace "z2" should eventually contain "MT IPv6 Reachability: 2001:db8:0:ffff::1/128"
    And ping from "z1" to "2001:db8:0:ffff::2" should eventually succeed
    And ping from "z2" to "2001:db8:0:ffff::1" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete bridge "br0"
    Then the test environment should be clean

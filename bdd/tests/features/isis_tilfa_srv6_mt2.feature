@isis_tilfa_srv6_mt2
@isis
Feature: IS-IS TI-LFA over SRv6 in the IPv6 multi-topology (MT 2)
  As a network operator
  I want routers that carry IPv6 in MT 2 to advertise their SRv6 locators
  in that topology and to build TI-LFA repairs from the End.X SIDs of it,
  so that an IPv6 prefix keeps its SRv6 backup path (RFC 9352 section 8:
  an End.X SID counts only inside a locator of its own topology).

  Test Topology (loopback 2001:db8::X, locator fcbb:bbbb:X::/48):
  ```
        s (1) ----- 1 ----- d (4)
          |                   |
          1                   1
          |                   |
        a (2) --- 1000 ---- b (3)
  ```

  The 1000 is the MT 2 metric of a-b; its base metric is 1. So in MT 2 s
  reaches b through d, and the repair for the loss of d has to cross a-b
  on a's End.X SID.

  Scenario: Build the topology and confirm IPv6 reachability in MT 2
    Given a clean test environment
    When I create namespace "s"
    And I create namespace "a"
    And I create namespace "b"
    And I create namespace "d"
    And I connect namespace "s" interface "s-d" to namespace "d" interface "d-s"
    And I connect namespace "s" interface "s-a" to namespace "a" interface "a-s"
    And I connect namespace "a" interface "a-b" to namespace "b" interface "b-a"
    And I connect namespace "b" interface "b-d" to namespace "d" interface "d-b"
    And I start zebra-rs in namespace "s"
    And I start zebra-rs in namespace "a"
    And I start zebra-rs in namespace "b"
    And I start zebra-rs in namespace "d"
    And I apply config "s.yaml" to namespace "s"
    And I apply config "a.yaml" to namespace "a"
    And I apply config "b.yaml" to namespace "b"
    And I apply config "d.yaml" to namespace "d"
    Then ping from "s" to "2001:db8::4" should eventually succeed
    And ping from "s" to "2001:db8::3" should eventually succeed
    And ping from "a" to "2001:db8::4" should eventually succeed

  Scenario: The locators are advertised in both topologies
    Given the test topology exists
    Then show command "show isis database detail" in namespace "s" should eventually contain "SRv6 Locator: fcbb:bbbb:2::/48 (Metric: 0) Algo: SPF(0) MTID: 2"
    And show command "show isis database detail" in namespace "s" should eventually contain "MT IPv6 Reachability: fcbb:bbbb:2::/48 (Metric: 0)"

  Scenario: The MT 2 repair is an SRv6 SID list through a's End.X SID
    Given the test topology exists
    Then show command "show isis route detail" in namespace "s" should eventually contain "Backup path: TI-LFA"
    And show command "show isis route detail" in namespace "s" should eventually contain "fcbb:bbbb:2:e00"
    And show command "show isis route detail" in namespace "s" should eventually contain "Encap: H.Insert"

  Scenario: The repair forwards
    Given the test topology exists
    # `backup-as-primary` puts the traffic on the repair while every link
    # is up.
    When I apply command "set router isis fast-reroute backup-as-primary" in namespace "s"
    And I run "clear isis spf" in namespace "s"
    Then kernel route "2001:db8::3" in namespace "s" should eventually contain "mode inline"
    And kernel route "2001:db8::3" in namespace "s" should eventually contain "dev s-a"
    And ping from "s" to "2001:db8::3" should eventually succeed

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "s"
    And I stop zebra-rs in namespace "a"
    And I stop zebra-rs in namespace "b"
    And I stop zebra-rs in namespace "d"
    And I delete namespace "s"
    And I delete namespace "a"
    And I delete namespace "b"
    And I delete namespace "d"
    Then the test environment should be clean

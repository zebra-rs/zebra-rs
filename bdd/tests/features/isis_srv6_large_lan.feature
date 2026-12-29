@serial
@isis_srv6_large_lan
@isis
Feature: IS-IS SRv6 on a LAN with more routers than one IS Reach entry has room for
  Every router of a broadcast LAN advertises an SRv6 LAN End.X SID for each
  of the others under its one IS Reach entry for the LAN. The SIDs of seven
  neighbours are more than the 255 octets of a TLV. RFC 9352 section 8.2:
  "multiple TLVs for the same DIS neighbor may be required in order to
  advertise all the SRv6 SIDs associated with that neighbor."

  The entry was cut off instead, and the routers that received it read no
  link from its sender to the LAN: no router had a route to another one,
  for IPv4 or IPv6.

  Eight L2 routers (a1 to a8) share one broadcast LAN (br0), each with a
  loopback 10.0.0.X/32 and 2001:db8::X/128 and a locator fcbb:bbbb:X::/48.

  Scenario: Every router of the LAN reaches every other one
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "a1" with IP "192.168.100.1/24" on bridge "br0"
    And I create namespace "a2" with IP "192.168.100.2/24" on bridge "br0"
    And I create namespace "a3" with IP "192.168.100.3/24" on bridge "br0"
    And I create namespace "a4" with IP "192.168.100.4/24" on bridge "br0"
    And I create namespace "a5" with IP "192.168.100.5/24" on bridge "br0"
    And I create namespace "a6" with IP "192.168.100.6/24" on bridge "br0"
    And I create namespace "a7" with IP "192.168.100.7/24" on bridge "br0"
    And I create namespace "a8" with IP "192.168.100.8/24" on bridge "br0"
    And I start zebra-rs in namespace "a1"
    And I start zebra-rs in namespace "a2"
    And I start zebra-rs in namespace "a3"
    And I start zebra-rs in namespace "a4"
    And I start zebra-rs in namespace "a5"
    And I start zebra-rs in namespace "a6"
    And I start zebra-rs in namespace "a7"
    And I start zebra-rs in namespace "a8"
    And I apply config "a1.yaml" to namespace "a1"
    And I apply config "a2.yaml" to namespace "a2"
    And I apply config "a3.yaml" to namespace "a3"
    And I apply config "a4.yaml" to namespace "a4"
    And I apply config "a5.yaml" to namespace "a5"
    And I apply config "a6.yaml" to namespace "a6"
    And I apply config "a7.yaml" to namespace "a7"
    And I apply config "a8.yaml" to namespace "a8"
    Then ping from "a1" to "10.0.0.2" should eventually succeed
    And ping from "a1" to "2001:db8::2" should eventually succeed
    And ping from "a2" to "10.0.0.3" should eventually succeed
    And ping from "a2" to "2001:db8::3" should eventually succeed
    And ping from "a3" to "10.0.0.4" should eventually succeed
    And ping from "a3" to "2001:db8::4" should eventually succeed
    And ping from "a4" to "10.0.0.5" should eventually succeed
    And ping from "a4" to "2001:db8::5" should eventually succeed
    And ping from "a5" to "10.0.0.6" should eventually succeed
    And ping from "a5" to "2001:db8::6" should eventually succeed
    And ping from "a6" to "10.0.0.7" should eventually succeed
    And ping from "a6" to "2001:db8::7" should eventually succeed
    And ping from "a7" to "10.0.0.8" should eventually succeed
    And ping from "a7" to "2001:db8::8" should eventually succeed
    And ping from "a8" to "10.0.0.1" should eventually succeed
    And ping from "a8" to "2001:db8::1" should eventually succeed

  Scenario: Every LAN End.X SID of a router is received
    Given the test topology exists
    # What a1 holds of a8: an End.X SID for each of its seven neighbours.
    Then show command "show isis database detail" in namespace "a1" should eventually contain "Lan End.X SID: fcbb:bbbb:8:e000::"
    And show command "show isis database detail" in namespace "a1" should eventually contain "Lan End.X SID: fcbb:bbbb:8:e001::"
    And show command "show isis database detail" in namespace "a1" should eventually contain "Lan End.X SID: fcbb:bbbb:8:e002::"
    And show command "show isis database detail" in namespace "a1" should eventually contain "Lan End.X SID: fcbb:bbbb:8:e003::"
    And show command "show isis database detail" in namespace "a1" should eventually contain "Lan End.X SID: fcbb:bbbb:8:e004::"
    And show command "show isis database detail" in namespace "a1" should eventually contain "Lan End.X SID: fcbb:bbbb:8:e005::"
    And show command "show isis database detail" in namespace "a1" should eventually contain "Lan End.X SID: fcbb:bbbb:8:e006::"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "a1"
    And I stop zebra-rs in namespace "a2"
    And I stop zebra-rs in namespace "a3"
    And I stop zebra-rs in namespace "a4"
    And I stop zebra-rs in namespace "a5"
    And I stop zebra-rs in namespace "a6"
    And I stop zebra-rs in namespace "a7"
    And I stop zebra-rs in namespace "a8"
    And I delete namespace "a1"
    And I delete namespace "a2"
    And I delete namespace "a3"
    And I delete namespace "a4"
    And I delete namespace "a5"
    And I delete namespace "a6"
    And I delete namespace "a7"
    And I delete namespace "a8"
    And I delete bridge "br0"
    Then the test environment should be clean

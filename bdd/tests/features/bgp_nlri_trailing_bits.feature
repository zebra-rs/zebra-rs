@serial
@bgp_nlri_trailing_bits
Feature: BGP prefixes sent with non-zero trailing bits
  As a network operator
  I want a prefix to be the same prefix however a neighbor pads it
  So that a route sent with trailing bits set is installed under its own
  prefix, and a withdraw removes it whatever padding either was sent with.

  A prefix goes on the wire as its length in bits and then as many whole
  octets as hold that many bits. A /25 is four octets, and seven bits of
  the last one come after the prefix. RFC 4271 section 4.3 says of them,
  for the Withdrawn Routes field and for the NLRI: "the value of trailing
  bits is irrelevant". RFC 4760 section 5 says the same of the
  multiprotocol NLRI, which carries IPv6 here.

  Every router sends those bits as zero, so only a scripted speaker can
  show what happens when they are not. zebra-rs used to keep them in the
  table of what the neighbor sent (`show bgp neighbor ... received-routes`):
  a /25 sent as `0a 63 00 ff` was held there as 10.99.0.255/25, the same
  prefix sent with the bits clear was a second row beside it, and a
  withdraw padded another way left the row where it was. The parser
  clears the bits now.

  Test Topology:
  ```
  ┌──────────────────────────────────────────────────────────────────┐
  │                               br0                                │
  └──────┬─────────────────┬─────────────────┬─────────────────┬─────┘
    ┌────┴────┐       ┌────┴────┐       ┌────┴────┐       ┌────┴────┐
    │   h1    │       │   z1    │       │   z2    │       │   z3    │
    │ scripted│─eBGP─▶│ AS65030 │       │ AS65032 │       │ AS65033 │
    │ AS65031 │─eBGP──┼─────────┼──────▶│ 2 shards│       │         │
    │ .33.2   │       │ .33.1   │─eBGP──┼─────────┼──────▶│ .33.4   │
    └─────────┘       └─────────┘       │ .33.3   │       └─────────┘
                                        └─────────┘
  ```

  h1 runs tests/scripts/bgp_trailing_bits_send.py once toward z1 and once
  toward z2. Each announces 10.99.0.128/25 (traditional NLRI field) and
  2001:db8:99:8000::/49 (MP_REACH_NLRI) with every trailing bit set, and
  then acts on trigger files: .announce_padded, .announce_clean,
  .withdraw_padded (every other trailing bit set, so it matches neither
  announce byte for byte) and .withdraw_clean. The clean announce has
  the AS_PATH `65031 65031` and the padded one `65031`, so the path
  shows which of the two a router holds.

  z1 runs one shard and z2 two. A shard is chosen by a hash of the
  prefix's address: of two shards, 10.99.0.128 hashes to the first, and
  10.99.0.255 and 10.99.0.213 (the two paddings read as addresses) to
  the second. z3 shows what z1 sends on.

  Scenario: Setup topology and establish sessions
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.33.1/24" on bridge "br0"
    And I create namespace "h1" with IP "192.168.33.2/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.33.3/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.33.4/24" on bridge "br0"
    And I add address "2001:db8:33::1/64" to interface "vz1ns" in namespace "z1"
    And I add address "2001:db8:33::2/64" to interface "vh1ns" in namespace "h1"
    And I add address "2001:db8:33::3/64" to interface "vz2ns" in namespace "z2"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2" with 2 shards
    And I start zebra-rs in namespace "z3"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    Then BGP session in "z1" to "192.168.33.4" should eventually be "Established"
    When I spawn "timeout 600 python3 tests/scripts/bgp_trailing_bits_send.py 192.168.33.1 65031 192.168.33.2 192.168.33.2 10.99.0.128/25 2001:db8:33::2 2001:db8:99:8000::/49 /tmp/bgp_nlri_trailing_bits_z1" in namespace "h1"
    And I spawn "timeout 600 python3 tests/scripts/bgp_trailing_bits_send.py 192.168.33.3 65031 192.168.33.2 192.168.33.2 10.99.0.128/25 2001:db8:33::2 2001:db8:99:8000::/49 /tmp/bgp_nlri_trailing_bits_z2" in namespace "h1"
    Then BGP session in "z1" to "192.168.33.2" should eventually be "Established"
    And BGP session in "z2" to "192.168.33.2" should eventually be "Established"

  # Sent as 0a 63 00 ff and 20 01 0d b8 00 99 ff: the routes are
  # 10.99.0.128/25 and 2001:db8:99:8000::/49, in every table, in the
  # kernel and toward the next router.
  Scenario: A prefix sent with its trailing bits set is that prefix
    Given the test topology exists
    Then show command "show bgp" in namespace "z1" should eventually contain "10.99.0.128/25"
    And show command "show bgp" in namespace "z2" should eventually contain "10.99.0.128/25"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "2001:db8:99:8000::/49"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:99:8000::/49"
    And show command "show bgp" in namespace "z1" should not contain "10.99.0.255"
    And show command "show bgp" in namespace "z2" should not contain "10.99.0.255"
    And show command "show bgp ipv6" in namespace "z1" should not contain "2001:db8:99:ff00"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:99:ff00"
    And show command "show bgp neighbor 192.168.33.2 received-routes" in namespace "z1" should contain "10.99.0.128/25"
    And show command "show bgp neighbor 192.168.33.2 received-routes" in namespace "z1" should not contain "10.99.0.255"
    And show command "show bgp neighbor 192.168.33.2 received-routes" in namespace "z2" should contain "10.99.0.128/25"
    And kernel route "10.99.0.128/25" in namespace "z1" should eventually contain "192.168.33.2"
    And kernel route "10.99.0.128/25" in namespace "z2" should eventually contain "192.168.33.2"
    And kernel route "2001:db8:99:8000::/49" in namespace "z1" should eventually contain "2001:db8:33::2"
    And kernel route "2001:db8:99:8000::/49" in namespace "z2" should eventually contain "2001:db8:33::2"
    And show command "show bgp" in namespace "z3" should eventually contain "10.99.0.128/25"
    And show command "show bgp" in namespace "z3" should not contain "10.99.0.255"

  # The neighbor sends the same route again with the bits clear and a
  # longer AS_PATH. It replaces the route it sent before: there is one
  # route, and it has the new path.
  Scenario: The same prefix padded two ways is one route
    Given the test topology exists
    When I execute "touch /tmp/bgp_nlri_trailing_bits_z1.announce_clean" in namespace "h1"
    And I execute "touch /tmp/bgp_nlri_trailing_bits_z2.announce_clean" in namespace "h1"
    Then show command "show bgp" in namespace "z1" should eventually contain "65031 65031 i"
    And show command "show bgp" in namespace "z2" should eventually contain "65031 65031 i"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "65031 65031 i"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "65031 65031 i"
    And show command "show bgp" in namespace "z3" should eventually contain "65030 65031 65031 i"
    And show command "show bgp neighbor 192.168.33.2 received-routes" in namespace "z1" should contain "Total number of prefixes 1"
    And show command "show bgp neighbor 192.168.33.2 received-routes" in namespace "z2" should contain "Total number of prefixes 1"
    And show command "show bgp" in namespace "z1" should not contain "10.99.0.255"
    And show command "show bgp" in namespace "z2" should not contain "10.99.0.255"
    And show command "show bgp ipv6" in namespace "z1" should not contain "2001:db8:99:ff00"
    And show command "show bgp ipv6" in namespace "z2" should not contain "2001:db8:99:ff00"

  # Sent padded again, with the short path: it replaces the clean one.
  # Then withdrawn with the bits clear, which is how every router sends
  # a withdraw. The sessions stay up: nothing here is an error.
  Scenario: A withdraw with the bits clear removes the route sent with them set
    Given the test topology exists
    When I execute "touch /tmp/bgp_nlri_trailing_bits_z1.announce_padded" in namespace "h1"
    And I execute "touch /tmp/bgp_nlri_trailing_bits_z2.announce_padded" in namespace "h1"
    Then show command "show bgp" in namespace "z1" should eventually not contain "65031 65031 i"
    And show command "show bgp" in namespace "z2" should eventually not contain "65031 65031 i"
    And show command "show bgp ipv6" in namespace "z1" should eventually not contain "65031 65031 i"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "65031 65031 i"
    And show command "show bgp" in namespace "z1" should contain "10.99.0.128/25"
    And show command "show bgp" in namespace "z2" should contain "10.99.0.128/25"
    When I execute "touch /tmp/bgp_nlri_trailing_bits_z1.withdraw_clean" in namespace "h1"
    And I execute "touch /tmp/bgp_nlri_trailing_bits_z2.withdraw_clean" in namespace "h1"
    Then show command "show bgp" in namespace "z1" should eventually not contain "10.99.0."
    And show command "show bgp" in namespace "z2" should eventually not contain "10.99.0."
    And show command "show bgp ipv6" in namespace "z1" should eventually not contain "2001:db8:99:"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:99:"
    And show command "show bgp neighbor 192.168.33.2 received-routes" in namespace "z1" should eventually not contain "10.99.0."
    And show command "show bgp neighbor 192.168.33.2 received-routes" in namespace "z2" should eventually not contain "10.99.0."
    And kernel route "10.99.0.128/25" in namespace "z1" should eventually be gone
    And kernel route "10.99.0.128/25" in namespace "z2" should eventually be gone
    And kernel route "2001:db8:99:8000::/49" in namespace "z1" should eventually be gone
    And kernel route "2001:db8:99:8000::/49" in namespace "z2" should eventually be gone
    And show command "show bgp" in namespace "z3" should eventually not contain "10.99.0."
    And BGP session in "z1" to "192.168.33.2" should be "Established"
    And BGP session in "z2" to "192.168.33.2" should be "Established"

  # The other way round, and with a third padding on the withdraw.
  Scenario: A withdraw padded another way removes the route sent with the bits clear
    Given the test topology exists
    When I execute "touch /tmp/bgp_nlri_trailing_bits_z1.announce_clean" in namespace "h1"
    And I execute "touch /tmp/bgp_nlri_trailing_bits_z2.announce_clean" in namespace "h1"
    Then show command "show bgp" in namespace "z1" should eventually contain "10.99.0.128/25"
    And show command "show bgp" in namespace "z2" should eventually contain "10.99.0.128/25"
    And show command "show bgp ipv6" in namespace "z1" should eventually contain "2001:db8:99:8000::/49"
    And show command "show bgp ipv6" in namespace "z2" should eventually contain "2001:db8:99:8000::/49"
    And kernel route "10.99.0.128/25" in namespace "z2" should eventually contain "192.168.33.2"
    And show command "show bgp" in namespace "z3" should eventually contain "10.99.0.128/25"
    When I execute "touch /tmp/bgp_nlri_trailing_bits_z1.withdraw_padded" in namespace "h1"
    And I execute "touch /tmp/bgp_nlri_trailing_bits_z2.withdraw_padded" in namespace "h1"
    Then show command "show bgp" in namespace "z1" should eventually not contain "10.99.0."
    And show command "show bgp" in namespace "z2" should eventually not contain "10.99.0."
    And show command "show bgp ipv6" in namespace "z1" should eventually not contain "2001:db8:99:"
    And show command "show bgp ipv6" in namespace "z2" should eventually not contain "2001:db8:99:"
    And show command "show bgp neighbor 192.168.33.2 received-routes" in namespace "z2" should eventually not contain "10.99.0."
    And kernel route "10.99.0.128/25" in namespace "z1" should eventually be gone
    And kernel route "10.99.0.128/25" in namespace "z2" should eventually be gone
    And show command "show bgp" in namespace "z3" should eventually not contain "10.99.0."
    And BGP session in "z1" to "192.168.33.2" should be "Established"
    And BGP session in "z2" to "192.168.33.2" should be "Established"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/bgp_nlri_trailing_bits_z1.announce_padded /tmp/bgp_nlri_trailing_bits_z1.announce_clean /tmp/bgp_nlri_trailing_bits_z1.withdraw_padded /tmp/bgp_nlri_trailing_bits_z1.withdraw_clean /tmp/bgp_nlri_trailing_bits_z2.announce_padded /tmp/bgp_nlri_trailing_bits_z2.announce_clean /tmp/bgp_nlri_trailing_bits_z2.withdraw_padded /tmp/bgp_nlri_trailing_bits_z2.withdraw_clean" in namespace "h1"
    And I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

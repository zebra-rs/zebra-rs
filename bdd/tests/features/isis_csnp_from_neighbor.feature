@isis_csnp_from_neighbor
@isis
Feature: IS-IS takes a CSNP from a neighbor, and for its range
  A CSNP lists the LSPs its sender holds, for a range of LSP IDs. Its
  receiver sends every LSP it holds in that range that the CSNP does
  not list, so a CSNP that lists nothing asks for all of them.

  A CSNP is taken from a neighbor the circuit has an adjacency with,
  and it asks for what is in its range only. A router took one from any
  system once its circuit was up, and sent every LSP the CSNP did not
  list, whatever the range: anyone on the LAN could have the database
  sent, and a database that takes two CSNPs was sent whole at each of
  them, half of it for nothing.

    s1 ====== s2
        LAN

  s1 and s2 share a LAN and hold three LSPs: each router's and the
  LAN's. `isis_csnp_repeat.py` runs in s2's namespace, sends s1 CSNPs
  that list nothing, and counts the LSPs s1 sends:

  - in s2's name, for every LSP ID: the three LSPs, which is what the
    other counts are measured against;
  - in the name of 0000.0000.0099, a system s1 has no adjacency with:
    none, where it was three after the first CSNP and three more each
    second;
  - in s2's name, for the range that holds s1's own LSP and no other:
    that one, where it was three;
  - in s2's name, for a range no LSP is in: none, where it was three.

  s1 does not send the same LSP twice within a second, so each count
  runs for a second and a half and starts two seconds after the one
  before it.

  Config files: s1.yaml  s2.yaml

  Scenario: Two routers on a LAN
    Given a clean test environment
    When I create namespace "s1"
    And I create namespace "s2"
    And I connect namespace "s1" interface "s1-s2" to namespace "s2" interface "s2-s1"
    And I start zebra-rs in namespace "s1"
    And I start zebra-rs in namespace "s2"
    And I apply config "s1.yaml" to namespace "s1"
    And I apply config "s2.yaml" to namespace "s2"
    Then show command "show ip route" in namespace "s1" should eventually contain "10.0.98.2/32 [115/20]"
    And show command "show ip route" in namespace "s2" should eventually contain "10.0.98.1/32 [115/20]"

  Scenario: A CSNP from the neighbor that lists nothing brings the database
    Given the test topology exists
    # Nothing else is on its way when the count starts.
    When I wait 12 seconds
    And I execute "tests/scripts/isis_csnp_repeat.py s2-s1 0000.0000.0002 1 100 1500 3 3" in namespace "s2"
    Then show command "show ip route" in namespace "s1" should contain "10.0.98.2/32 [115/20]"

  Scenario: CSNPs from a system that is no neighbor bring nothing
    Given the test topology exists
    When I wait 2 seconds
    And I execute "tests/scripts/isis_csnp_repeat.py s2-s1 0000.0000.0099 5 100 2500 0 0" in namespace "s2"
    Then show command "show ip route" in namespace "s1" should contain "10.0.98.2/32 [115/20]"

  Scenario: A CSNP brings what is in its range
    Given the test topology exists
    When I wait 2 seconds
    # s1's own LSP is the one LSP in this range.
    And I execute "tests/scripts/isis_csnp_repeat.py s2-s1 0000.0000.0002 1 100 1500 1 1 0000.0000.0001.00-00 0000.0000.0001.00-00" in namespace "s2"
    And I wait 2 seconds
    # No LSP is in this one.
    And I execute "tests/scripts/isis_csnp_repeat.py s2-s1 0000.0000.0002 1 100 1500 0 0 ffff.ffff.ffff.00-00 ffff.ffff.ffff.ff-ff" in namespace "s2"
    # s1 and s2 go on as before.
    Then show command "show ip route" in namespace "s1" should contain "10.0.98.2/32 [115/20]"
    And show command "show ip route" in namespace "s2" should contain "10.0.98.1/32 [115/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "s1"
    And I stop zebra-rs in namespace "s2"
    And I delete namespace "s1"
    And I delete namespace "s2"
    Then the test environment should be clean

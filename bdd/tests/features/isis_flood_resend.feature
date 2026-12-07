@isis_flood_resend
@isis
Feature: IS-IS sends a neighbor that keeps asking one copy a second
  An LSP marked for a circuit is sent 33 ms later. A neighbor can have
  it marked again as soon as it has gone: a PSNP that asks for it does,
  and so does a CSNP that does not list it. A CSNP that lists nothing
  asks for the whole database.

  The same version of an LSP is not sent on the same circuit twice
  within a second: it keeps its mark and goes when the second is over.
  That is the bound there was while marked LSPs left a second later,
  and without it one short CSNP would bring the database thirty times a
  second.

    c1 ====== c2
        LAN

  c1 and c2 share a LAN and hold three LSPs, each router's and the
  LAN's. From c2's namespace and in c2's name, `isis_csnp_repeat.py`
  sends c1 twenty CSNPs that list nothing, one every 100 ms, and counts
  the LSPs c1 sends in three and a half seconds.

  Every one of the CSNPs marks c1's three LSPs. c1 sends them 33 ms
  after the first CSNP, again when a second has passed, and once more:
  nine LSPs, and twelve at the most. Sent at every CSNP they would be
  sixty. Fewer than three would mean c1 did not act on a CSNP at all.

  The routers are left alone for twelve seconds first, so that nothing
  else is on its way when the count starts.

  Config files: c1.yaml  c2.yaml

  Scenario: Two routers on a LAN
    Given a clean test environment
    When I create namespace "c1"
    And I create namespace "c2"
    And I connect namespace "c1" interface "c1-c2" to namespace "c2" interface "c2-c1"
    And I start zebra-rs in namespace "c1"
    And I start zebra-rs in namespace "c2"
    And I apply config "c1.yaml" to namespace "c1"
    And I apply config "c2.yaml" to namespace "c2"
    Then show command "show ip route" in namespace "c1" should eventually contain "10.0.97.2/32 [115/20]"
    And show command "show ip route" in namespace "c2" should eventually contain "10.0.97.1/32 [115/20]"

  Scenario: Twenty CSNPs that list nothing bring the database three times, not twenty
    Given the test topology exists
    When I wait 12 seconds
    And I execute "tests/scripts/isis_csnp_repeat.py c2-c1 0000.0000.0002 20 100 3500 3 12" in namespace "c2"
    # c1 goes on as before.
    Then show command "show ip route" in namespace "c1" should contain "10.0.97.2/32 [115/20]"
    And show command "show ip route" in namespace "c2" should contain "10.0.97.1/32 [115/20]"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "c1"
    And I stop zebra-rs in namespace "c2"
    And I delete namespace "c1"
    And I delete namespace "c2"
    Then the test environment should be clean

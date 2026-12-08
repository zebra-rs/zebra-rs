@isis_interface_disable
@isis
Feature: IS-IS leaves an interface it is taken off, and stays off one it was never on
  IS-IS runs on an interface from the moment an address family is
  enabled on it there (`router isis interface X ipv4 enabled true`) until
  the last one is deleted. From then on it has no business on the
  interface: no adjacency, no session asked for on an adjacency's
  behalf, no PDU sent.

  It left less than that. Deleting the leaf stopped the Hellos and
  nothing else:

  - the neighbours on the interface stayed Up until their hold timers
    ran out, thirty seconds by default, the LSP listing them and routes
    crossing the interface for as long;
  - when a hold timer ran out, the Hello it asks for was sent, and one
    every Hello interval after it, on the interface IS-IS had left;
  - the same Hellos started on any interface whose hardware address
    changed, one in no IS-IS configuration included — a bridge that
    takes a port changes its address — since nothing on the way to the
    wire asked whether IS-IS was enabled there.

           d2 -------------- d1 ============== d3
              p2p, metric 15    d1-d3: p2p, metric 25, BFD
              d1 asks 300 s     d1-x:  in no configuration

  d1 asks d2 to hold its adjacency for 300 s. When d1 has left the link
  and says nothing more on it, d2 goes on holding d1; a Hello from d1
  would say that d1 has no neighbour there, and d2 would fall back to
  Init. The link to d3 has BFD, which is how d3 learns at once what a
  hold timer tells it in thirty seconds. d1-x is a third interface of
  d1, to d3, that neither router configures.

  What d1 sends is read from a capture of the interface's egress, so
  that "nothing" is an empty capture and not the absence of a symptom.
  A capture runs for twelve seconds: four Hello intervals, and more
  than the ten seconds between two CSNPs. The steps that say an
  adjacency or a session is gone give it ten seconds, a third of the
  hold time it used to outlive the change by.

  A neighbour is looked for by its interface in `show isis neighbor`:
  "d1-d2" is in the table when d1 has a neighbour there. The links cost
  15 and 25, metrics nothing else has, so that an entry of the database
  at one of them is d1 listing that neighbour.

  Before any of that the address of d1-d2 is changed while its
  adjacency is up. The change asks for a Hello and for an election of
  the Designated IS, and a point-to-point link has none: an election
  that ran there found the one neighbour up, elected d1, and put a
  pseudonode where the adjacency was, so that d1 listed a LAN that d2
  did not. Ending an adjacency at once made the same election reachable
  from a change of configuration: a neighbour that goes and comes back
  on a LAN arms one, and it ran after the link had been made
  point-to-point.

  IS-IS is then put back on both interfaces: leaving one must leave
  nothing behind that keeps it from coming back. On the link with BFD
  d3 holds d1 down from the moment the session failed until it is up
  again, so the adjacency returns only if d1 asks for its session
  again. (Past d1's hold time, thirty seconds here, d3 has given the
  session up for want of a Hello and takes d1 back as a new neighbour;
  the scenario passes either way.)

  Deleting the whole interface entry deletes its leaves one by one,
  the Hello multiplier among them. While IS-IS is still on the
  interface each is applied by itself, so a Hello that asks for the
  default thirty seconds may go out before the leaf that takes IS-IS
  off is reached. The last scenario therefore says nothing about how
  long d2 goes on holding d1; it says that d1's adjacency is gone and
  that nothing is sent once the entry is.

  Requires tcpdump on the host.

  Config files: d1.yaml  d2.yaml  d3.yaml

  Scenario: Three routers, d1 in the middle
    Given a clean test environment
    When I create namespace "d1"
    And I create namespace "d2"
    And I create namespace "d3"
    And I connect namespace "d1" interface "d1-d2" to namespace "d2" interface "d2-d1"
    And I connect namespace "d1" interface "d1-d3" to namespace "d3" interface "d3-d1"
    And I connect namespace "d1" interface "d1-x" to namespace "d3" interface "d3-x"
    And I start zebra-rs in namespace "d1"
    And I start zebra-rs in namespace "d2"
    And I start zebra-rs in namespace "d3"
    And I apply config "d1.yaml" to namespace "d1"
    And I apply config "d2.yaml" to namespace "d2"
    And I apply config "d3.yaml" to namespace "d3"
    Then show command "show ip route" in namespace "d1" should eventually contain "10.0.94.2/32"
    And show command "show ip route" in namespace "d1" should eventually contain "10.0.94.3/32"
    And show command "show isis neighbor" in namespace "d1" should contain "d1-d2"
    And show command "show isis neighbor" in namespace "d1" should contain "d1-d3"
    And show command "show isis neighbor" in namespace "d3" should contain "d3-d1"
    And show command "show isis database detail" in namespace "d1" should contain "Neighbor ID: 0000.0000.0002.00, Metric: 15"
    And show command "show isis database detail" in namespace "d1" should contain "Neighbor ID: 0000.0000.0003.00, Metric: 25"
    And show command "show isis interface detail" in namespace "d2" should contain "Adjacency: Up 0000.0000.0001.00"
    And bfd session in namespace "d1" on interface "d1-d3" should be up
    And show command "show bfd peers" in namespace "d1" should contain "peer 192.168.94.6"

  Scenario: A change of address on a point-to-point link elects no Designated IS
    Given the test topology exists
    When I set mac "02:00:00:00:94:11" on interface "d1-d2" in namespace "d1"
    Then show command "show interface" in namespace "d1" should eventually contain "Hardware is Ethernet 02:00:00:00:94:11"
    When I wait 3 seconds
    Then show command "show isis database" in namespace "d1" should not contain "d1.01-00"
    And show command "show isis interface" in namespace "d1" should contain "Up 0000.0000.0002.00"
    And show command "show isis database detail" in namespace "d1" should contain "Neighbor ID: 0000.0000.0002.00, Metric: 15"
    And show command "show isis interface detail" in namespace "d2" should contain "Adjacency: Up 0000.0000.0001.00"

  Scenario: IS-IS is taken off an interface and its adjacency ends at once
    Given the test topology exists
    When I apply command "delete router isis interface d1-d2 ipv4 enabled" in namespace "d1"
    Then show command "show isis neighbor" in namespace "d1" should not contain "d1-d2" within 10 seconds
    And show command "show isis database detail" in namespace "d1" should not contain "Neighbor ID: 0000.0000.0002.00, Metric: 15" within 10 seconds
    And show command "show ip route" in namespace "d1" should not contain "10.0.94.2/32" within 10 seconds

  Scenario: Nothing is sent on the interface it left, and the far end goes on holding
    Given the test topology exists
    When I start capturing IS-IS frames sent on interface "d1-d2" in namespace "d1"
    And I set mac "02:00:00:00:94:12" on interface "d1-d2" in namespace "d1"
    And I wait 12 seconds
    Then show command "show interface" in namespace "d1" should contain "Hardware is Ethernet 02:00:00:00:94:12"
    And no IS-IS frame should have been sent on interface "d1-d2" in namespace "d1"
    And show command "show isis interface detail" in namespace "d2" should contain "Adjacency: Up 0000.0000.0001.00"

  Scenario: With BFD the session is released and the far end is told at once
    Given the test topology exists
    When I apply command "delete router isis interface d1-d3 ipv4 enabled" in namespace "d1"
    Then show command "show isis neighbor" in namespace "d1" should not contain "d1-d3" within 10 seconds
    And show command "show bfd peers" in namespace "d1" should not contain "peer 192.168.94.6" within 10 seconds
    And show command "show isis neighbor" in namespace "d3" should not contain "d3-d1" within 10 seconds

  Scenario: An interface in no IS-IS configuration sends nothing when its address changes
    Given the test topology exists
    When I start capturing IS-IS frames sent on interface "d1-x" in namespace "d1"
    And I set mac "02:00:00:00:94:1a" on interface "d1-x" in namespace "d1"
    And I wait 12 seconds
    Then show command "show interface" in namespace "d1" should contain "Hardware is Ethernet 02:00:00:00:94:1a"
    And no IS-IS frame should have been sent on interface "d1-x" in namespace "d1"

  Scenario: IS-IS is put back on both interfaces and the adjacencies return
    Given the test topology exists
    When I apply command "set router isis interface d1-d2 ipv4 enabled true" in namespace "d1"
    And I apply command "set router isis interface d1-d3 ipv4 enabled true" in namespace "d1"
    Then show command "show ip route" in namespace "d1" should eventually contain "10.0.94.2/32"
    And show command "show ip route" in namespace "d1" should eventually contain "10.0.94.3/32"
    And show command "show isis neighbor" in namespace "d1" should contain "d1-d2"
    And show command "show isis neighbor" in namespace "d1" should contain "d1-d3"
    And show command "show isis interface detail" in namespace "d3" should eventually contain "Adjacency: Up 0000.0000.0001.00"
    And bfd session in namespace "d1" on interface "d1-d3" should be up
    And show command "show bfd peers" in namespace "d1" should contain "peer 192.168.94.6"

  Scenario: The whole interface entry is deleted and nothing is left running
    Given the test topology exists
    When I apply command "delete router isis interface d1-d2" in namespace "d1"
    Then show command "show isis neighbor" in namespace "d1" should not contain "d1-d2" within 10 seconds
    And show command "show ip route" in namespace "d1" should not contain "10.0.94.2/32" within 10 seconds
    When I start capturing IS-IS frames sent on interface "d1-d2" in namespace "d1"
    And I wait 12 seconds
    Then no IS-IS frame should have been sent on interface "d1-d2" in namespace "d1"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "d1"
    And I stop zebra-rs in namespace "d2"
    And I stop zebra-rs in namespace "d3"
    And I delete namespace "d1"
    And I delete namespace "d2"
    And I delete namespace "d3"
    Then the test environment should be clean

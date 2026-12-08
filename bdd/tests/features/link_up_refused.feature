@link_up_refused
Feature: A link the kernel refuses to bring up
  zebra-rs brings up every link the kernel announces down. Some cannot
  come up, and the kernel says so each time it is asked:

  - `gretap0` and `erspan0`. The `ip_gre` module makes them in every
    network namespace once it is loaded, for a tunnel nobody has
    configured, with a hardware address of all zeros. The kernel opens
    no Ethernet device without a valid address: "Cannot assign requested
    address".
  - A device that has a reason of its own. A GRE tunnel to a multicast
    group is not opened while there is no route to the group, and the
    answer is the same error.

  Both were one line, at info and without the name of the device:
  `link_set_up error: Cannot assign requested address (os error 99)`.
  It was written twice at every start on a host with the module loaded,
  and told nobody which device it was about.

  The first is to be expected and is no longer logged (it is a debug
  line). The second is a warning that names the device.

  r1 has a GRE tap device `g1`, which loads the module where it is not
  loaded, and a GRE tunnel `gm` to the group 239.1.1.1, with no route.
  A dummy device made after the daemon has started is brought up after
  every device that was there at the start has been asked, so that the
  log is read when it has what it will have.

  Scenario: The devices of the ip_gre module are left down without a word, a tunnel with no route is named
    Given a clean test environment
    When I create namespace "r1"
    And I execute "ip link add g1 type gretap local 10.0.0.1 remote 10.0.0.2" in namespace "r1"
    And I execute "ip tunnel add gm mode gre remote 239.1.1.1 local 10.0.0.1 ttl 5" in namespace "r1"
    Then command "ip -o link show gretap0" in namespace "r1" should eventually contain "link/ether 00:00:00:00:00:00"
    And command "ip -o link show erspan0" in namespace "r1" should eventually contain "link/ether 00:00:00:00:00:00"
    When I start zebra-rs in namespace "r1"
    And I execute "ip link add d1 type dummy" in namespace "r1"
    # What can come up is brought up: the tap device, and the dummy made
    # after the start.
    Then command "ip -o link show d1" in namespace "r1" should eventually contain "LOWER_UP"
    And command "ip -o link show g1" in namespace "r1" should eventually contain "LOWER_UP"
    # What cannot is left as it was.
    And command "ip -o link show gretap0" in namespace "r1" should not contain "UP"
    And command "ip -o link show erspan0" in namespace "r1" should not contain "UP"
    And command "ip -o link show gm" in namespace "r1" should not contain "UP"
    # The tunnel with no route to its group is named.
    And daemon log in namespace "r1" should eventually contain "rib: failed to bring gm up: Cannot assign requested address"
    # The two devices with no address are not, under the old line or the new.
    And the zebra-rs log in namespace "r1" should not contain "link_set_up"
    And the zebra-rs log in namespace "r1" should not contain "gretap0"
    And the zebra-rs log in namespace "r1" should not contain "erspan0"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I delete namespace "r1"
    Then the test environment should be clean

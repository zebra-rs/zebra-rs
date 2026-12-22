@serial
@bgp_redistribute_kernel_restart
Feature: BGP redistribute kernel does not originate what an earlier run left

  zebra-rs leaves its BGP routes in the kernel when it stops. Without
  `--claim-main-bgp` the next run cannot tell them from another daemon's
  and reads them as kernel routes. `redistribute kernel` must not take
  them: z1 would announce z2's prefix as its own, and go on after z2 has
  withdrawn it.

  Test Topology:
  ```
  z2 (AS65002) ──── z1 (AS65001) ──── z3 (AS65003)
  10.61.1.0/24      redistribute      what z1 sends
                    kernel
  ```
  192.168.0.1 to .3 on bridge br0.

  Scenario: Setup, z3 learns the route of z2 through z1
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "z3" with IP "192.168.0.3/24" on bridge "br0"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I start zebra-rs in namespace "z3"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    And I apply config "z3.yaml" to namespace "z3"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"
    And BGP session in "z1" to "192.168.0.3" should eventually be "Established"
    And BGP route in "z3" should eventually have "10.61.1.0/24"
    And command "ip route show 10.61.1.0/24" in namespace "z1" should eventually contain "proto bgp"

  Scenario: Restarted without z2, z1 announces its kernel routes and not the one it left
    Given the test topology exists
    When I stop zebra-rs in namespace "z2"
    And I stop zebra-rs in namespace "z1"
    Then BGP route in "z3" should eventually not have "10.61.1.0/24"
    When I execute "ip route replace 10.61.1.0/24 via 192.168.0.2 proto bgp" in namespace "z1"
    And I execute "ip route add 10.61.2.0/24 via 192.168.0.254" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I apply config "z1.yaml" to namespace "z1"
    Then BGP session in "z1" to "192.168.0.3" should eventually be "Established"
    And BGP route in "z3" should eventually have "10.61.2.0/24"
    And show command "show ip route" in namespace "z1" should contain "K  *> 10.61.1.0/24"
    And BGP route in "z1" does not have "10.61.1.0/24"
    And BGP route in "z3" does not have "10.61.1.0/24"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z3"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "z3"
    And I delete bridge "br0"
    Then the test environment should be clean

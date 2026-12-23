@serial
@kernel_route_scope_link
Feature: A route out of an interface belongs to the program that added it

  An IPv4 route with a device and no gateway (`ip route add 10.244.0.12
  dev lxc0`, a container network's route to a container) was filed as
  connected, whoever added it, for its link scope. `redistribute kernel`
  did not take it, and `redistribute connected` did.

  Only the prefix route the kernel adds with an address is connected now.
  Every other one is `K`, or `D` under `proto dhcp`, as an IPv6 one always
  was. It still resolves the next hops on its link.

  Test Topology:
  ```
  h1 (eth0) ──── z1 (AS65001) ──────────────── z2 (AS65002)
            lxc0   vz1ns 192.168.0.1/24          192.168.0.2/24
  ```
  z1 and z2 are on bridge br0. z1's lxc0 has no address.

  Routes in z1 out of lxc0:

  | Route | Installed with |
  |-------|----------------|
  | 10.244.0.11 | `ip route add`, before zebra-rs starts |
  | 10.244.0.12 | `ip route add`, while it runs |
  | 10.244.0.13 | `ip route add ... proto dhcp` |
  | 10.61.1.0/24, 10.61.2.0/24 | zebra-rs, `router static`, through .12 and .13 |

  Configuration files:
  - z1.yaml: `redistribute kernel`, and the static routes.
  - z1-dhcp.yaml: `redistribute dhcp` in its place.
  - z1-connected.yaml: `redistribute connected` in its place.
  - z2.yaml: AS 65002.

  Scenario: Setup topology and establish the session
    Given a clean test environment
    When I create bridge "br0"
    And I create namespace "z1" with IP "192.168.0.1/24" on bridge "br0"
    And I create namespace "z2" with IP "192.168.0.2/24" on bridge "br0"
    And I create namespace "h1"
    And I connect namespace "z1" interface "lxc0" to namespace "h1" interface "eth0"
    And I execute "ip route add 10.244.0.11 dev lxc0" in namespace "z1"
    And I start zebra-rs in namespace "z1"
    And I start zebra-rs in namespace "z2"
    And I apply config "z1.yaml" to namespace "z1"
    And I apply config "z2.yaml" to namespace "z2"
    Then BGP session in "z1" to "192.168.0.2" should eventually be "Established"

  Scenario: The routes have the code of the program that added them
    Given the test topology exists
    When I execute "ip route add 10.244.0.13 dev lxc0 proto dhcp" in namespace "z1"
    And I execute "ip route add 10.244.0.12 dev lxc0" in namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually contain "K  *> 10.244.0.12/32 [0/0] via lxc0"
    And show command "show ip route" in namespace "z1" should contain "K  *> 10.244.0.11/32 [0/0] via lxc0"
    And show command "show ip route" in namespace "z1" should contain "D  *> 10.244.0.13/32 [0/0] via lxc0"
    And show command "show ip route" in namespace "z1" should contain "C  *> 192.168.0.0/24 is directly connected, vz1ns"

  Scenario: redistribute kernel takes the kernel routes and no other
    Given the test topology exists
    Then BGP route in "z2" should eventually have "10.244.0.11/32"
    And BGP route in "z2" should eventually have "10.244.0.12/32"
    # In z1's RIB since before 10.244.0.12.
    And BGP route in "z2" does not have "10.244.0.13/32"
    And BGP route in "z2" does not have "192.168.0.0/24"

  Scenario: They resolve the next hops on their link
    Given the test topology exists
    Then show command "show ip route" in namespace "z1" should eventually contain "S  *> 10.61.1.0/24 [1/0] via 10.244.0.12, lxc0"
    And show command "show ip route" in namespace "z1" should eventually contain "S  *> 10.61.2.0/24 [1/0] via 10.244.0.13, lxc0"
    And command "ip route show 10.61.1.0/24" in namespace "z1" should eventually contain "via 10.244.0.12 dev lxc0"
    And command "ip route show 10.61.2.0/24" in namespace "z1" should eventually contain "via 10.244.0.13 dev lxc0"

  Scenario: A second route to the subnet of an interface leaves it connected
    Given the test topology exists
    When I execute "ip route add 192.168.0.0/24 dev vz1ns metric 50" in namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually contain "192.168.0.0/24 [0/50] via vz1ns"
    When I execute "ip route del 192.168.0.0/24 dev vz1ns metric 50" in namespace "z1"
    Then show command "show ip route" in namespace "z1" should eventually not contain "192.168.0.0/24 [0/50]"
    And show command "show ip route" in namespace "z1" should contain "C  *> 192.168.0.0/24 is directly connected, vz1ns"

  Scenario: A route that is deleted is withdrawn, and resolves nothing
    Given the test topology exists
    When I execute "ip route del 10.244.0.12 dev lxc0" in namespace "z1"
    Then BGP route in "z2" should eventually not have "10.244.0.12/32"
    And BGP route in "z2" has "10.244.0.11/32"
    And show command "show ip route" in namespace "z1" should eventually not contain "S  *> 10.61.1.0/24"
    And show command "show ip route" in namespace "z1" should contain "S  *> 10.61.2.0/24"

  Scenario: redistribute dhcp takes the route under proto dhcp
    Given the test topology exists
    When I apply config "z1-dhcp.yaml" to namespace "z1"
    Then BGP route in "z2" should eventually have "10.244.0.13/32"
    And BGP route in "z2" should eventually not have "10.244.0.11/32"

  Scenario: redistribute connected takes the subnets of the interfaces alone
    Given the test topology exists
    When I apply config "z1-connected.yaml" to namespace "z1"
    Then BGP route in "z2" should eventually have "192.168.0.0/24"
    And BGP route in "z2" should eventually not have "10.244.0.13/32"
    And BGP route in "z2" does not have "10.244.0.11/32"

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "z1"
    And I stop zebra-rs in namespace "z2"
    And I delete namespace "z1"
    And I delete namespace "z2"
    And I delete namespace "h1"
    And I delete bridge "br0"
    Then the test environment should be clean

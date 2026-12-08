@isis_send_failure
@isis
Feature: A PDU that IS-IS fails to send is in the log
  IS-IS hands each PDU to the kernel as one frame, and the kernel can
  refuse it: the frame is longer than the interface's MTU, the queue of
  the interface takes no more, the address is not one the device takes.
  The PDU is lost. The result of the send was dropped, so nothing said
  so: a link no PDU left on looked like one whose neighbour did not
  answer, with the adjacency failing at the other end and no line of it
  at this one.

  A send that fails is now a warning, with the interface, the PDU, the
  length of the frame and the kernel's error, at most once in ten
  seconds for one interface, the line counting what it held back.

  Two refusals are not reported, since the state of the link is no
  news: the interface is down, and the interface is gone. IS-IS hears of
  either a moment after the kernel has it so.

  r1 and r2 are on one point-to-point link, with a hold time of 3
  seconds (Hello every second, multiplier 3). The refusal is made with a
  token bucket filter on r1's interface whose bucket is ten octets: it
  drops every frame at the door, and the kernel answers the sender with
  "No buffer space available".

  The log is read from the daemon's start in the same scenario, so the
  one scenario has the whole sequence, and a line of an earlier run does
  not count.

  ```
     10.0.1.1/24                             10.0.1.2/24
        (i1)                                   (i1)
    ┌────┴────┐                            ┌────┴────┐
    │   r1    │────────── P2P ─────────────│   r2    │
    └─────────┘                            └─────────┘
   lo 10.255.0.1/32                       lo 10.255.0.2/32
  ```

  Scenario: A frame the interface refuses is reported, a link that is down is not
    Given a clean test environment
    When I create namespace "r1"
    And I create namespace "r2"
    And I connect namespace "r1" interface "i1" to namespace "r2" interface "i1"
    And I start zebra-rs in namespace "r1"
    And I start zebra-rs in namespace "r2"
    And I apply config "r1.yaml" to namespace "r1"
    And I apply config "r2.yaml" to namespace "r2"
    Then isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    # A link that is down takes no frame either, and that is not news.
    When I make namespace "r1" interface "i1" down
    Then isis neighbor in namespace "r1" at level 2 on interface "i1" should not be up
    When I wait 4 seconds
    And I make namespace "r1" interface "i1" up
    Then isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up
    And the zebra-rs log in namespace "r1" should not contain "failed to send a PDU"
    # The queue of r1's interface refuses every frame.
    When I execute "tc qdisc add dev i1 root tbf rate 8kbit burst 10 latency 1ms" in namespace "r1"
    Then daemon log in namespace "r1" should eventually contain "isis: failed to send a PDU"
    And daemon log in namespace "r1" should eventually contain "No buffer space available"
    # r2 hears no Hello from r1, and its adjacency ends with the hold time.
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should not be up

  Scenario: The queue takes frames again, and the adjacency is back
    Given the test topology exists
    # Whatever the queue is by now: this also holds where the scenario
    # before stopped short of the filter.
    When I execute "tc qdisc replace dev i1 root noqueue" in namespace "r1"
    Then isis neighbor in namespace "r1" at level 2 on interface "i1" should be up
    And isis neighbor in namespace "r2" at level 2 on interface "i1" should be up

  Scenario: Teardown topology
    Given the test topology exists
    When I stop zebra-rs in namespace "r1"
    And I stop zebra-rs in namespace "r2"
    And I delete namespace "r1"
    And I delete namespace "r2"
    Then the test environment should be clean

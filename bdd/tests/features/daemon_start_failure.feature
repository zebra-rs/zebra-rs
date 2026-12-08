@daemon_start_failure
Feature: A daemon that does not start says why in its log
  `zebra-rs --daemon` goes to the background before it has done anything
  that can fail: the command that started it returns at the fork, with
  success. What fails after that — the pid file cannot be written, the
  YANG schemas are not found, the vty address is taken — ends the daemon
  with a message on its standard error, and standard error is /dev/null
  by then. The daemon was gone and nothing said why. The log file it was
  given had not a line of it: the log was not set up until after the pid
  file was written, and what failed later was not sent there.

  That is how one failure of this test suite went unexplained. A daemon
  was killed and started again twenty milliseconds later, the address of
  its vty socket still held by the one going down, and the step after
  the start could not connect. The log of the daemon that had not
  started was empty.

  The log is now the first thing set up after the fork, and a failure of
  the start is written to it, as an error, before the exit.

  f1 has a daemon. A second one is started in the same namespace, with
  the same log file and a pid file of its own, and finds the vty address
  in use. A third is given a pid file in a directory that does not
  exist, which is the failure that came before the log was set up. The
  first daemon answers throughout.

  The steps that read the log read what was written since the last
  start in the same scenario, so a line of an earlier scenario or an
  earlier run does not count.

  Scenario: A namespace with a daemon in it
    Given a clean test environment
    When I create namespace "f1"
    And I start zebra-rs in namespace "f1"
    Then show command "show version" in namespace "f1" should contain "zebra-rs"

  Scenario: A second daemon finds the vty address taken and says so
    Given the test topology exists
    When I spawn "zebra-rs --daemon --log-output=file --log-file=logs/daemon_start_failure_f1.log --pid-file=/tmp/daemon_start_failure_f1b.pid" in namespace "f1"
    Then daemon log in namespace "f1" should eventually contain "zebra-rs failed to start: abstract VTY socket '@zebra-rs/vty' is already in use."
    And the zebra-rs log in namespace "f1" should contain "ERROR"
    And show command "show version" in namespace "f1" should contain "zebra-rs"

  Scenario: A daemon that cannot write its pid file says so
    Given the test topology exists
    When I spawn "zebra-rs --daemon --log-output=file --log-file=logs/daemon_start_failure_f1.log --pid-file=/nonexistent/zebra-rs.pid" in namespace "f1"
    Then daemon log in namespace "f1" should eventually contain "zebra-rs failed to start: Failed to write PID to /nonexistent/zebra-rs.pid: No such file or directory"
    And show command "show version" in namespace "f1" should contain "zebra-rs"

  Scenario: Teardown topology
    Given the test topology exists
    When I execute "rm -f /tmp/daemon_start_failure_f1b.pid" in namespace "f1"
    And I stop zebra-rs in namespace "f1"
    And I delete namespace "f1"
    Then the test environment should be clean

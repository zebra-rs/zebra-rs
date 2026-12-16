#!/usr/bin/env python3
"""`monitor …` in the vty: printed as it comes, unpaged, until Ctrl-C.

The vty takes a command's whole output before it prints it (and pages
it), so a command that runs until Ctrl-C would never print. A line the
daemon answers `Monitor` is run again by vty.sh with `--monitor`, on
the terminal. This runs vty.sh under stock bash with `stub-vtyhelper`
first on PATH standing in for the daemon and the helper, and drives it
through a pty as an operator would: the events must show before Ctrl-C,
not paged, and Ctrl-C must give the prompt back with the shell alive.

Usage: vty/tests/monitor/run.py [-v]
"""

import fcntl
import os
import pty
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
VTY_SH = HERE.parents[1] / "additions" / "vty.sh"

VERBOSE = "-v" in sys.argv[1:]

_SHIM = None


def shim_dir():
    """A PATH entry exposing the stub under the name vty.sh calls."""
    global _SHIM
    if _SHIM is None:
        _SHIM = Path(tempfile.mkdtemp(prefix="vty-mon-shim-"))
        stub = HERE / "stub-vtyhelper"
        os.chmod(stub, 0o755)
        (_SHIM / "vtyhelper").symlink_to(stub)
    return _SHIM


class Session:
    """An interactive bash with vty.sh as its rcfile, on a pty."""

    def __init__(self):
        log = tempfile.NamedTemporaryFile(prefix="vty-mon-", suffix=".log", delete=False)
        log.close()
        self.log = log.name
        env = dict(os.environ)
        env["PATH"] = f"{shim_dir()}:{env['PATH']}"
        env["STUB_LOG"] = self.log
        # Paged output would be marked: the monitor's must not be.
        env["CLI_PAGER"] = "sed s/^/PAGED:/"
        env["TERM"] = "dumb"
        master, slave = pty.openpty()

        def preexec():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen(
            ["bash", "--rcfile", str(VTY_SH), "-i"],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=env,
            preexec_fn=preexec,
            close_fds=True,
        )
        os.close(slave)
        self.master = master
        self.out = bytearray()

    def send(self, data):
        os.write(self.master, data)

    def line(self, text):
        self.send(text.encode() + b"\n")

    def read(self, seconds):
        deadline = time.time() + seconds
        while time.time() < deadline:
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if ready:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    return
                if not data:
                    return
                self.out += data

    def wait_for(self, needle, seconds=5.0):
        """Read until `needle` shows, or `seconds` pass. True if it did."""
        deadline = time.time() + seconds
        while time.time() < deadline:
            if needle in self.text():
                return True
            self.read(0.1)
        return needle in self.text()

    def text(self):
        return self.out.decode("utf-8", "replace").replace("\r", "")

    def calls(self):
        return [c.strip() for c in Path(self.log).read_text().splitlines() if c.strip()]

    def close(self):
        self.line("exit")
        self.read(1.0)
        alive = self.proc.poll() is None
        if alive:
            os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
        self.proc.wait()
        os.close(self.master)
        os.unlink(self.log)
        if VERBOSE:
            print(f"--- output ---\n{self.text()}\n--- end ---")
        return not alive


FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print(f"ok   {name}")
    else:
        print(f"FAIL {name}{(': ' + detail) if detail else ''}")
        FAILURES.append(name)


def case_events_show_as_they_come_until_ctrl_c():
    s = Session()
    s.read(1.0)
    s.line("monitor log proto bgp")
    # Printed while the command still runs: nothing waits for its end.
    check("monitor: first event shows at once", s.wait_for("EVENT-1"), s.text())
    check("monitor: events keep coming", s.wait_for("EVENT-2", 3.0), s.text())
    check("monitor: not paged", "PAGED:EVENT" not in s.text(), s.text())
    s.send(b"\x03")
    check("monitor: Ctrl-C ends it cleanly", s.wait_for("MONITOR-ENDED"), s.text())
    s.read(0.5)
    s.line("echo alive-after-monitor")
    check("monitor: the shell is back", s.wait_for("alive-after-monitor\n", 3.0), s.text())
    s.line("show version")
    s.read(1.0)
    calls = s.calls()
    check("monitor: the line was asked of the daemon first",
          "-m exec monitor log proto bgp" in calls, str(calls))
    check("monitor: then run with --monitor on the same line",
          "--monitor -m exec monitor log proto bgp" in calls, str(calls))
    check("monitor: a show after it still reaches the daemon",
          any(c.endswith("-m exec show version") for c in calls), str(calls))
    check("monitor: exit still leaves", s.close())


def case_json_format_is_passed_on():
    s = Session()
    s.read(1.0)
    s.line("CLI_FORMAT=json")
    s.line("monitor log")
    s.wait_for("EVENT-1")
    s.send(b"\x03")
    s.wait_for("MONITOR-ENDED")
    s.read(0.5)
    calls = s.calls()
    check("monitor json: --monitor gets -j", "--monitor -j -m exec monitor log" in calls, str(calls))
    s.close()


def main():
    case_events_show_as_they_come_until_ctrl_c()
    case_json_format_is_passed_on()
    if FAILURES:
        print(f"\n{len(FAILURES)} failure(s)")
        sys.exit(1)
    print("\nall passed")


if __name__ == "__main__":
    main()

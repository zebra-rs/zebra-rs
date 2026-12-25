#!/usr/bin/env python3
"""Count how many PREFIXes the kernel has a route to from PROTO.

Usage: installed_count.py PROTO PREFIX...

Prints `installed <n> of <all>` and the route of each one that is there, for
a feature in which it is not said which of several routes stays, only how
many. The prefix has to be the route's own: one that a shorter route covers
does not count.
"""

import subprocess
import sys


def main() -> int:
    proto, prefixes = sys.argv[1], sys.argv[2:]
    found = []
    for prefix in prefixes:
        family = "-6" if ":" in prefix else "-4"
        out = subprocess.run(
            ["ip", "-o", family, "route", "show", "exact", prefix, "proto", proto],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        if out:
            found.append(out)
    print(f"installed {len(found)} of {len(prefixes)}")
    print("\n".join(found))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Shorten the grace period in an IS-IS graceful-restart checkpoint.

Usage: isis_checkpoint_grace.py CHECKPOINT SECONDS

`clear isis graceful-restart commit` always records 120 seconds, and the
restarted daemon gives its neighbours 1.5 times that to come back before it
sets the overload bit. A feature that tests the overload bit would wait
three minutes for it. Run this after the commit and before the restart.

The file is CBOR (`zebra-rs/src/isis/checkpoint.rs`). Only the value behind
the key is replaced, so nothing here depends on the rest of the layout.
"""

import sys
import time

KEY = b"grace_period_secs"
RECORDED = b"\x18\x78"  # CBOR unsigned 120


def main() -> int:
    path, seconds = sys.argv[1], int(sys.argv[2])
    if not 24 <= seconds <= 255:
        sys.exit("SECONDS must be 24..255, which CBOR holds in two bytes")
    for _ in range(50):
        try:
            with open(path, "rb") as f:
                data = f.read()
            break
        except FileNotFoundError:
            time.sleep(0.1)
    else:
        sys.exit(f"no checkpoint at {path}")
    if data.count(KEY + RECORDED) != 1:
        sys.exit(f"no grace period of 120 seconds in {path}")
    with open(path, "wb") as f:
        f.write(data.replace(KEY + RECORDED, KEY + bytes([0x18, seconds])))
    print(f"grace period in {path} is now {seconds}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())

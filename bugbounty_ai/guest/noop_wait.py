#!/usr/bin/env python3
"""Safe In-Guest Test Worker (Step 34B).

Single purpose: inert, long-running test worker for in-flight cancellation
and process reconciliation testing.

Safety invariants:
- Zero network access.
- Zero filesystem scanning.
- Zero shell or child process spawning.
- Hard duration ceiling (max 30 seconds).
- Explicit signal handling for SIGTERM and SIGINT.
- Bounded stdout output.
- No secret handling.
"""
from __future__ import annotations

import argparse
import signal
import sys
import time

MAX_DURATION_SECONDS = 30
DEFAULT_DURATION_SECONDS = 15


def _handle_signal(signum: int, _frame) -> None:
    signame = signal.Signals(signum).name
    sys.stdout.write(f"noop_wait: caught signal {signame}, exiting cleanly\n")
    sys.stdout.flush()
    sys.exit(0)


def main() -> int:
    parser = argparse.ArgumentParser(description="Nova safe test worker")
    parser.add_argument(
        "--duration",
        type=int,
        default=DEFAULT_DURATION_SECONDS,
        help=f"Duration in seconds (1-{MAX_DURATION_SECONDS})",
    )
    args = parser.parse_args()

    duration = max(1, min(args.duration, MAX_DURATION_SECONDS))

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    sys.stdout.write(f"noop_wait: started, duration={duration}s\n")
    sys.stdout.flush()

    # Sleep in 0.1s increments so signals are processed promptly
    end_time = time.monotonic() + duration
    while time.monotonic() < end_time:
        time.sleep(0.1)

    sys.stdout.write("noop_wait: completed naturally\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

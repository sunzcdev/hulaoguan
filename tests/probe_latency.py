#!/usr/bin/env python3
"""Latency re-probe (thin wrapper over the acceptance suite).

Starts the gateway on 18082, runs only the latency leg (stage-0 method:
serial, one session, warmup 10, timed 200, nearest-rank), stops the
gateway, and prints the numbers. Used to confirm tail-latency stability
across runs without re-running the whole suite.
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from acceptance import Suite  # noqa: E402
from stub_runner import Gateway, _health  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18082)
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--warmup", type=int, default=10)
    args = ap.parse_args()
    suite = Suite(args)
    gw = Gateway(port=args.port, log_path=os.path.join(HERE, "gateway-18082-probe.log"))
    gw.start()
    try:
        suite.check_latency()
    finally:
        leftovers = gw.stop()
        print(f"teardown leftovers: {leftovers if leftovers else 'none'}")
        print(f"port closed: {_health(args.port) is None}")
    print("probe failures:", suite.failures if suite.failures else "none")
    return 0 if not suite.failures else 1


if __name__ == "__main__":
    sys.exit(main())

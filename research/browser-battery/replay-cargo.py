#!/usr/bin/env python3
"""Replay captured Cargo build messages at an even rate for browser measurements."""

import argparse
from pathlib import Path
import sys
import time


def main():
    """Print the compile, warning and finish rows over the known build duration."""
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("log", type=Path)
    args.add_argument("seconds", type=float)
    options = args.parse_args()
    messages = ("Compiling ", "Finished ", "warning: ")
    lines = [line for line in options.log.read_text().splitlines() if line.lstrip().startswith(messages)]
    if options.seconds <= 0 or len(lines) < 2:
        args.error("Use a successful build log and its actual compile duration")
    started = time.monotonic()
    for index, line in enumerate(lines):
        at = started + options.seconds * index / (len(lines) - 1)
        time.sleep(max(0, at - time.monotonic()))
        print(line, file=sys.stdout, flush=True)


if __name__ == "__main__":
    main()

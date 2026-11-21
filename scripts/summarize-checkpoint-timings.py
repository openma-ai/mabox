#!/usr/bin/env python3
"""Summarize worker checkpoint timing logs, including an inclusive p95."""

from __future__ import annotations

import json
import math
import re
import sys
from collections import defaultdict
from pathlib import Path


TIMING = re.compile(
    r"phase=(?P<phase>[a-z_]+) elapsed_ms=(?P<elapsed>[0-9]+(?:\.[0-9]+)?)"
)


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("no timing samples")
    rank = max(0, math.ceil(fraction * len(ordered)) - 1)
    return ordered[rank]


def summarize(path: Path) -> dict[str, object]:
    samples: dict[str, list[float]] = defaultdict(list)
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            match = TIMING.search(line)
            if match:
                samples[match.group("phase")].append(float(match.group("elapsed")))
    return {
        phase: {
            "samples": len(values),
            "min_ms": min(values),
            "median_ms": percentile(values, 0.50),
            "p95_ms": percentile(values, 0.95),
            "max_ms": max(values),
        }
        for phase, values in sorted(samples.items())
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} CHECKPOINT_TIMING_LOG", file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    try:
        summary = summarize(path)
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

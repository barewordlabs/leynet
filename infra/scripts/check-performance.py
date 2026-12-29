#!/usr/bin/env python3
"""Compare two macOS throughput executables in alternating, matched runs."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
from statistics import median
import subprocess
import sys

validate_route = runpy.run_path(str(Path(__file__).with_name("check-qualification.py")))["validate_route"]
WORK = {"direct": (16, 256), "warm": (16, 256), "relay": (2, 128), "shaped": (1, 128)}
COSTS = {"instructions", "rss_bytes", "cpu_seconds", "user_seconds", "system_seconds", "wall_seconds",
         "bulk_allocations", "bulk_allocated_bytes", "echo_allocations", "echo_allocated_bytes",
         "echo_p50_us", "echo_p99_us"}


def growth_limit(text):
    name, _, value = text.partition("=")
    limit = float(value)
    if name not in COSTS or not math.isfinite(limit):
        raise ValueError("expected a cost counter and a finite limit")
    return name, limit


def counters(stderr):
    def number(label):
        match = re.search(r"(?<!\S)(\d+(?:\.\d+)?)\s+" + re.escape(label) + r"\b", stderr)
        if match is None:
            raise ValueError(f"missing process counter {label}")
        return float(match[1])

    user, system = number("user"), number("sys")
    result = dict(instructions=number("instructions retired"), rss_bytes=number("maximum resident set size"),
                  cpu_seconds=user + system, wall_seconds=number("real"))
    if any(not math.isfinite(x) or x <= 0 for x in result.values()):
        raise ValueError("unavailable process counter")
    # Either component can round to zero in a short run.
    return dict(result, user_seconds=user, system_seconds=system)


def sample(binary, mode, counted, p99_ms):
    mib, echoes = WORK[mode]
    command = [binary, str(mib), "65536", str(echoes), mode]
    env = dict(os.environ, LC_ALL="C")
    if counted:
        env["LEYNET_COUNT_ALLOCS"] = "1"
    else:
        env.pop("LEYNET_COUNT_ALLOCS", None)
        command = ["/usr/bin/time", "-l", *command]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=125, env=env)
    if proc.returncode:
        reason = next((line for line in proc.stderr.splitlines()
                       if line.startswith(("Requested ", "The requested ", "Error: "))), "no route diagnostic")
        raise ValueError(f"exit {proc.returncode}, {reason[:256]}")
    report = json.loads(proc.stdout)
    validate_route(report, mode, mib, echoes, p99_ms, counted)
    if counted:
        return {k: report[k] for k in ("bulk_allocations", "bulk_allocated_bytes",
                                       "echo_allocations", "echo_allocated_bytes")}
    return dict(counters(proc.stderr), **{k: report[k] for k in ("echo_p50_us", "echo_p99_us", "mib_per_second")})


def summarize(rows):
    summary = {}
    for key in rows[0]["before"]:
        before, after = ([pair[label][key] for pair in rows] for label in ("before", "after"))
        delta = [b - a for a, b in zip(before, after)]
        summary[key] = dict(before=median(before), after=median(after),
                            paired_delta=median(delta), low=min(delta), high=max(delta))
    return summary


def validate_inputs(identity, noise):
    identical = identity["before"] == identity["after"]
    if identical and not noise:
        raise ValueError("identical executables require --noise for a same-build control")
    if not identical and noise:
        raise ValueError("--noise requires byte-identical executables")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--mode", choices=WORK, default="direct")
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--p99-ms", type=int, default=1500)
    parser.add_argument("--max-rss-growth", type=int, help="fail above this paired median byte increase")
    parser.add_argument("--max-growth", type=growth_limit, action="append", default=[], metavar="COUNTER=DELTA",
                        help="repeat for paired median cost limits on " + ", ".join(sorted(COSTS)))
    parser.add_argument("--noise", action="store_true", help="measure variation using the same binary twice")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("macOS /usr/bin/time -l with retired instruction counters required")
    if not 3 <= args.pairs <= 100 or args.p99_ms <= 0:
        parser.error("use 3 to 100 pairs and a positive latency budget")
    binaries = {"before": args.before.resolve(), "after": args.after.resolve()}

    def hashes():
        return {key: hashlib.sha256(path.read_bytes()).hexdigest() for key, path in binaries.items()}

    identity = hashes()
    try:
        validate_inputs(identity, args.noise)
    except ValueError as error:
        parser.error(str(error))
    rows = [{} for _ in range(args.pairs)]
    for counted in (False, True):
        for i, pair in enumerate(rows):
            for label in (reversed(binaries) if i % 2 else binaries):
                try:
                    values = sample(binaries[label], args.mode, counted, args.p99_ms)
                except (OSError, KeyError, ValueError, subprocess.TimeoutExpired) as error:
                    stage = "allocations" if counted else "timing"
                    sys.exit(f"{args.mode} {stage} pair {i + 1} {label} failed ({identity[label]}). {error}")
                pair.setdefault(label, {}).update(values)
    if hashes() != identity:
        raise ValueError("throughput executable changed during measurement")
    summary = summarize(rows)
    comparison = "same-build-noise" if args.noise else "before-after"
    limits = args.max_growth
    if args.max_rss_growth is not None:
        limits.append(("rss_bytes", args.max_rss_growth))
    exceeded = sorted({key for key, limit in limits if summary[key]["paired_delta"] > limit})
    print(json.dumps(dict(mode=args.mode, comparison=comparison, sha256=identity, limits=limits,
                          exceeded=exceeded, samples=rows, summary=summary), allow_nan=False))
    if exceeded:
        sys.exit("paired median growth exceeds the budget for " + ", ".join(exceeded))


if __name__ == "__main__":
    main()

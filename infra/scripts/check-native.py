#!/usr/bin/env python3
"""Run the packaged clients on a matching OS and CPU and record the tested inputs."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import platform
import runpy
import subprocess

import package
import required_tests
from native_platform import host_cpu

CHECK = runpy.run_path(str(Path(__file__).with_name("check-package.py")))


def check_target(path, kind, target, native):
    ext = "zip" if package.system(target) == "windows" else "tar.gz"
    name = f"{package.KINDS[kind][2]}-{package.version()}-{target}.{ext}"
    if path.name != name:
        raise ValueError(f"expected {name}")
    if not CHECK["executable_here"](target) or native != target.split("-")[0]:
        raise ValueError(f"native {target} runner required, translation and unknown CPUs are ineligible")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


POWERSHELL_TEST = required_tests.SHELLS["pwsh"]


def windows_options(target):
    return ["--release", "--target", target, "-p", "leynet-daemon", "--features", "postgres,raft"]


def check_powershell(target):
    required_tests.run([*windows_options(target), "--test", "shell_values"], [POWERSHELL_TEST], ignored=True)


def check_windows(target):
    required_tests.run([*windows_options(target), "--bin", "leynet", "--test", "adversarial_cli",
                        "--test", "client", "--test", "doctor", "--test", "shell_values"],
                       required_tests.WINDOWS)
    check_powershell(target)
    return [*required_tests.WINDOWS, POWERSHELL_TEST]


def release_kinds(target):
    if target.endswith("-musl"):
        return {"tools"}
    if target.endswith("-gnu"):
        return {"sdk"}
    return {"tools", "sdk"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("tools", type=Path, nargs="?")
    parser.add_argument("--release", action="store_true", help="require all release archives and Windows PowerShell execution")
    parser.add_argument("--sdk", type=Path)
    parser.add_argument("--repeat", default=5, type=int)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    if not 1 <= args.repeat <= 100 or args.report.exists():
        parser.error("use 1 to 100 attempts and a new report path")
    native = host_cpu(platform.system())
    inputs = {kind: path for kind, path in (("tools", args.tools), ("sdk", args.sdk)) if path}
    if not inputs or (args.release and set(inputs) != release_kinds(args.target)):
        parser.error("provide the required archives for this target")
    powershell = args.release and package.system(args.target) == "windows"
    for kind, path in inputs.items():
        check_target(path, kind, args.target, native)
    hashes = {kind: digest(path) for kind, path in inputs.items()}
    completed = check_windows(args.target) if powershell else []
    for kind, path in inputs.items():
        if CHECK["check"](path, args.repeat if kind == "tools" else None) != "executed":
            raise ValueError(f"{kind} execution did not complete")
    if any(digest(path) != hashes[kind] for kind, path in inputs.items()):
        raise ValueError("archive changed during qualification")
    git = ["git", "-C", str(package.ROOT)]
    report = dict(target=args.target, system=platform.system(), cpu=native, release=platform.release(),
                  sha256=hashes, first_use_passes=args.repeat if args.tools else 0,
                  powershell_completion="passed" if powershell else "not run",
                  windows_passed_tests=completed,
                  sdk_guide="passed" if args.sdk else "not run",
                  checked_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  checkout=subprocess.check_output([*git, "rev-parse", "HEAD"], text=True, timeout=30).strip(),
                  dirty=bool(subprocess.check_output([*git, "status", "--porcelain"], timeout=30)))
    with args.report.open("x", encoding="utf-8") as out:
        json.dump(report, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()

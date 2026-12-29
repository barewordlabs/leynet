#!/usr/bin/env python3
"""Verify crash recovery and bidirectional sync using two real CLI profiles."""

import argparse
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import runpy
import signal
import subprocess
import sys
import tempfile
import time


PACKAGE_CHECK = runpy.run_path(str(Path(__file__).with_name("check-package.py")))
client = PACKAGE_CHECK["client"]
cleanup = PACKAGE_CHECK["cleanup"]
stage = PACKAGE_CHECK["stage"]

SMALL = 512
LARGE = 100_000
STATE_NAMES = {".leynet-sync.json", ".leynet-sync.next"}
JOURNAL_TAIL = 64 * 1024
WORK_FILE = re.compile(r"\.leynet-sync-(?:[0-9a-f]{16}\.tmp|[0-9a-f]{32}-[0-9a-f]{32}\.part)")
REVERSE = b"member edit\x00\xff"
OFFLINE = b"owner edit while offline\x00\xff"


def report(message):
    print(message, flush=True)


def filename(index):
    return f"{index:06d}.bin"


def original(index):
    return index.to_bytes(8, "little") + b"\x00\xff"


def edit_plan(count, edit_count):
    if edit_count is None:
        return {1: REVERSE}, (2, OFFLINE)
    *live, offline = random.SystemRandom().sample(range(count), edit_count + 1)

    def replacement(index):
        return original(index)[:-1] + b"\xfe"

    return {index: replacement(index) for index in live}, (offline, replacement(offline))


def rewrite(path, data):
    with path.open("r+b") as file:
        old_size = os.fstat(file.fileno()).st_size
        file.write(data)
        if old_size > len(data):
            file.truncate()


def data_entry(entry):
    internal = entry.name in STATE_NAMES or WORK_FILE.fullmatch(entry.name)
    return not (internal and entry.is_file(follow_symlinks=False))


def received_any(folder):
    with os.scandir(folder) as entries:
        return any(data_entry(entry) for entry in entries)


def file_count(folder):
    with os.scandir(folder) as entries:
        return sum(data_entry(entry) for entry in entries)


def has_bytes(path, expected):
    try:
        with path.open("rb") as file:
            return file.read(len(expected) + 1) == expected
    except FileNotFoundError:
        return False


def verify(folder, count, edits, *, complete=True):
    seen = set()
    with os.scandir(folder) as entries:
        for entry in entries:
            if not data_entry(entry):
                continue
            if not re.fullmatch(r"[0-9]{6}\.bin", entry.name) or not entry.is_file(follow_symlinks=False):
                raise ValueError(f"unexpected entry in {folder.name}: {entry.name!r}")
            index = int(entry.name[:-4])
            if index >= count:
                raise ValueError(f"unexpected file in {folder.name}: {entry.name!r}")
            if not has_bytes(Path(entry.path), edits.get(index, original(index))):
                raise ValueError(f"bytes differ in {folder.name}/{entry.name}")
            seen.add(index)
    if complete and len(seen) != count:
        missing = next(index for index in range(count) if index not in seen)
        raise ValueError(f"{folder.name} has {len(seen)}/{count} files, first missing {filename(missing)}")
    return len(seen)


def check_running(peers):
    for name, process in peers.items():
        if process.transport.get_returncode() is not None:
            raise ValueError(f"{name} exited during sync ({process.diagnostic()})")


async def wait_for(peers, ready, timeout, interval):
    deadline = time.monotonic() + timeout
    while True:
        check_running(peers)
        if ready():
            return
        left = deadline - time.monotonic()
        if left <= 0:
            raise ValueError(f"sync did not finish within {timeout:g}s")
        await asyncio.sleep(min(left, interval))


def cpu_seconds(peers):
    pids = {name: peer.transport.get_pid() for name, peer in peers.items()}
    if sys.platform == "linux":
        ticks = os.sysconf("SC_CLK_TCK")
        seconds = {}
        for name, pid in pids.items():
            # Start at stat field 3, after the executable name in parentheses.
            try:
                fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            except FileNotFoundError:
                continue
            seconds[name] = (int(fields[11]) + int(fields[12])) / ticks
        return seconds
    if sys.platform == "darwin":
        output = subprocess.run(
            ["ps", "-o", "pid=", "-o", "time=", "-p", ",".join(map(str, pids.values()))],
            capture_output=True, text=True, timeout=5,
        ).stdout
        times = {}
        for line in output.splitlines():
            pid, clock = line.split()
            seconds = 0.0
            for part in clock.split(":"):
                seconds = seconds * 60 + float(part)
            times[int(pid)] = seconds
        return {name: times[pid] for name, pid in pids.items() if pid in times}
    raise ValueError("idle CPU sampling requires macOS or Linux")


def descriptor_counts(peers):
    pids = {name: peer.transport.get_pid() for name, peer in peers.items()}
    if sys.platform == "linux":
        counts = {}
        for name, pid in pids.items():
            try:
                counts[name] = sum(1 for _ in Path(f"/proc/{pid}/fd").iterdir())
            except FileNotFoundError:
                continue
        return counts
    if sys.platform != "darwin":
        return {}
    # Query descriptor numbers and types only. No file paths enter the sample.
    proc = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidinfo
    proc.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int)
    proc.restype = ctypes.c_int
    list_fds = 1
    entry_size = ctypes.sizeof(ctypes.c_int32) + ctypes.sizeof(ctypes.c_uint32)
    counts = {}
    for name, pid in pids.items():
        required = proc(pid, list_fds, 0, None, 0)
        if required > 0:
            # Leave room for files opened between the sizing and listing calls.
            capacity = required + 64 * entry_size
            buffer = ctypes.create_string_buffer(capacity)
            size = proc(pid, list_fds, 0, buffer, capacity)
            if 0 < size < capacity and size % entry_size == 0:
                counts[name] = size // entry_size
    return counts


def report_idle_cpu(peers, before, after, elapsed, limit):
    failures = []
    for name in peers:
        if name not in before or name not in after:
            failures.append(f"{name} missing from idle CPU sample")
            continue
        used = after[name] - before[name]
        if not math.isfinite(used) or used < 0:
            failures.append(f"{name} returned an invalid idle CPU sample")
            continue
        fraction = used / elapsed
        report(f"{name} idle CPU in {elapsed:.2f}s: {used:.2f}s ({fraction:.2%} of one core)")
        if limit is not None and fraction > limit / 100:
            failures.append(f"{name} used {fraction:.2%} of one core, limit {limit:g}%")
    return failures


def report_descriptors(peers, samples, limit):
    failures = []
    for name in peers:
        counts = [sample.get(name) for sample in samples]
        if None in counts:
            message = f"{name} missing from open descriptor sample"
            if limit is not None:
                failures.append(message)
            else:
                report(message)
            continue
        label = " at idle sample start and end" if len(counts) == 2 else ""
        report(f"{name} open descriptors{label}: {', '.join(map(str, counts))}")
        if limit is not None and max(counts) > limit:
            failures.append(f"{name} had {max(counts)} open descriptors, limit {limit}")
    return failures


async def sample_resources(peers, seconds, max_fds, max_idle_cpu_percent):
    check_running(peers)
    descriptors = [descriptor_counts(peers)]
    failures = []
    if seconds:
        before = cpu_seconds(peers)
        started = time.monotonic()
        await asyncio.sleep(seconds)
        check_running(peers)
        after = cpu_seconds(peers)
        elapsed = time.monotonic() - started
        failures.extend(report_idle_cpu(peers, before, after, elapsed, max_idle_cpu_percent))
        descriptors.append(descriptor_counts(peers))
    failures.extend(report_descriptors(peers, descriptors, max_fds))
    if failures:
        raise ValueError("; ".join(failures))


def recorded_edit(folder, name, expected):
    try:
        with (folder / ".leynet-sync.json").open("rb") as file:
            offset = max(0, os.fstat(file.fileno()).st_size - JOURNAL_TAIL)
            file.seek(offset)
            lines = file.read(JOURNAL_TAIL).split(b"\n")[:-1]
    except FileNotFoundError:
        return False
    for line in reversed(lines):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("path") == name:
            entry = record.get("entry")
            return isinstance(entry, dict) and entry.get("sha256") == expected and entry.get("deleted") is False
    return False


async def sync_edit(peers, source, destination, name, data, timeout, max_detection):
    expected = hashlib.sha256(data).hexdigest()
    started = time.monotonic()
    rewrite(source / name, data)

    async def measure(label, ready):
        try:
            await wait_for(peers, ready, timeout, interval=0.01)
        except ValueError as error:
            raise ValueError(f"{label} for {name}: {error}") from None
        return time.monotonic() - started

    local, remote = await asyncio.gather(
        measure("local edit detection", lambda: recorded_edit(source, name, expected)),
        measure("peer delivery", lambda: has_bytes(destination / name, data)),
    )
    report(f"In-place edit recorded locally after {local:.3f}s, received by peer after {remote:.3f}s")
    if max_detection is not None and local >= max_detection:
        raise ValueError(f"local edit detection took {local:.3f}s, required under {max_detection:g}s")


@asynccontextmanager
async def running_pair(program, directory, folders):
    peers = {}
    async with AsyncExitStack() as stack:
        for name, folder in folders.items():
            peers[name] = await stack.enter_async_context(
                client(program, directory, name, "up", "--profile", "test", "--sync", f"data={folder}")
            )
        yield peers
        check_running(peers)
    # The package checker closes each live subprocess transport, killing the
    # subprocess and reaping it within a bounded teardown window.
    for name, process in peers.items():
        if not process.stopped or (os.name == "posix" and process.transport.get_returncode() != -signal.SIGKILL):
            raise ValueError(f"{name} did not stop by forcible termination ({process.diagnostic()})")


async def pair(program, directory, timeout):
    processes = []
    try:
        with stage("pair", report):
            async with AsyncExitStack() as stack:
                async def start(name, action, *args):
                    process = await stack.enter_async_context(
                        client(program, directory, name, action, "--profile", "test", *args)
                    )
                    processes.append(process)
                    return process

                invite, code = await PACKAGE_CHECK["lan_invite"](
                    start, directory, "owner", "member", "127.0.0.1", timeout, report, "--stun", "")
                join = await start("member", "join", "--stun", "")
                join.enter_code(code)
                del code
                await join.finish(timeout)
                await invite.finish(timeout)
    except (OSError, ValueError) as error:
        diagnostics = "; ".join(process.diagnostic() for process in processes)
        raise ValueError(f"{error} ({diagnostics or 'no subprocess started'})") from None


async def rolling_upgrade(previous, current, directory, timeout):
    """Alternate versions on the same profiles, with both directions at each step."""
    versions = {"previous": previous, "current": current}
    for step, pair_versions in enumerate((("previous", "previous"), ("current", "previous"),
                                          ("previous", "current"), ("current", "current"))):
        builds = dict(zip(("owner", "member"), pair_versions))
        for sender, receiver in (("owner", "member"), ("member", "owner")):
            source = directory / f"transfer-{step}-{sender}"
            source.write_bytes(os.urandom(262151))
            inbox = directory / f"inbox-{receiver}"
            with stage(f"{sender} {builds[sender]} to {receiver} {builds[receiver]}", report):
                async with client(versions[builds[receiver]], directory, receiver, "up", "--profile", "test",
                                  "--inbox", str(inbox)) as receiving:
                    async with client(versions[builds[sender]], directory, sender, "send", "--profile", "test",
                                      receiver, str(source)) as sending:
                        await sending.finish(timeout)
                    check_running({receiver: receiving})
                    if not has_bytes(inbox / source.name, source.read_bytes()):
                        raise ValueError("inbox did not contain the exact payload")
    with stage("reopen both transfer journals in both versions", report):
        for binary in versions.values():
            for side in ("owner", "member"):
                async with client(binary, directory, side, "transfers", "--profile", "test") as listing:
                    await listing.finish(timeout)


async def exercise(program, directory, count, timeout, previous=None, *, quiet_seconds=0,
                   idle_cpu_seconds=0, max_detection=None, edit_count=None, max_fds=None,
                   max_idle_cpu_percent=None):
    owner, member = directory / "source", directory / "destination"
    folders = {"owner": owner, "member": member}
    edits, (offline_index, offline_data) = edit_plan(count, edit_count)
    offline_name = filename(offline_index)
    with stage("prepare corpus", report):
        owner.mkdir()
        member.mkdir()
        for index in range(count):
            (owner / filename(index)).write_bytes(original(index))

    await pair(previous or program, directory, timeout)
    if previous:
        await rolling_upgrade(previous, program, directory, timeout)
    with stage("interrupt initial transfer", report):
        async with running_pair(program, directory, folders) as peers:
            await wait_for(peers, lambda: received_any(member), timeout, interval=0.01)
        partial = verify(member, count, {}, complete=False)
        if not 0 < partial < count:
            raise ValueError(f"interruption must leave a partial replica, found {partial}/{count} files")
        report(f"Forcibly stopped both clients with {partial}/{count} files on the member")

    async with running_pair(program, directory, folders) as peers:
        with stage("resume and verify initial replica", report):
            await wait_for(peers, lambda: file_count(member) >= count, timeout, interval=0.5)
            await asyncio.to_thread(verify, member, count, {})
        for turn, (index, data) in enumerate(edits.items()):
            if quiet_seconds:
                with stage("settle the synced folder before editing", report):
                    await asyncio.sleep(quiet_seconds)
                    check_running(peers)
            seconds = idle_cpu_seconds if turn == 0 else 0
            if seconds or max_fds is not None:
                with stage("sample idle client resources", report):
                    await sample_resources(peers, seconds, max_fds, max_idle_cpu_percent)
            name = filename(index)
            with stage(f"sync member edit to owner ({name})", report):
                await sync_edit(peers, member, owner, name, data, timeout, max_detection)

    with stage(f"reopen and sync offline edit ({offline_name})", report):
        rewrite(owner / offline_name, offline_data)
        async with running_pair(program, directory, folders) as peers:
            await wait_for(peers, lambda: has_bytes(member / offline_name, offline_data), timeout, interval=0.1)

    with stage("verify both replicas byte for byte", report):
        edits[offline_index] = offline_data
        for folder in folders.values():
            verify(folder, count, edits)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to an existing leynet executable")
    parser.add_argument("--previous", type=Path, help="also test bidirectional transfers across two compatible builds")
    corpus = parser.add_mutually_exclusive_group()
    corpus.add_argument("--large", action="store_true", help="sync 100,000 files instead of 512")
    corpus.add_argument("--files", type=int, help="number of files per replica (3–100,000, default 512)")
    parser.add_argument("--timeout", type=float, help="seconds per wait (30 through 512 files, 180 above)")
    parser.add_argument("--work-dir", type=Path, help="existing directory for disposable profiles and replicas")
    parser.add_argument("--quiet-seconds", type=float, default=0, help="settling time before each live edit")
    parser.add_argument("--idle-cpu-seconds", type=float, default=0, help="client CPU sampling time before the first edit")
    parser.add_argument("--max-detection", type=float, help="exclusive seconds limit for each local edit detection")
    parser.add_argument("--edits", type=int, help="number of live same-size rewrites of distinct random files")
    parser.add_argument("--max-fds", type=int, help="maximum sampled open descriptors per client before each live edit")
    parser.add_argument("--max-idle-cpu-percent", type=float,
                        help="maximum average idle CPU per client as a percent of one core (requires --idle-cpu-seconds)")
    args = parser.parse_args()
    count = args.files if args.files is not None else (LARGE if args.large else SMALL)
    if not 3 <= count <= LARGE:
        parser.error("--files must be between 3 and 100,000")
    if args.edits is not None and not 1 <= args.edits < count:
        parser.error("--edits must be positive and leave one file for the offline edit")
    timeout = args.timeout if args.timeout is not None else (30 if count <= SMALL else 180)
    if not math.isfinite(timeout) or timeout <= 0:
        parser.error("--timeout must be a positive finite number")
    for flag, value in (("--quiet-seconds", args.quiet_seconds), ("--idle-cpu-seconds", args.idle_cpu_seconds)):
        if not math.isfinite(value) or value < 0:
            parser.error(f"{flag} must be a nonnegative finite number")
    if args.max_detection is not None and (not math.isfinite(args.max_detection) or args.max_detection <= 0):
        parser.error("--max-detection must be a positive finite number")
    if args.max_fds is not None and args.max_fds <= 0:
        parser.error("--max-fds must be a positive integer")
    if args.max_idle_cpu_percent is not None:
        if not math.isfinite(args.max_idle_cpu_percent) or args.max_idle_cpu_percent < 0:
            parser.error("--max-idle-cpu-percent must be a nonnegative finite number")
        if not args.idle_cpu_seconds:
            parser.error("--max-idle-cpu-percent requires positive --idle-cpu-seconds")
    if args.idle_cpu_seconds and sys.platform not in ("darwin", "linux"):
        parser.error("--idle-cpu-seconds requires macOS or Linux")
    if args.max_fds is not None and sys.platform not in ("darwin", "linux"):
        parser.error("--max-fds requires macOS or Linux")
    binary = args.binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error("binary must be an existing executable file")
    previous = args.previous.resolve() if args.previous else None
    if previous and (not previous.is_file() or not os.access(previous, os.X_OK)):
        parser.error("--previous must be an existing executable file")
    try:
        with binary.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        report(f"{binary} SHA-256 {digest}, {count} files")
        if previous:
            with previous.open("rb") as file:
                original_digest = hashlib.file_digest(file, "sha256").hexdigest()
            if original_digest == digest:
                raise ValueError("the two executables are identical")
            report(f"Previous {previous} SHA-256 {original_digest}")
        temporary = tempfile.TemporaryDirectory(prefix="leynet-sync-", dir=args.work_dir)
        try:
            asyncio.run(exercise(binary, Path(temporary.name).resolve(), count, timeout, previous,
                                 quiet_seconds=args.quiet_seconds, idle_cpu_seconds=args.idle_cpu_seconds,
                                 max_detection=args.max_detection, edit_count=args.edits, max_fds=args.max_fds,
                                 max_idle_cpu_percent=args.max_idle_cpu_percent))
        finally:
            cleanup(temporary)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Sync recovery failed: {error}", file=sys.stderr)
        return 1
    report(f"Verified {count} files per replica after two restarts")
    return 0


if __name__ == "__main__":
    sys.exit(main())

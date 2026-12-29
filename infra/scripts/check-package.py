#!/usr/bin/env python3
"""Verify release archives against this checkout and run their programs.

Checks the digest, the exact file list, every packaged document, the
third-party notices and the processor each program needs. When this machine
matches the target, the packaged client also does what the README tells a new
user: it pairs two devices over the local network and sends a file. Repeat with
the same commit that built them.
"""
import argparse
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager
import hashlib
import ipaddress
import os
import platform
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

import notices
import package
from native_platform import executable_here


def unique_members(names):
    seen = set()
    for name in names:
        if name in seen:
            raise ValueError("duplicate archive member")
        seen.add(name)


def read(path):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            unique_members(i.filename for i in members)
            return {i.filename: (archive.read(i), i.filename.endswith((".exe", ".dll"))) for i in members}
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        unique_members(m.name for m in members)
        if not all(m.isfile() for m in members):
            raise ValueError("only regular files belong in an archive")
        return {m.name: (archive.extractfile(m).read(), bool(m.mode & 0o100)) for m in members}


def check(path, first_use_repeat=None):
    name = path.name.removesuffix(".zip").removesuffix(".tar.gz")
    kind = "sdk" if name.startswith("leynet-sdk-") else "tools"
    listing, crate, prefix = package.KINDS[kind]
    target = name.removeprefix(f"{prefix}-{package.version()}-")
    # Byte for byte: some tools do not find a file whose name ends in "\r".
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if path.with_name(f"{path.name}.sha256").read_bytes() != f"{digest}  {path.name}\n".encode():
        raise ValueError("the digest does not match")
    files = read(path)
    expected = listing(target)
    if sorted(files) != sorted([entry[0] for entry in expected] + ["LICENSE", notices.NAME, notices.BILL]):
        raise ValueError(f"unexpected contents {sorted(files)}")
    for entry, source, program in expected:
        data, executable = files[entry]
        if isinstance(source, bytes):
            if data != source:
                raise ValueError(f"{entry} differs from generated content")
        elif source and data != source.read_bytes():
            raise ValueError(f"{entry} differs from {source}")
        if program and package.built_for(data) != (package.system(target), target.split("-")[0]):
            raise ValueError(f"{entry} was not built for {target}")
        if program and not executable:
            raise ValueError(f"{entry} cannot run")
    for entry, (data, _) in package.legal(target, crate).items():
        if files[entry][0] != data:
            raise ValueError(f"{entry} differs from the locked dependencies")
    if kind == "tools":
        guide(files, target)
    native = executable_here(target)
    if first_use_repeat is not None and (kind != "tools" or not native):
        raise ValueError("--first-use-repeat requires a native tools archive")
    if native:
        if kind == "tools":
            run_programs(files, first_use_repeat)
        else:
            run_sdk(files)
    else:
        print(f"NOT RUN: {name} requires {target}. Checked archive contents only.")
    print(f"Verified {path.name}")
    return "executed" if native else "inspected"


def guide(files, target):
    """Check the arguments operators copy from the packaged guide."""
    text = files["README.md"][0].decode()
    if package.system(target) == "linux":
        service = files["leynet@.service"][0].decode()
        if ("Environment=HOME=/var/lib/leynet-%i" not in service
                or "StateDirectory=leynet-%i" not in service or "ProtectSystem=strict" not in service
                or "state=/var/lib/leynet-owner" not in text
                or "state=/var/lib/leynet-relay" not in text
                or any('"$state/' not in line for line in text.splitlines()
                       if line.startswith("leynetd ") and "raft export" in line)):
            raise ValueError("backup examples must use the unit's writable state directory")
    paths = re.findall(r"(?:-f |python3 -I |promtool test rules )([^\s`]+)", text)
    if sorted(set(paths)) != ["access.sql", "alerts.test.yml", "probe.py", "schema.sql"]:
        raise ValueError(f"unexpected file paths in packaged commands: {paths}")


def run_sdk(files):
    """Test the guide and the actual dynamic library from the verified archive."""
    temp = tempfile.TemporaryDirectory(prefix="leynet-sdk-")
    root = Path(temp.name)
    try:
        library, = [name for name, (_, executable) in files.items() if executable]
        for name, (data, _) in files.items():
            if name == library or name.startswith("python/"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        # Import exclusively from this SDK and the standard library. A developer's
        # checkout, wheel or default search path must never supply the binding.
        env = os.environ | {"LEYNET_LIB_PATH": str(root / library)}
        subprocess.run([sys.executable, "-I", "-B", "-c",
                        "import sys, unittest; sys.path[:0] = ['python', 'python/tests']; "
                        "unittest.main(module=None, argv=['sdk', '-v', 'test_guide.Guide.test_samples'])"],
                       cwd=root, env=env, check=True, timeout=120)
    finally:
        cleanup(temp)


def cleanup(directory):
    # Windows may retain the executable mapping briefly after the process
    # has exited. Retry only removal, never a failed pairing or transfer.
    for attempt in range(21):
        try:
            directory.cleanup()
            return
        except PermissionError:
            if sys.platform != "win32" or attempt == 20:
                raise
            time.sleep(0.1)


def run_programs(files, first_use_repeat=None):
    temp = tempfile.TemporaryDirectory()
    directory = Path(temp.name)
    try:
        for name, (data, program) in files.items():
            if not program:
                continue
            path = directory / name
            path.write_bytes(data)
            path.chmod(0o755)
            output = subprocess.check_output([path, "--version"], text=True, timeout=60)
            if output.split() != [name.removesuffix(".exe"), package.version()]:
                raise ValueError(f"{name} reports {output!r}")
        if first_use_repeat is None:
            first_use(directory)
        else:
            repeat_first_use(directory, first_use_repeat)
    finally:
        cleanup(temp)


def local_address():
    """This machine's address on its private network, or loopback without one."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
        try:
            route.connect(("192.0.2.1", 9))  # chooses a route and sends nothing
            address = route.getsockname()[0]
        except OSError:
            address = "127.0.0.1"
    private = any(ipaddress.ip_address(address) in ipaddress.ip_network(n)
                  for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    return address if private else "127.0.0.1"


FIRST_USE_TIMEOUT = 90
CLEANUP_TIMEOUT = 5
CODE_LIMIT = 512  # The CLI reads at most 512 bytes of stdin.

# Child output can contain invitation codes, keys, and local paths. Report
# only fixed descriptions of recognized messages, even on a timeout.
NOTES = {
    b"Waiting for approval": "awaiting approval",
    b"Still trying to reach ": "meeting point retry by CLI",
    b"Could not reach ": "meeting point unreachable",
    b"Address already in use": "address already in use",
    b"Only one usage of each socket address": "address already in use",
    b"Permission denied": "permission denied",
    b"The invitation expired": "invitation expired",
    b"The code is unavailable": "invitation unavailable",
    b"The code did not match": "invitation rejected",
    b"nobody approved this device": "approval timed out",
    b"Joined as ": "joined",
    b"The owner has not answered yet": "owner confirmation pending",
    b"The owner has not told this device yet": "device list pending",
    b"Added second.": "approved",
    b"Connected as ": "receiver connected",
    b"Other devices can connect now": "accepting connections",
    b"The peer is unavailable or timed out": "peer unavailable",
    b"No permitted online destination": "no permitted route",
    b"The remote service did not complete": "service handshake incomplete",
    b"The remote service did not confirm": "service reply missing",
    b"Delivery is uncertain": "delivery uncertain",
    b"Operation expired before submission": "operation expired",
    b" was not sent: ": "send rejected",
    b"Receiving sent.bin from ": "receive interrupted",
    b"Received ": "received",
}
NOTE_OVERLAP = max(map(len, NOTES)) - 1


class ClientProcess(asyncio.SubprocessProtocol):
    """Drain both pipes without holding raw CLI diagnostics or blocking on a line."""
    def __init__(self, action):
        loop = asyncio.get_running_loop()
        self.action = action
        self.closed = loop.create_future()
        self.code_ready = loop.create_future() if action == "invite" else None
        self.code = bytearray()
        self.notes = set()
        self.stderr_bytes = 0
        self.stderr_tail = b""
        self.stopped = False
        self.cleanup_failure = None

    def connection_made(self, transport):
        self.transport = transport

    def pipe_data_received(self, fd, data):
        if fd == 2:
            chunk = self.stderr_tail + data
            self.stderr_bytes += len(data)
            self.notes.update(note for message, note in NOTES.items() if message in chunk)
            self.stderr_tail = chunk[-NOTE_OVERLAP:]
        elif self.code_ready is not None and not self.code_ready.done():
            piece = data[:CODE_LIMIT - len(self.code)]
            newline = piece.find(b"\n")
            if newline >= 0:
                self.code.extend(piece[:newline + 1])
                self.code_ready.set_result("ready" if self.code.strip() else "empty")
            else:
                self.code.extend(piece)
                if len(self.code) == CODE_LIMIT:
                    self.code_ready.set_result("overlong")

    def pipe_connection_lost(self, fd, _error):
        if fd == 1 and self.code_ready is not None and not self.code_ready.done():
            self.code_ready.set_result("closed")

    def connection_lost(self, _error):
        self.stderr_tail = b""
        self.closed.set_result(None)

    async def invitation(self, timeout):
        deadline = time.monotonic() + timeout
        try:
            result = await asyncio.wait_for(asyncio.shield(self.code_ready), timeout)
        except TimeoutError:
            raise ValueError(f"no invitation line within {timeout:g}s") from None
        if result == "closed":
            # Collect the real exit status if the CLI closed stdout as it exited.
            try:
                await asyncio.wait_for(asyncio.shield(self.closed), max(0, deadline - time.monotonic()))
            except TimeoutError:
                pass
        if result != "ready":
            raise ValueError(f"invite did not produce a complete invitation line ({result})")
        code = bytes(self.code)
        self.clear_code()
        return code

    def clear_code(self):
        self.code[:] = b"\0" * len(self.code)
        self.code.clear()

    def enter_code(self, code):
        writer = self.transport.get_pipe_transport(0)
        writer.write(code)
        writer.close()

    async def finish(self, timeout):
        try:
            await asyncio.wait_for(asyncio.shield(self.closed), timeout)
        except TimeoutError:
            raise ValueError(f"leynet {self.action} exceeded {timeout:g}s") from None
        if self.transport.get_returncode() != 0:
            raise ValueError(f"leynet {self.action} failed")

    def diagnostic(self):
        code = self.transport.get_returncode()
        status = "stopped by verifier" if self.stopped else f"exit {code}"
        notes = ", ".join(sorted(self.notes)) or "no recognized messages"
        if self.cleanup_failure:
            notes = f"{notes}, {self.cleanup_failure}"
        return f"{self.action} ({status}, stderr {self.stderr_bytes} bytes, {notes})"


@asynccontextmanager
async def client(program, directory, home, action, *arguments):
    process = ClientProcess(action)
    transport, _ = await asyncio.get_running_loop().subprocess_exec(
        lambda: process, program, action, *arguments,
        env={**os.environ, "LEYNET_HOME": str(directory / home)},
        stdin=subprocess.PIPE if action == "join" else subprocess.DEVNULL,
        stdout=subprocess.PIPE if action == "invite" else subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        yield process
    finally:
        failed = sys.exc_info()[0] is not None
        process.clear_code()
        # Closing the transport closes its local pipes and kills a live child.
        # Wait for both the process and pipes, with a separate teardown deadline.
        process.stopped = transport.get_returncode() is None
        transport.close()
        try:
            await asyncio.wait_for(asyncio.shield(process.closed), CLEANUP_TIMEOUT)
        except TimeoutError:
            process.cleanup_failure = f"could not reap leynet {action} within {CLEANUP_TIMEOUT:g}s"
            if not failed:
                raise ValueError(process.cleanup_failure) from None


@contextmanager
def stage(name, report):
    started = time.monotonic()
    try:
        yield
    except (OSError, ValueError) as error:
        elapsed = time.monotonic() - started
        if report:
            report(f"{name} failed in {elapsed:.3f}s")
        detail = f"OS error {error.errno}" if isinstance(error, OSError) else str(error)
        raise ValueError(f"{name} after {elapsed:.3f}s: {detail}") from None
    else:
        if report:
            report(f"{name} passed in {time.monotonic() - started:.3f}s")


def lan_port(address):
    with socket.socket() as free:
        free.bind((address, 0))
        return free.getsockname()[1]


async def lan_invite(start, directory, owner, member, address, timeout, report, *options):
    """Retry only a confirmed bind collision before the verifier has a join code."""
    home = directory / owner
    if home.exists() or home.is_symlink():
        raise ValueError("pairing requires a fresh disposable owner")
    # LAN creation requires a nonzero port. Another process can take our
    # candidate before the subsequent invite starts its listener.
    for attempt in range(4):
        with stage("lan", report):
            port = lan_port(address)
            if report:
                report("LAN route is loopback" if address == "127.0.0.1" else "LAN route is private IPv4")
        with stage("create", report):
            create = await start(owner, "create", "--lan", f"{address}:{port}", *options)
            await create.finish(timeout)
        with stage("invite-code", report):
            invite = await start(owner, "invite", "--name", member, "--yes")
            try:
                return invite, await invite.invitation(timeout)
            except ValueError:
                if (attempt == 3 or invite.transport.get_returncode() in (None, 0)
                        or "address already in use" not in invite.notes):
                    raise
                # Only our own failed owner exists, no member has joined.
                # Keep it inside the disposable test root for normal cleanup.
                if home.exists():
                    home.rename(Path(tempfile.mkdtemp(prefix="collision-", dir=directory)) / owner)
                if report:
                    report("LAN port occupied, retrying with a fresh owner and port")


async def exercise_first_use(program, directory, report, timeout):
    processes = {}
    try:
        async with AsyncExitStack() as stack:
            async def start(home, action, *arguments):
                process = await stack.enter_async_context(
                    client(program, directory, home, action, *arguments))
                processes[action] = process
                return process

            invite, code = await lan_invite(
                start, directory, "first", "second", local_address(), timeout, report)
            with stage("join", report):
                join = await start("second", "join")
                join.enter_code(code)
                del code
                await join.finish(timeout)
            with stage("invite-complete", report):
                await invite.finish(timeout)
            with stage("start-inbox", report):
                sent, inbox = directory / "sent.bin", directory / "inbox"
                sent.write_bytes(os.urandom(3_000_000))
                receiver = await start("first", "up", "--inbox", str(inbox))
            with stage("send", report):
                send = await start("second", "send", "owner", str(sent))
                await send.finish(timeout)
            with stage("verify-receipt", report):
                if receiver.transport.get_returncode() is not None:
                    raise ValueError("leynet up exited while receiving")
                received = inbox / sent.name
                if not received.is_file():
                    raise ValueError("the inbox did not contain the sent file")
                if received.read_bytes() != sent.read_bytes():
                    raise ValueError("the received file differs")
    except (OSError, ValueError) as error:
        diagnostics = "; ".join(process.diagnostic() for process in processes.values())
        raise ValueError(f"{error}. {diagnostics}" if diagnostics else str(error)) from None


def first_use(directory, *, report=None, timeout=FIRST_USE_TIMEOUT):
    program = next(p for p in directory.iterdir() if p.stem == "leynet")
    state = tempfile.TemporaryDirectory(prefix="first-use-", dir=directory)
    try:
        asyncio.run(exercise_first_use(program, Path(state.name), report, timeout))
    finally:
        cleanup(state)


def repeat_first_use(directory, count):
    print(f"First use on {platform.system()} {platform.machine()}: {count} clean attempts", flush=True)
    failures = 0
    for attempt in range(1, count + 1):
        def report(message):
            print(f"First use {attempt}/{count} {message}", flush=True)

        started = time.monotonic()
        try:
            first_use(directory, report=report)
        except (OSError, ValueError) as error:
            failures += 1
            report(f"FAILED in {time.monotonic() - started:.3f}s: {error}")
        else:
            report(f"PASSED in {time.monotonic() - started:.3f}s")
    print(f"First use result: {count - failures}/{count} passed", flush=True)
    if failures:
        raise ValueError(f"{failures}/{count} first-use attempts failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", nargs="+", metavar="ARCHIVE")
    parser.add_argument("--first-use-repeat", type=int, metavar="N",
                        help="run N clean first-use attempts per native tools archive, reporting every failure")
    args = parser.parse_args()
    if args.first_use_repeat is not None and args.first_use_repeat < 1:
        parser.error("--first-use-repeat must be positive")
    failed = False
    for name in args.archives:
        try:
            check(Path(name).resolve(), args.first_use_repeat)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"{Path(name).name}: {error}", file=sys.stderr)
            if args.first_use_repeat is None:
                return 1
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

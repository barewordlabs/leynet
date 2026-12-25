#!/usr/bin/env python3
"""Verify release archives against this checkout and run their programs.

Checks the digest, the exact file list, every packaged document, the
third-party notices and the processor each program needs. When this machine
matches the target, the packaged client also does what the README tells a new
user: it pairs two devices over the local network and sends a file. Repeat with
the same commit that built them.
"""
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
import zipfile

import notices
import package


def read(path):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            return {i.filename: (archive.read(i), i.filename.endswith((".exe", ".dll"))) for i in archive.infolist()}
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        if not all(m.isfile() for m in members):
            raise ValueError("only regular files belong in an archive")
        return {m.name: (archive.extractfile(m).read(), bool(m.mode & 0o100)) for m in members}


def check(path):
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
        run(files, target)
    print(f"Verified {path.name}")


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


def run(files, target):
    here = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(platform.system())
    processor = {"arm64": "aarch64", "AMD64": "x86_64"}.get(platform.machine(), platform.machine())
    if (package.system(target), target.split("-")[0]) != (here, processor):
        return
    with tempfile.TemporaryDirectory() as directory:
        for name, (data, program) in files.items():
            if not program:
                continue
            path = Path(directory) / name
            path.write_bytes(data)
            path.chmod(0o755)
            output = subprocess.check_output([path, "--version"], text=True, timeout=60)
            if output.split() != [name.removesuffix(".exe"), package.version()]:
                raise ValueError(f"{name} reports {output!r}")
        first_use(Path(directory))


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


def first_use(directory):
    program = next(p for p in directory.iterdir() if p.stem == "leynet")

    def command(home, *arguments, **options):
        return subprocess.Popen([program, *arguments], env={**os.environ, "LEYNET_HOME": str(directory / home)},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **options)

    def finish(process, given=None):
        output, errors = process.communicate(given, timeout=90)
        if process.returncode:
            raise ValueError(f"leynet {process.args[1]} failed: {errors.strip()}")
        return output

    address = local_address()
    with socket.socket() as free:
        free.bind((address, 0))
        port = free.getsockname()[1]
    finish(command("first", "create", "--lan", f"{address}:{port}"))
    running = [command("first", "invite", "--name", "second", "--yes")]
    try:
        code = running[0].stdout.readline()
        if not code:
            finish(running[0])
        finish(command("second", "join", stdin=subprocess.PIPE), code)
        finish(running.pop())
        sent, inbox = directory / "sent.bin", directory / "inbox"
        sent.write_bytes(os.urandom(3_000_000))
        running.append(command("first", "up", "--inbox", str(inbox)))
        finish(command("second", "send", "owner", str(sent)))
        if (inbox / sent.name).read_bytes() != sent.read_bytes():
            raise ValueError("the received file differs")
    finally:
        for process in running:
            process.kill()
            process.communicate()


def main():
    if len(sys.argv) < 2:
        sys.exit(f"usage: {Path(sys.argv[0]).name} ARCHIVE...")
    for name in sys.argv[1:]:
        try:
            check(Path(name).resolve())
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            sys.exit(f"{Path(name).name}: {error}")


if __name__ == "__main__":
    main()

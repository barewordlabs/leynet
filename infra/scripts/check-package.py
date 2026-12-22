#!/usr/bin/env python3
"""Verify release archives against this checkout and run their programs.

Checks the digest, the exact file list, every packaged document, the
third-party notices and the processor each program needs. Programs run when
this machine matches the target. Repeat with the same commit that built them.
"""
import hashlib
import platform
from pathlib import Path
import re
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
    digest, _, named = path.with_name(f"{path.name}.sha256").read_text().strip().partition("  ")
    if named != path.name or digest != hashlib.sha256(path.read_bytes()).hexdigest():
        raise ValueError("the digest does not match")
    files = read(path)
    expected = listing(target)
    if sorted(files) != sorted([entry[0] for entry in expected] + ["LICENSE", notices.NAME, notices.BILL]):
        raise ValueError(f"unexpected contents {sorted(files)}")
    for entry, source, program in expected:
        data, executable = files[entry]
        if source and data != source.read_bytes():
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

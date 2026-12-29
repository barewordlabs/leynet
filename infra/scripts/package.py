#!/usr/bin/env python3
"""Package release builds for one target.

The tools archive has leynet, leynetd and leynet-meet with their operating
guide. The SDK archive has the C header, both library forms and the Swift
client. Build first:

    cargo build --release --locked --target TARGET -p leynet-daemon --all-features --bins
    cargo build --release --locked --target TARGET -p leynet-ffi

Prints each archive path. Existing archives are never replaced.
"""
import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

import notices

ROOT = Path(__file__).resolve().parents[2]
INFRA = ROOT / "infra"
FFI = ROOT / "crates/leynet-ffi"
TOOLS = ("leynet", "leynetd", "leynet-meet")
SYSTEMS = {"apple-darwin": "macos", "linux-gnu": "linux", "linux-musl": "linux",
           "windows-msvc": "windows", "windows-gnu": "windows", "windows-gnullvm": "windows"}


def system(target):
    for suffix, name in SYSTEMS.items():
        if target.endswith(suffix) and target.split("-")[0] in ("x86_64", "aarch64"):
            return name
    raise ValueError(f"unsupported target {target}")


def built_for(data):
    """The system and processor that an executable or shared library needs."""
    if len(data) >= 8 and data[:4] == b"\xcf\xfa\xed\xfe":
        cpu = {0x01000007: "x86_64", 0x0100000C: "aarch64"}.get(struct.unpack_from("<I", data, 4)[0])
        return "macos", cpu
    if len(data) >= 20 and data[:6] == b"\x7fELF\x02\x01":
        return "linux", {62: "x86_64", 183: "aarch64"}.get(struct.unpack_from("<H", data, 18)[0])
    if len(data) >= 64 and data[:2] == b"MZ":
        header = struct.unpack_from("<I", data, 60)[0]
        if header + 6 <= len(data) and data[header:header + 4] == b"PE\0\0":
            machine = struct.unpack_from("<H", data, header + 4)[0]
            return "windows", {0x8664: "x86_64", 0xAA64: "aarch64"}.get(machine)
    raise ValueError("not a 64-bit program or shared library")


def glibc_minor(data, *, maximum=None):
    """Read the version requirements of the exact ELF bytes going into the archive."""
    tool = shutil.which("readelf") or shutil.which("llvm-readelf")
    if not tool:
        raise ValueError("Linux packages require readelf or llvm-readelf on PATH")
    with tempfile.TemporaryDirectory() as tmp:
        library = Path(tmp) / "library.so"
        library.write_bytes(data)
        report = subprocess.check_output([tool, "--version-info", "--wide", library],
                                         env={**os.environ, "LC_ALL": "C"}, text=True, timeout=30)
    names = set(re.findall(r"\bName:\s+GLIBC_(\S+)", report))
    if not names or any(not re.fullmatch(r"2\.\d+(?:\.\d+)?", name) for name in names):
        raise ValueError("could not establish the required glibc version")
    minor = max(int(name.split(".")[1]) for name in names)
    if maximum is not None and minor > maximum:
        raise ValueError(f"binary requires glibc 2.{minor}, package promises compatibility with 2.{maximum}")
    return minor


def version():
    return tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]


def tools(target):
    """Name in the archive, source and whether it is a program."""
    name = system(target)
    suffix = ".exe" if name == "windows" else ""
    files = [(tool + suffix, None, True) for tool in TOOLS]
    unit = {"linux": ["systemd/leynet@.service", "systemd/owner.json"],
            "macos": ["launchd/dev.bareword.leynet.owner.plist", "launchd/owner.json"],
            "windows": ["systemd/owner.json"]}[name]
    for asset in [*unit, "systemd/relay.json", "postgres/schema.sql", "postgres/access.sql",
                  "monitoring/alerts.yml", "monitoring/alerts.test.yml", "monitoring/probe.py", "README.md"]:
        files.append((Path(asset).name, INFRA / asset, False))
    return files


def pkgconfig(target):
    private_libs = {
        "macos": "-framework Security -framework CoreFoundation -lm",
        "linux": "-lpthread -ldl -lm",
        "windows": "-lws2_32 -luserenv -lbcrypt -lntdll -ladvapi32",
    }[system(target)]
    return (
        "prefix=${pcfiledir}/../..\n"
        "exec_prefix=${prefix}\n"
        "libdir=${exec_prefix}/lib\n"
        "includedir=${prefix}/include\n\n"
        "Name: leynet\n"
        "Description: LeyNet platform-neutral peer-to-peer mesh and transport SDK\n"
        f"Version: {version()}\n"
        "Libs: -L${libdir} -lleynet_ffi\n"
        f"Libs.private: {private_libs}\n"
        "Cflags: -I${includedir}\n"
    ).encode()


def sdk(target):
    static, shared = {
        "macos": ("libleynet_ffi.a", ["libleynet_ffi.dylib"]),
        "linux": ("libleynet_ffi.a", ["libleynet_ffi.so"]),
        "windows": (("leynet_ffi.lib", ["leynet_ffi.dll", "leynet_ffi.dll.lib"]) if target.endswith("msvc")
                    else ("libleynet_ffi.a", ["leynet_ffi.dll", "libleynet_ffi.dll.a"])),
    }[system(target)]
    files = [(f"lib/{static}", None, False)]
    files += [(f"lib/{name}", None, name.endswith((".dylib", ".so", ".dll"))) for name in shared]
    files += [
        ("lib/pkgconfig/leynet.pc", pkgconfig(target), False),
        ("include/leynet.h", FFI / "include/leynet.h", False),
        ("include/leynet_pkcs11.h", FFI / "include/leynet_pkcs11.h", False),
        ("README.md", FFI / "README.md", False),
    ]
    for folder in ("swift/Sources", "kotlin", "python", "node"):
        for path in sorted((FFI / folder).rglob("*")):
            rel = path.relative_to(FFI)
            if (
                path.is_file()
                and "__pycache__" not in rel.parts
                and "build" not in rel.parts
                and "dist" not in rel.parts
                and path.suffix not in (".pyc", ".pyo", ".node")
            ):
                files.append((rel.as_posix(), path, False))
    files.append(("swift/Package.swift", FFI / "swift/Package.swift", False))
    return files


KINDS = {"tools": (tools, "leynet-daemon", "leynet"), "sdk": (sdk, "leynet-ffi", "leynet-sdk")}


def contents(kind, target, binaries):
    """Everything the archive holds, as {name: (bytes, is a program)}."""
    listing, crate, _ = KINDS[kind]
    result = {}
    for name, source, program in listing(target):
        data = source if isinstance(source, bytes) else (source or binaries / Path(name).name).read_bytes()
        if program and built_for(data) != (system(target), target.split("-")[0]):
            raise ValueError(f"{name} was not built for {target}")
        result[name] = (data, program)
    result["LICENSE"] = ((ROOT / "LICENSE").read_bytes(), False)
    result |= legal(target, crate)
    return result


def legal(target, crate):
    packages = notices.dependencies(target, crate)
    return {notices.NAME: (notices.collect(packages), False),
            notices.BILL: (notices.bill(packages, crate, version()), False)}


def write(files, windows):
    """The same inputs always give the same archive."""
    out = io.BytesIO()
    if windows:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, (data, _) in sorted(files.items()):
                archive.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
        return out.getvalue()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as packed:
        with tarfile.open(fileobj=packed, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, (data, program) in sorted(files.items()):
                item = tarfile.TarInfo(name)
                item.size, item.mode = len(data), 0o755 if program else 0o644
                archive.addfile(item, io.BytesIO(data))
    return out.getvalue()


def publish(folder, name, data):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    with path.open("xb") as file:
        file.write(data)
    with (folder / f"{name}.sha256").open("x", newline="\n") as file:
        file.write(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target")
    parser.add_argument("--kind", choices=KINDS, action="append", help="defaults to both")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    try:
        windows = system(args.target) == "windows"
        base = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
        binaries = base / args.target / "release"
        for kind in args.kind or KINDS:
            files = contents(kind, args.target, binaries)
            name = f"{KINDS[kind][2]}-{version()}-{args.target}.{'zip' if windows else 'tar.gz'}"
            print(publish(args.out, name, write(files, windows)))
    except (OSError, ValueError) as error:
        sys.exit(f"Could not package {args.target}: {error}")


if __name__ == "__main__":
    main()

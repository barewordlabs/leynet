#!/usr/bin/env python3
"""Zero-dependency PEP 427 binary wheel builder for LeyNet Python bindings.

Bundles `leynet/*.py`, `leynet/py.typed`, and `libleynet_ffi.{dylib,so,dll}`
inside `leynet/lib/` alongside `LICENSE`, `THIRD_PARTY_NOTICES.txt`, and
`sbom.cdx.json`. Produces `leynet-<version>-py3-none-<platform_tag>.whl` +
`.sha256`.

Uses only the Python standard library (`zipfile`, `hashlib`, `base64`, `tomllib`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import tomllib
import zipfile

import notices
import package

ROOT = Path(__file__).resolve().parents[2]
PY_DIR = ROOT / "crates/leynet-ffi/python"

TARGET_TO_WHEEL_TAG = {
    "aarch64-apple-darwin": ("macosx_12_0_arm64", "libleynet_ffi.dylib"),
    "x86_64-apple-darwin": ("macosx_12_0_x86_64", "libleynet_ffi.dylib"),
    "x86_64-unknown-linux-gnu": ("manylinux_2_{minor}_x86_64", "libleynet_ffi.so"),
    "aarch64-unknown-linux-gnu": ("manylinux_2_{minor}_aarch64", "libleynet_ffi.so"),
    "x86_64-pc-windows-msvc": ("win_amd64", "leynet_ffi.dll"),
    "aarch64-pc-windows-msvc": ("win_arm64", "leynet_ffi.dll"),
}


def wheel_platform(target: str, library: bytes) -> str:
    if package.built_for(library) != (package.system(target), target.split("-")[0]):
        raise ValueError(f"library does not match {target}")
    tag = TARGET_TO_WHEEL_TAG[target][0]
    if target.endswith("-linux-gnu"):
        # A newer build host can introduce requirements beyond the supported floor.
        return tag.format(minor=max(28, package.glibc_minor(library)))
    return tag


def detect_host_target() -> str:
    machine = platform.machine().lower()
    arch = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
    if sys.platform == "darwin":
        return f"{arch}-apple-darwin"
    if sys.platform.startswith("linux"):
        return f"{arch}-unknown-linux-gnu"
    if sys.platform == "win32":
        return f"{arch}-pc-windows-msvc"
    raise SystemExit(f"FAIL: unsupported host platform {sys.platform}/{machine}")


def workspace_version() -> str:
    return tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"][
        "version"
    ]


def record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded}"


def build_metadata(ver: str) -> bytes:
    readme = (PY_DIR / "README.md").read_text(encoding="utf-8")
    lines = [
        "Metadata-Version: 2.1",
        "Name: leynet",
        f"Version: {ver}",
        "Summary: Zero-dependency native Python ctypes bindings for LeyNet's application FFI",
        "Home-page: https://github.com/barewordlabs/leynet",
        "Author: Bareword Labs",
        "License: MIT",
        "Project-URL: Homepage, https://github.com/barewordlabs/leynet",
        "Project-URL: Repository, https://github.com/barewordlabs/leynet",
        "Project-URL: Documentation, https://github.com/barewordlabs/leynet/tree/main/crates/leynet-ffi/python#readme",
        "Project-URL: Issues, https://github.com/barewordlabs/leynet/issues",
        "Project-URL: Changelog, https://github.com/barewordlabs/leynet/blob/main/CHANGELOG.md",
        "Requires-Python: >=3.10",
        "Classifier: Development Status :: 4 - Beta",
        "Classifier: Intended Audience :: Developers",
        "Classifier: License :: OSI Approved :: MIT License",
        "Classifier: Operating System :: MacOS",
        "Classifier: Operating System :: POSIX :: Linux",
        "Classifier: Operating System :: Microsoft :: Windows",
        "Classifier: Programming Language :: Python :: 3",
        "Classifier: Programming Language :: Python :: 3.10",
        "Classifier: Programming Language :: Python :: 3.11",
        "Classifier: Programming Language :: Python :: 3.12",
        "Classifier: Programming Language :: Python :: 3.13",
        "Classifier: Programming Language :: Python :: 3.14",
        "Classifier: Topic :: System :: Networking",
        "Description-Content-Type: text/markdown",
        "",
        readme,
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_wheel_file(tag: str) -> bytes:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: leynet-package-python-wheel\n"
        "Root-Is-Purelib: false\n"
        f"Tag: py3-none-{tag}\n"
    ).encode("utf-8")


def locate_library(target: str, lib_name: str, lib_dir: Path | None, profile: str) -> Path:
    if lib_dir is not None:
        candidate = lib_dir.expanduser().resolve() / lib_name
        if not candidate.is_file():
            raise SystemExit(f"FAIL: {lib_name} not found in {lib_dir}")
        return candidate

    target_root = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    candidates = [
        target_root / target / profile / lib_name,
        target_root / profile / lib_name,
        target_root / ("debug" if profile == "release" else "release") / lib_name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    checked = ", ".join(str(c) for c in candidates)
    raise SystemExit(
        f"FAIL: could not locate {lib_name} (checked: {checked}). "
        "Run `cargo build --release --locked -p leynet-ffi` first."
    )


def verify_wheel(wheel_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="leynet-wheel-verify-") as tmp:
        tmp_path = Path(tmp)
        with zipfile.ZipFile(wheel_path, "r") as zf:
            names = set(zf.namelist())
            record_name = next(n for n in names if n.endswith(".dist-info/RECORD"))
            record_lines = zf.read(record_name).decode("utf-8").splitlines()
            recorded: dict[str, tuple[str, str]] = {}
            for line in record_lines:
                rel, digest, size = line.split(",", 2)
                recorded[rel] = (digest, size)
            for name in names:
                assert name in recorded, f"{name} missing from RECORD"
                if name == record_name:
                    continue
                data = zf.read(name)
                exp_digest, exp_size = recorded[name]
                assert exp_digest == record_hash(data), f"RECORD hash mismatch for {name}"
                assert exp_size == str(len(data)), f"RECORD size mismatch for {name}"
            zf.extractall(tmp_path)

        script = """
import os, threading
from pathlib import Path
import leynet
from leynet import Access, Network, version
from leynet._native import get_lib

assert version() == "leynet/v1"
lib_path = Path(get_lib()._name).resolve()
expected_root = Path(leynet.__file__).resolve().parent / "lib"
assert expected_root in lib_path.parents, f"expected bundled lib under {expected_root}, got {lib_path}"

with Network(os.urandom(32), "com.example.wheel.verify") as a, Network(os.urandom(32), "com.example.wheel.verify") as b:
    code = a.invite(Access.FULL)
    accepted = []
    t = threading.Thread(target=lambda: accepted.append(a.accept()), daemon=True)
    t.start()
    owner_id = b.pair(code)
    t.join(timeout=15.0)
    assert not t.is_alive() and len(accepted) == 1
    assert a.snapshot()["id"] == owner_id
    a.shutdown()
    b.shutdown()
print("VERIFIED_PYTHON_WHEEL:" + str(lib_path))
"""
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("LEYNET_LIB_PATH", "CARGO_TARGET_DIR", "PYTHONPATH")
        }
        env["PYTHONPATH"] = str(tmp_path)
        out = subprocess.check_output(
            [sys.executable, "-c", script],
            cwd=tmp_path,
            env=env,
            text=True,
        )
        assert "VERIFIED_PYTHON_WHEEL:" in out, out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default=None, help="Rust target triple (defaults to host)")
    parser.add_argument("--lib-dir", type=Path, default=None, help="Directory holding libleynet_ffi")
    parser.add_argument("--profile", choices=("release", "debug"), default="release")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--verify", action="store_true", help="Extract and smoke-test the wheel")
    args = parser.parse_args()

    target = args.target or detect_host_target()
    if target not in TARGET_TO_WHEEL_TAG:
        raise SystemExit(f"FAIL: unsupported wheel target `{target}`")
    _, lib_name = TARGET_TO_WHEEL_TAG[target]
    ver = workspace_version()
    lib_path = locate_library(target, lib_name, args.lib_dir, args.profile)
    library = lib_path.read_bytes()
    platform_tag = wheel_platform(target, library)

    dist_info = f"leynet-{ver}.dist-info"
    entries: dict[str, tuple[bytes, int]] = {}

    pkg_src = PY_DIR / "leynet"
    for path in sorted(pkg_src.rglob("*")):
        rel = path.relative_to(PY_DIR)
        if path.is_file() and "__pycache__" not in rel.parts and path.suffix not in (".pyc", ".pyo"):
            entries[rel.as_posix()] = (path.read_bytes(), 0o644)

    entries[f"leynet/lib/{lib_name}"] = (library, 0o755)
    entries[f"{dist_info}/METADATA"] = (build_metadata(ver), 0o644)
    entries[f"{dist_info}/WHEEL"] = (build_wheel_file(platform_tag), 0o644)
    entries[f"{dist_info}/licenses/LICENSE"] = ((ROOT / "LICENSE").read_bytes(), 0o644)

    deps = notices.dependencies(target, "leynet-ffi")
    entries[f"{dist_info}/licenses/{notices.NAME}"] = (notices.collect(deps), 0o644)
    entries[f"{dist_info}/licenses/{notices.BILL}"] = (
        notices.bill(deps, "leynet-ffi", ver),
        0o644,
    )

    record_rows = []
    for name in sorted(entries):
        data, _ = entries[name]
        record_rows.append(f"{name},{record_hash(data)},{len(data)}")
    record_name = f"{dist_info}/RECORD"
    record_rows.append(f"{record_name},,")
    entries[record_name] = (("\n".join(record_rows) + "\n").encode("utf-8"), 0o644)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(entries):
            data, mode = entries[name]
            zi = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o100000 | mode) << 16
            zf.writestr(zi, data)
    wheel_bytes = buf.getvalue()

    args.out.mkdir(parents=True, exist_ok=True)
    wheel_name = f"leynet-{ver}-py3-none-{platform_tag}.whl"
    wheel_path = args.out / wheel_name
    with wheel_path.open("xb") as f:
        f.write(wheel_bytes)
    digest = hashlib.sha256(wheel_bytes).hexdigest()
    with (args.out / f"{wheel_name}.sha256").open("x", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {wheel_name}\n")

    if args.verify:
        verify_wheel(wheel_path)

    print(wheel_path)


if __name__ == "__main__":
    main()

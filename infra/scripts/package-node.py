#!/usr/bin/env python3
"""Zero-dependency relocatable npm tarball packager for `@barewordlabs/leynet` (Node.js).

Compiles `leynet_node.node` with relocatable rpath (`@loader_path` on macOS,
`$ORIGIN` on Linux), bundles `libleynet_ffi.{dylib,so}` right beside it in
`package/build/`, emits strict TypeScript `dist/*.js` + `dist/*.d.ts`, and
writes deterministic `leynet-node-<version>-<target>.tar.gz` + `.sha256`.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

import notices

ROOT = Path(__file__).resolve().parents[2]
NODE_DIR = ROOT / "crates/leynet-ffi/node"


def detect_host_target() -> str:
    machine = platform.machine().lower()
    arch = "aarch64" if machine in ("arm64", "aarch64") else "x86_64"
    if sys.platform == "darwin":
        return f"{arch}-apple-darwin"
    if sys.platform.startswith("linux"):
        return f"{arch}-unknown-linux-gnu"
    if sys.platform == "win32":
        return f"{arch}-pc-windows-msvc"
    raise SystemExit(f"FAIL: unsupported Node package platform {sys.platform}/{machine}")


def workspace_version() -> str:
    return tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"][
        "version"
    ]


def find_tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for fallback in (f"/opt/homebrew/bin/{name}", f"/usr/local/bin/{name}"):
        if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
            return fallback
    raise SystemExit(f"FAIL: required tool `{name}` not found on PATH")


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


def write_deterministic_tgz(files: dict[str, tuple[bytes, bool]]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, (data, executable) in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if executable else 0o644
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def verify_archive(node: str, archive_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="leynet-node-verify-") as tmp:
        tmp_path = Path(tmp)
        with tarfile.open(archive_path, "r:gz") as tar:
            tar.extractall(tmp_path, filter="data")
        pkg = tmp_path / "package"
        entry = pkg / "dist/index.js"
        assert entry.is_file(), "missing package/dist/index.js"
        assert (pkg / "build/leynet_node.node").is_file(), "missing package/build/leynet_node.node"
        assert (pkg / "THIRD_PARTY_NOTICES.txt").is_file()
        assert (pkg / "sbom.cdx.json").is_file()

        script = f"""
import assert from "node:assert/strict";
import {{ randomBytes }} from "node:crypto";
import {{ Access, Network, version }} from {json.dumps(entry.as_uri())};

assert.equal(version(), "leynet/v1");
const a = new Network({{ secret32: randomBytes(32), namespace: "com.example.node.pkg" }});
const b = new Network({{ secret32: randomBytes(32), namespace: "com.example.node.pkg" }});
try {{
  const code = await a.invite(Access.FULL);
  const [guestId, ownerId] = await Promise.all([a.accept(), b.pair(code)]);
  assert.equal(a.snapshot().id, ownerId);
  assert.equal(b.snapshot().id, guestId);
  await a.shutdown();
  await b.shutdown();
  console.log("VERIFIED_NODE_PACKAGE:" + ownerId);
}} finally {{
  a.close();
  b.close();
}}
"""
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("LEYNET_NODE_ADDON", "LEYNET_LIB_PATH", "CARGO_TARGET_DIR")
        }
        out = subprocess.check_output(
            [node, "--input-type=module", "-e", script],
            cwd=tmp_path,
            env=env,
            text=True,
        )
        assert "VERIFIED_NODE_PACKAGE:" in out, out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default=None, help="Rust target triple (defaults to host)")
    parser.add_argument("--lib-dir", type=Path, default=None, help="Directory holding libleynet_ffi")
    parser.add_argument("--profile", choices=("release", "debug"), default="release")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--verify", action="store_true", help="Extract and smoke-test the tarball")
    args = parser.parse_args()

    target = args.target or detect_host_target()
    is_macos = "apple-darwin" in target
    is_windows = "windows" in target
    lib_name = (
        "libleynet_ffi.dylib"
        if is_macos
        else ("leynet_ffi.dll" if is_windows else "libleynet_ffi.so")
    )
    ver = workspace_version()
    node = find_tool("node")
    tsc = find_tool("tsc")
    lib_path = locate_library(target, lib_name, args.lib_dir, args.profile)

    with tempfile.TemporaryDirectory(prefix="leynet-node-stage-") as stage_tmp:
        stage = Path(stage_tmp)
        build_dir = stage / "build"
        dist_dir = stage / "dist"
        build_dir.mkdir()
        staged_lib = build_dir / lib_name
        shutil.copy2(lib_path, staged_lib)
        if is_windows:
            import_lib = lib_path.parent / "leynet_ffi.dll.lib"
            if import_lib.is_file():
                shutil.copy2(import_lib, build_dir / import_lib.name)

        addon_path = build_dir / "leynet_node.node"
        subprocess.run(
            [
                sys.executable,
                str(NODE_DIR / "build.py"),
                "--relocatable",
                "--lib-dir",
                str(build_dir),
                "--out",
                str(addon_path),
                "--node",
                node,
            ],
            cwd=ROOT,
            check=True,
        )

        subprocess.run(
            [
                tsc,
                "-p",
                str(NODE_DIR / "tsconfig.json"),
                "--strict",
                "--outDir",
                str(dist_dir),
            ],
            cwd=ROOT,
            check=True,
        )

        pkg_json = json.loads((NODE_DIR / "package.json").read_text(encoding="utf-8"))
        pkg_json["version"] = ver
        files_field = list(pkg_json.get("files", []))
        for item in ("build", "LICENSE", "THIRD_PARTY_NOTICES.txt", "sbom.cdx.json"):
            if item not in files_field:
                files_field.append(item)
        pkg_json["files"] = files_field

        files: dict[str, tuple[bytes, bool]] = {
            "package/package.json": ((json.dumps(pkg_json, indent=2) + "\n").encode("utf-8"), False),
            "package/README.md": ((NODE_DIR / "README.md").read_bytes(), False),
            "package/LICENSE": ((ROOT / "LICENSE").read_bytes(), False),
            "package/build.py": ((NODE_DIR / "build.py").read_bytes(), True),
            "package/src/addon.c": ((NODE_DIR / "src/addon.c").read_bytes(), False),
            "package/build/leynet_node.node": (addon_path.read_bytes(), True),
            f"package/build/{lib_name}": (staged_lib.read_bytes(), True),
        }

        for path in sorted(dist_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(dist_dir).as_posix()
                files[f"package/dist/{rel}"] = (path.read_bytes(), False)

        for path in sorted((NODE_DIR / "ts").glob("*.ts")):
            files[f"package/ts/{path.name}"] = (path.read_bytes(), False)

        deps = notices.dependencies(target, "leynet-ffi")
        files[f"package/{notices.NAME}"] = (notices.collect(deps), False)
        files[f"package/{notices.BILL}"] = (notices.bill(deps, "leynet-ffi", ver), False)

        archive_bytes = write_deterministic_tgz(files)

    args.out.mkdir(parents=True, exist_ok=True)
    name = f"leynet-node-{ver}-{target}.tar.gz"
    archive_path = args.out / name
    with archive_path.open("xb") as f:
        f.write(archive_bytes)
    digest = hashlib.sha256(archive_bytes).hexdigest()
    with (args.out / f"{name}.sha256").open("x", encoding="utf-8") as f:
        f.write(f"{digest}  {name}\n")

    if args.verify:
        verify_archive(node, archive_path)

    print(archive_path)


if __name__ == "__main__":
    main()

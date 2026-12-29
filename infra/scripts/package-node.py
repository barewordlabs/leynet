#!/usr/bin/env python3
"""Zero-dependency relocatable npm tarball packager for `@barewordlabs/leynet` (Node.js).

npm accepts one tarball per version, so the published package holds the native
code of every released platform. Each platform builds a part first:

    python3 infra/scripts/package-node.py --target TARGET --out parts

A part has `leynet_node.node` with a relocatable rpath (`@loader_path` on macOS,
`$ORIGIN` on Linux), `libleynet_ffi` and their notices in `build/<platform>/`.
Parts are marked private, so npm refuses to publish one by itself. Then join
them into the deterministic `leynet-node-<version>.tar.gz`:

    python3 infra/scripts/package-node.py --merge parts/*.tar.gz

`--check ARCHIVE` installs an archive with npm and pairs two devices.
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
import package

ROOT = Path(__file__).resolve().parents[2]
NODE_DIR = ROOT / "crates/leynet-ffi/node"
PACKAGE = "@barewordlabs/leynet"

# Folder names follow Node's `${process.platform}-${process.arch}`.
PLATFORMS = {
    "aarch64-apple-darwin": "darwin-arm64",
    "x86_64-apple-darwin": "darwin-x64",
    "aarch64-unknown-linux-gnu": "linux-arm64",
    "x86_64-unknown-linux-gnu": "linux-x64",
    "x86_64-pc-windows-msvc": "win32-x64",
}
# Every platform that `.github/workflows/release.yml` builds and checks.
RELEASED = {"darwin-arm64", "linux-arm64", "linux-x64"}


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


def read_archive(path: Path) -> dict[str, tuple[bytes, bool]]:
    files: dict[str, tuple[bytes, bool]] = {}
    with tarfile.open(path, "r:gz") as tar:
        for info in tar:
            parts = info.name.split("/")
            if not info.isfile() or parts[0] != "package" or ".." in parts:
                raise SystemExit(f"FAIL: unexpected entry {info.name} in {path.name}")
            if info.name in files:
                raise SystemExit(f"FAIL: {info.name} appears twice in {path.name}")
            files[info.name] = (tar.extractfile(info).read(), bool(info.mode & 0o100))
    return files


def merge_parts(parts: list[dict[str, tuple[bytes, bool]]]) -> dict[str, tuple[bytes, bool]]:
    """Join one part per released platform. Everything else must be identical."""
    shared: dict[str, tuple[bytes, bool]] | None = None
    native: dict[str, tuple[bytes, bool]] = {}
    seen: set[str] = set()
    for part in parts:
        own = {name: data for name, data in part.items() if name.startswith("package/build/")}
        platforms = {name.split("/")[2] for name in own}
        if len(platforms) != 1:
            raise SystemExit(f"FAIL: expected one platform in a part, found {sorted(platforms)}")
        if platforms & seen:
            raise SystemExit(f"FAIL: two parts for {platforms.pop()}")
        seen |= platforms
        native |= own
        rest = {name: data for name, data in part.items() if name not in own}
        if shared is None:
            shared = rest
        elif rest != shared:
            differ = sorted(n for n in rest.keys() | shared.keys() if rest.get(n) != shared.get(n))
            raise SystemExit(f"FAIL: parts disagree about {', '.join(differ)}")
    if shared is None or seen != RELEASED:
        raise SystemExit(f"FAIL: need parts for {sorted(RELEASED)}, found {sorted(seen)}")
    manifest = json.loads(shared["package/package.json"][0])
    if manifest.pop("private", None) is not True:
        raise SystemExit("FAIL: a part is not marked private")
    shared["package/package.json"] = ((json.dumps(manifest, indent=2) + "\n").encode("utf-8"), False)
    return shared | native


def write_archive(out: Path, name: str, files: dict[str, tuple[bytes, bool]]) -> Path:
    archive_bytes = write_deterministic_tgz(files)
    out.mkdir(parents=True, exist_ok=True)
    archive_path = out / name
    with archive_path.open("xb") as f:
        f.write(archive_bytes)
    digest = hashlib.sha256(archive_bytes).hexdigest()
    with (out / f"{name}.sha256").open("x", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {name}\n")
    return archive_path


def verify_archive(node: str, archive_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="leynet-node-verify-") as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "package.json").write_text('{"private": true}\n', encoding="utf-8")
        subprocess.run(
            [find_tool("npm"), "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund",
             str(archive_path.resolve())],
            cwd=tmp_path,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        pkg = tmp_path / "node_modules" / PACKAGE
        native = pkg / "build" / PLATFORMS[detect_host_target()]
        for path in (pkg / "dist/index.js", native / "leynet_node.node",
                     native / notices.NAME, native / notices.BILL):
            assert path.is_file(), f"missing {path.relative_to(pkg)}"
        for path in (pkg / "dist").glob("*.map"):
            for source in json.loads(path.read_text(encoding="utf-8"))["sources"]:
                assert (path.parent / source).resolve().parent == (pkg / "ts").resolve(), (
                    f"{path.name} points outside the package: {source}")

        script = f"""
import assert from "node:assert/strict";
import {{ randomBytes }} from "node:crypto";
import {{ Access, Network, version }} from {json.dumps(PACKAGE)};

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
    parser.add_argument("--verify", action="store_true", help="Install and smoke-test the tarball")
    parser.add_argument("--merge", nargs="+", type=Path, metavar="PART",
                        help="Join the parts of every released platform")
    parser.add_argument("--check", type=Path, metavar="ARCHIVE",
                        help="Only install and smoke-test an existing tarball")
    args = parser.parse_args()

    if args.check:
        verify_archive(find_tool("node"), args.check)
        print(f"OK: {args.check.name} works on {PLATFORMS[detect_host_target()]}")
        return
    if args.merge:
        files = merge_parts([read_archive(path) for path in args.merge])
        archive_path = write_archive(args.out, f"leynet-node-{workspace_version()}.tar.gz", files)
        if args.verify:
            verify_archive(find_tool("node"), archive_path)
        print(archive_path)
        return

    target = args.target or detect_host_target()
    if target not in PLATFORMS:
        raise SystemExit(f"FAIL: no Node platform for {target}")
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
        # Compile a copy, so source maps point at the packaged ts/ folder and
        # not at a path on this machine.
        shutil.copytree(NODE_DIR / "ts", stage / "ts")
        for item in ("package.json", "tsconfig.json"):
            shutil.copy2(NODE_DIR / item, stage / item)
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
                str(stage / "tsconfig.json"),
                "--strict",
                "--outDir",
                str(dist_dir),
            ],
            cwd=ROOT,
            check=True,
        )

        pkg_json = json.loads((NODE_DIR / "package.json").read_text(encoding="utf-8"))
        pkg_json["version"] = ver
        pkg_json["private"] = True
        files_field = list(pkg_json.get("files", []))
        for item in ("build", "LICENSE"):
            if item not in files_field:
                files_field.append(item)
        pkg_json["files"] = files_field

        native = f"package/build/{PLATFORMS[target]}"
        addon, library = addon_path.read_bytes(), staged_lib.read_bytes()
        for binary in (addon, library):
            if package.built_for(binary) != (package.system(target), target.split("-")[0]):
                raise SystemExit(f"FAIL: Node binary does not match {target}")
            if target.endswith("-linux-gnu") and args.profile == "release":
                package.glibc_minor(binary, maximum=35)
        files: dict[str, tuple[bytes, bool]] = {
            "package/package.json": ((json.dumps(pkg_json, indent=2) + "\n").encode("utf-8"), False),
            "package/README.md": ((NODE_DIR / "README.md").read_bytes(), False),
            "package/LICENSE": ((ROOT / "LICENSE").read_bytes(), False),
            "package/build.py": ((NODE_DIR / "build.py").read_bytes(), True),
            f"{native}/leynet_node.node": (addon, True),
            f"{native}/{lib_name}": (library, True),
        }

        for path in sorted((NODE_DIR / "src").glob("*.[ch]")):
            files[f"package/src/{path.name}"] = (path.read_bytes(), False)

        for path in sorted(dist_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(dist_dir).as_posix()
                files[f"package/dist/{rel}"] = (path.read_bytes(), False)

        for path in sorted((NODE_DIR / "ts").glob("*.ts")):
            files[f"package/ts/{path.name}"] = (path.read_bytes(), False)

        deps = notices.dependencies(target, "leynet-ffi")
        files[f"{native}/{notices.NAME}"] = (notices.collect(deps), False)
        files[f"{native}/{notices.BILL}"] = (notices.bill(deps, "leynet-ffi", ver), False)

    archive_path = write_archive(args.out, f"leynet-node-{ver}-{target}.tar.gz", files)

    if args.verify:
        verify_archive(node, archive_path)

    print(archive_path)


if __name__ == "__main__":
    main()

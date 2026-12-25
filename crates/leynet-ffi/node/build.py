#!/usr/bin/env python3
"""Cross-platform (macOS/Linux/Windows) C build script for the LeyNet Node-API addon.

Compiles `src/addon.c` against Node's `node_api.h` headers and
`crates/leynet-ffi/include/leynet.h`, linking dynamically against `libleynet_ffi`
(or `leynet_ffi.dll.lib` on Windows MSVC). Zero external Python or npm
dependencies are required.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

NODE_DIR = Path(__file__).resolve().parent
FFI_DIR = NODE_DIR.parent
REPO_ROOT = FFI_DIR.parent.parent
INCLUDE_LEYNET = FFI_DIR / "include"
ADDON_SRC_DIR = NODE_DIR / "src"
ADDON_SRCS = [
    ADDON_SRC_DIR / "addon.c",
    ADDON_SRC_DIR / "addon_runtime.c",
    ADDON_SRC_DIR / "addon_callbacks.c",
    ADDON_SRC_DIR / "addon_sync.c",
    ADDON_SRC_DIR / "addon_async.c",
]


def find_node(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).expanduser().resolve()
        if not path.is_file():
            raise SystemExit(f"FAIL: specified node binary not found: {path}")
        return path
    found = shutil.which("node")
    if not found:
        for fallback in ("/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"):
            if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
                found = fallback
                break
    if not found:
        raise SystemExit("FAIL: `node` binary not found on PATH")
    return Path(found).resolve()


def find_node_include_dir(node_bin: Path, explicit: str | None = None) -> Path:
    if explicit:
        path = Path(explicit).expanduser().resolve()
        if not (path / "node_api.h").is_file():
            raise SystemExit(f"FAIL: `node_api.h` not found in --node-include {path}")
        return path

    candidates: list[Path] = []
    env_headers = os.environ.get("NODE_HEADERS_DIR")
    if env_headers:
        p = Path(env_headers).expanduser()
        candidates.extend([p / "include" / "node", p])

    candidates.append(node_bin.parent.parent / "include" / "node")
    candidates.append(node_bin.parent / "include" / "node")

    # Also consult process.execPath in case `node` is a shim (e.g. mise/nvm/asdf).
    node_version: str | None = None
    try:
        proc = subprocess.run(
            [str(node_bin), "-p", "process.execPath + '\\n' + process.versions.node"],
            check=True,
            capture_output=True,
            text=True,
        )
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if lines:
            exec_path = Path(lines[0]).resolve()
            candidates.insert(0, exec_path.parent / "include" / "node")
            candidates.insert(0, exec_path.parent.parent / "include" / "node")
        if len(lines) >= 2:
            node_version = lines[1]
    except (OSError, subprocess.CalledProcessError):
        pass

    if sys.platform == "win32":
        for root_env in ("LOCALAPPDATA", "USERPROFILE"):
            base = os.environ.get(root_env)
            if base and node_version:
                candidates.append(Path(base) / "node-gyp" / "Cache" / node_version / "include" / "node")
                candidates.append(Path(base) / ".node-gyp" / node_version / "include" / "node")
    else:
        candidates.extend(
            [
                Path("/opt/homebrew/include/node"),
                Path("/usr/local/include/node"),
                Path("/usr/include/node"),
            ]
        )

    for candidate in candidates:
        if (candidate / "node_api.h").is_file():
            return candidate

    checked = ", ".join(str(p) for p in candidates)
    raise SystemExit(f"FAIL: could not locate `node_api.h` (checked: {checked})")


def find_node_win_lib(node_bin: Path, node_include: Path, explicit: str | None = None) -> Path:
    if explicit:
        path = Path(explicit).expanduser().resolve()
        if not path.is_file():
            raise SystemExit(f"FAIL: specified --node-lib not found: {path}")
        return path

    candidates: list[Path] = [
        node_bin.parent / "node.lib",
        node_include.parent.parent / "x64" / "node.lib",
        node_include.parent.parent / "arm64" / "node.lib",
        node_include.parent.parent / "win-x64" / "node.lib",
        node_include.parent.parent / "win-arm64" / "node.lib",
        node_include.parent.parent / "node.lib",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    checked = ", ".join(str(p) for p in candidates)
    raise SystemExit(
        f"FAIL: could not locate Windows `node.lib` (checked: {checked}). "
        "Pass --node-lib or install Node.js headers via node-gyp."
    )


def find_lib_dir(explicit: str | None, profile: str) -> Path:
    if sys.platform == "darwin":
        lib_names = ("libleynet_ffi.dylib",)
    elif sys.platform == "win32":
        lib_names = ("leynet_ffi.dll.lib", "libleynet_ffi.dll.a")
    else:
        lib_names = ("libleynet_ffi.so",)

    if explicit:
        path = Path(explicit).expanduser().resolve()
        if not any((path / name).is_file() for name in lib_names):
            raise SystemExit(f"FAIL: {' or '.join(lib_names)} not found in --lib-dir {path}")
        return path

    target_root = Path(os.environ.get("CARGO_TARGET_DIR", REPO_ROOT / "target")).expanduser().resolve()
    candidates = [target_root / profile]
    other = "release" if profile == "debug" else "debug"
    candidates.append(target_root / other)

    for candidate in candidates:
        if any((candidate / name).is_file() for name in lib_names):
            return candidate

    checked = ", ".join(str(c) for c in candidates)
    raise SystemExit(
        f"FAIL: could not locate {'/'.join(lib_names)} (checked: {checked}). "
        "Run `cargo build --locked -p leynet-ffi` first."
    )


def find_cc(explicit: str | None) -> str:
    if explicit:
        return explicit
    env_cc = os.environ.get("CC")
    if env_cc:
        return env_cc
    names = ("cl", "clang-cl", "clang", "gcc") if sys.platform == "win32" else ("cc", "clang", "gcc")
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    raise SystemExit(f"FAIL: no C compiler ({', '.join(names)}) found on PATH")


def build_addon(
    *,
    out_path: Path,
    lib_dir: Path,
    node_include: Path,
    cc: str,
    relocatable: bool = False,
    node_lib: Path | None = None,
) -> Path:
    if not (INCLUDE_LEYNET / "leynet.h").is_file():
        raise SystemExit(f"FAIL: leynet.h missing at {INCLUDE_LEYNET / 'leynet.h'}")
    for src in ADDON_SRCS:
        if not src.is_file():
            raise SystemExit(f"FAIL: addon source missing at {src}")
    src_args = [str(src) for src in ADDON_SRCS]

    out_path = out_path.expanduser().resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if sys.platform == "win32":
        if node_lib is None:
            raise SystemExit("FAIL: Windows builds require node.lib (--node-lib)")
        cc_name = Path(cc).name.lower()
        if cc_name in ("cl", "cl.exe", "clang-cl", "clang-cl.exe"):
            import_lib = lib_dir / "leynet_ffi.dll.lib"
            if not import_lib.is_file():
                raise SystemExit(f"FAIL: missing MSVC import library {import_lib}")
            cmd = [
                cc,
                "/nologo",
                "/LD",
                "/O2",
                "/W3",
                "/WX",
                "/std:c11",
                "/DNAPI_VERSION=8",
                f"/I{node_include}",
                f"/I{INCLUDE_LEYNET}",
                f"/I{ADDON_SRC_DIR}",
                *src_args,
                f"/Fe:{out_path}",
                "/link",
                str(import_lib),
                str(node_lib),
            ]
        else:
            cmd = [
                cc,
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-DNAPI_VERSION=8",
                f"-I{node_include}",
                f"-I{INCLUDE_LEYNET}",
                f"-I{ADDON_SRC_DIR}",
                *src_args,
                "-o",
                str(out_path),
                f"-L{lib_dir}",
                "-lleynet_ffi.dll",
                str(node_lib),
            ]
    else:
        cmd = [
            cc,
            "-std=c11",
            "-O2",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-DNAPI_VERSION=8",
            f"-I{node_include}",
            f"-I{INCLUDE_LEYNET}",
            f"-I{ADDON_SRC_DIR}",
            *src_args,
            "-o",
            str(out_path),
        ]

        if sys.platform == "darwin":
            rpath = "@loader_path" if relocatable else str(lib_dir)
            cmd.extend(
                [
                    "-bundle",
                    "-undefined",
                    "dynamic_lookup",
                    f"-L{lib_dir}",
                    "-lleynet_ffi",
                    f"-Wl,-rpath,{rpath}",
                ]
            )
        elif sys.platform.startswith("linux"):
            rpath = "$ORIGIN" if relocatable else str(lib_dir)
            cmd.extend(
                [
                    "-shared",
                    f"-L{lib_dir}",
                    "-lleynet_ffi",
                    f"-Wl,-rpath,{rpath}",
                ]
            )
        else:
            raise SystemExit(f"FAIL: unsupported build platform for build.py: {sys.platform}")

    print(f"+ {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, check=True)
    size = out_path.stat().st_size
    print(f"Built Node-API addon: {out_path} ({size:,} bytes)", flush=True)
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        default=str(NODE_DIR / "build" / "leynet_node.node"),
        help="Destination path for the compiled .node binary",
    )
    parser.add_argument(
        "--lib-dir",
        default=None,
        help="Directory containing libleynet_ffi.{dylib,so}",
    )
    parser.add_argument(
        "--profile",
        choices=("debug", "release"),
        default="debug",
        help="Cargo target profile to search when --lib-dir is omitted",
    )
    parser.add_argument("--node", default=None, help="Path to node binary")
    parser.add_argument("--node-include", default=None, help="Directory containing node_api.h")
    parser.add_argument("--node-lib", default=None, help="Windows node.lib import library path")
    parser.add_argument("--cc", default=None, help="Path to C compiler")
    parser.add_argument(
        "--relocatable",
        action="store_true",
        help="Use @loader_path (macOS) or $ORIGIN (Linux) rpath for distributable packages",
    )
    args = parser.parse_args()

    node_bin = find_node(args.node)
    node_include = find_node_include_dir(node_bin, args.node_include)
    node_lib = find_node_win_lib(node_bin, node_include, args.node_lib) if sys.platform == "win32" else None
    lib_dir = find_lib_dir(args.lib_dir, args.profile)
    cc = find_cc(args.cc)

    build_addon(
        out_path=Path(args.out),
        lib_dir=lib_dir,
        node_include=node_include,
        cc=cc,
        relocatable=args.relocatable,
        node_lib=node_lib,
    )


if __name__ == "__main__":
    main()

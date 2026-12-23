#!/usr/bin/env python3
"""Generate a Scoop manifest (`bucket/leynet.json`) from release `.sha256` files.

Usage:
    python3 infra/scripts/scoop-manifest.py --dist dist/ --out bucket/leynet.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

WIN_X64_TARGET = "x86_64-pc-windows-msvc"
WIN_ARM64_TARGET = "aarch64-pc-windows-msvc"


def workspace_version() -> str:
    return tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"][
        "version"
    ]


def read_sha256(dist_dir: Path, archive_name: str, *, required: bool) -> str | None:
    path = dist_dir / f"{archive_name}.sha256"
    if not path.is_file():
        if required:
            raise SystemExit(f"FAIL: missing digest file {path}")
        return None
    first = path.read_text(encoding="utf-8").strip().splitlines()[0]
    digest = first.split()[0].lower()
    if not SHA256_RE.match(digest):
        raise SystemExit(f"FAIL: invalid sha256 digest in {path}: {digest!r}")
    return digest


def render_manifest(
    *,
    version: str,
    repo: str,
    win_x64_sha: str,
    win_arm64_sha: str | None = None,
) -> str:
    base = f"https://github.com/{repo}/releases/download/v{version}"
    auto_base = f"https://github.com/{repo}/releases/download/v$version"

    arch: dict[str, dict[str, str]] = {
        "64bit": {
            "url": f"{base}/leynet-{version}-{WIN_X64_TARGET}.zip",
            "hash": win_x64_sha,
        }
    }
    auto_arch: dict[str, dict[str, str]] = {
        "64bit": {
            "url": f"{auto_base}/leynet-$version-{WIN_X64_TARGET}.zip",
        }
    }
    if win_arm64_sha is not None:
        arch["arm64"] = {
            "url": f"{base}/leynet-{version}-{WIN_ARM64_TARGET}.zip",
            "hash": win_arm64_sha,
        }
        auto_arch["arm64"] = {
            "url": f"{auto_base}/leynet-$version-{WIN_ARM64_TARGET}.zip",
        }

    manifest = {
        "version": version,
        "description": "Standalone peer-to-peer mesh, encrypted file transfer, folder sync, and service tunnel CLI",
        "homepage": f"https://github.com/{repo}",
        "license": "MIT",
        "architecture": arch,
        "bin": ["leynet.exe", "leynetd.exe", "leynet-meet.exe"],
        "checkver": {
            "github": f"https://github.com/{repo}",
        },
        "autoupdate": {
            "architecture": auto_arch,
        },
    }
    return json.dumps(manifest, indent=2) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default=None, help="Release version (defaults to Cargo.toml)")
    parser.add_argument("--repo", default="barewordlabs/leynet", help="GitHub owner/repo")
    parser.add_argument("--dist", type=Path, default=None, help="Directory with release .sha256 files")
    parser.add_argument("--win-x64", default=None, help=f"Explicit SHA-256 for {WIN_X64_TARGET}")
    parser.add_argument("--win-arm64", default=None, help=f"Optional SHA-256 for {WIN_ARM64_TARGET}")
    parser.add_argument("--out", type=Path, default=None, help="Output file path (stdout if omitted)")
    args = parser.parse_args()

    ver = args.version or workspace_version()

    if args.win_x64 is not None:
        win_x64 = args.win_x64.strip().lower()
        if not SHA256_RE.match(win_x64):
            raise SystemExit(f"FAIL: invalid sha256 for --win-x64: {win_x64!r}")
    elif args.dist is not None:
        win_x64 = read_sha256(args.dist, f"leynet-{ver}-{WIN_X64_TARGET}.zip", required=True)
        assert win_x64 is not None
    else:
        raise SystemExit(f"FAIL: supply either --dist or --win-x64 for {WIN_X64_TARGET}")

    win_arm64: str | None = None
    if args.win_arm64 is not None:
        win_arm64 = args.win_arm64.strip().lower()
        if not SHA256_RE.match(win_arm64):
            raise SystemExit(f"FAIL: invalid sha256 for --win-arm64: {win_arm64!r}")
    elif args.dist is not None:
        win_arm64 = read_sha256(args.dist, f"leynet-{ver}-{WIN_ARM64_TARGET}.zip", required=False)

    rendered = render_manifest(
        version=ver,
        repo=args.repo,
        win_x64_sha=win_x64,
        win_arm64_sha=win_arm64,
    )
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        print(args.out)
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()

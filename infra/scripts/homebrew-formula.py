#!/usr/bin/env python3
"""Generate a Homebrew formula (`Formula/leynet.rb`) from release `.sha256` files.

Usage:
    python3 infra/scripts/homebrew-formula.py --dist dist/ --out Formula/leynet.rb
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

TARGETS = {
    "darwin_arm64": "aarch64-apple-darwin",
    "darwin_x86_64": "x86_64-apple-darwin",
    "linux_arm64": "aarch64-unknown-linux-musl",
    "linux_x86_64": "x86_64-unknown-linux-musl",
}


def workspace_version() -> str:
    return tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"][
        "version"
    ]


def read_sha256(dist_dir: Path, archive_name: str) -> str:
    path = dist_dir / f"{archive_name}.sha256"
    if not path.is_file():
        raise SystemExit(f"FAIL: missing digest file {path}")
    first = path.read_text(encoding="utf-8").strip().splitlines()[0]
    digest = first.split()[0].lower()
    if not SHA256_RE.match(digest):
        raise SystemExit(f"FAIL: invalid sha256 digest in {path}: {digest!r}")
    return digest


def render_formula(*, version: str, repo: str, digests: dict[str, str]) -> str:
    base = f"https://github.com/{repo}/releases/download/v{version}"
    return f'''class Leynet < Formula
  desc "Standalone peer-to-peer mesh, encrypted file transfer, folder sync, and service tunnel CLI"
  homepage "https://github.com/{repo}"
  version "{version}"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "{base}/leynet-{version}-{TARGETS["darwin_arm64"]}.tar.gz"
      sha256 "{digests["darwin_arm64"]}"
    else
      url "{base}/leynet-{version}-{TARGETS["darwin_x86_64"]}.tar.gz"
      sha256 "{digests["darwin_x86_64"]}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "{base}/leynet-{version}-{TARGETS["linux_arm64"]}.tar.gz"
      sha256 "{digests["linux_arm64"]}"
    else
      url "{base}/leynet-{version}-{TARGETS["linux_x86_64"]}.tar.gz"
      sha256 "{digests["linux_x86_64"]}"
    end
  end

  def install
    bin.install "leynet", "leynetd", "leynet-meet"
    generate_completions_from_executable(bin/"leynet", "completions")
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/leynet --version")
  end
end
'''


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default=None, help="Release version (defaults to Cargo.toml)")
    parser.add_argument("--repo", default="barewordlabs/leynet", help="GitHub owner/repo")
    parser.add_argument("--dist", type=Path, default=None, help="Directory with release .sha256 files")
    for key in TARGETS:
        parser.add_argument(f"--{key.replace('_', '-')}", default=None, help=f"Explicit SHA-256 for {key}")
    parser.add_argument("--out", type=Path, default=None, help="Output file path (stdout if omitted)")
    args = parser.parse_args()

    ver = args.version or workspace_version()
    digests: dict[str, str] = {}
    for key, triple in TARGETS.items():
        explicit = getattr(args, key)
        if explicit is not None:
            digest = explicit.strip().lower()
            if not SHA256_RE.match(digest):
                raise SystemExit(f"FAIL: invalid sha256 for --{key.replace('_', '-')}: {digest!r}")
            digests[key] = digest
        elif args.dist is not None:
            digests[key] = read_sha256(args.dist, f"leynet-{ver}-{triple}.tar.gz")
        else:
            raise SystemExit(
                f"FAIL: supply either --dist or --{key.replace('_', '-')} for {triple}"
            )

    rendered = render_formula(version=ver, repo=args.repo, digests=digests)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        print(args.out)
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()

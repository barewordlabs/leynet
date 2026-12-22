#!/usr/bin/env python3
"""Collect the locked release binaries' dependency notices for one target."""

from collections import defaultdict
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
NAME = "THIRD_PARTY_NOTICES.txt"
PREFIXES = ("license", "copying", "notice", "copyright", "unlicense")


def cargo(*args):
    return subprocess.check_output(["cargo", *args], cwd=ROOT, text=True)


def dependencies(target, crate):
    # Cargo resolves target-specific edges and optional features. Exclude
    # dev tools, build scripts and procedural macros from binary notices.
    tree = cargo("tree", "--locked", "-p", crate, "--all-features",
                 "--target", target, "--edges", "normal,no-proc-macro",
                 "--no-dedupe", "--prefix", "none", "--format", "{p}")
    names = {line.split(" (", 1)[0] for line in tree.splitlines()}
    graph = json.loads(cargo("metadata", "--locked", "--format-version", "1",
                             "--filter-platform", target, "--all-features"))
    packages = {}
    for package in graph["packages"]:
        name = f"{package['name']} v{package['version']}"
        if name not in names:
            continue
        if name in packages:
            raise ValueError(f"ambiguous package source for {name}")
        packages[name] = package
    if names != packages.keys():
        raise ValueError(f"missing metadata for {names - packages.keys()}")
    required = {"leynet-daemon": {"sac", "hydra-raft", "tokio-postgres"}, "leynet-ffi": {"snow", "tokio"}}
    if not required[crate] <= {p["name"] for p in packages.values()}:
        raise ValueError("incomplete release dependency graph")
    return [packages[name] for name in sorted(names)
            if packages[name]["id"] not in graph["workspace_members"]]


def collect(packages):
    # Reuse identical license texts without discarding per-crate attribution.
    texts = defaultdict(list)
    index = []
    for package in packages:
        name = package["name"]
        label = f"{name} v{package['version']}"
        source = package["source"] if package["source"] and package["source"].startswith("git+") else package["repository"]
        root = Path(package["manifest_path"]).parent
        files = {f for f in root.iterdir()
                 if f.is_file() and f.name.lower().startswith(PREFIXES)}
        if package["license_file"]:
            files.add(root / package["license_file"])
        license_id = package["license"] or "see license file"
        # These two framework crates omit the workspace license files.
        # Choose their Apache-2.0 option and share the full Apache text.
        if not files and name in ("objc2-core-foundation", "objc2-system-configuration") and license_id == "Zlib OR Apache-2.0 OR MIT":
            license_id = "Apache-2.0"
            files.add(ROOT / "infra" / "licenses" / "Apache-2.0.txt")
        if not files:
            raise ValueError(f"missing license text for {label}")
        index.append(f"{label} | {license_id} | {source or 'crates.io'}")
        for file in sorted(files):
            text = file.read_text(encoding="utf-8").strip()
            if not text:
                raise ValueError(f"empty license for {label}")
            texts[text].append(f"{label} ({file.name})")
    sections = ["LeyNet third-party notices", "\n".join(index)]
    for text, labels in texts.items():
        sections.append("\n".join(labels) + "\n\n" + text)
    return ("\n\n".join(sections) + "\n").encode()


def main():
    target, crate = sys.argv[1:]
    sys.stdout.buffer.write(collect(dependencies(target, crate)))


if __name__ == "__main__":
    main()

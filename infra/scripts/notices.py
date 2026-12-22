#!/usr/bin/env python3
"""Collect the locked release binaries' dependency notices for one target."""

from collections import defaultdict
import json
from pathlib import Path
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
NAME = "THIRD_PARTY_NOTICES.txt"
PREFIXES = ("license", "copying", "notice", "copyright", "unlicense")


def cargo(*args):
    return subprocess.check_output(["cargo", *args], cwd=ROOT, text=True)


def dependencies(target):
    # Cargo resolves target-specific edges and optional features. Exclude
    # dev tools, build scripts and procedural macros from binary notices.
    tree = cargo("tree", "--locked", "-p", "leynet-daemon", "--all-features",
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
    target, *archives = sys.argv[1:]
    packages = dependencies(target)
    if not {"sac", "hydra-raft", "tokio-postgres"} <= {p["name"] for p in packages}:
        raise ValueError("incomplete release dependency graph")
    expected = collect(packages)
    if not archives:
        sys.stdout.buffer.write(expected)
        return
    with tarfile.open(archives[0], "r:gz") as archive:
        members = [m for m in archive if m.name == NAME]
        if len(members) != 1 or not members[0].isfile() or members[0].size != len(expected):
            raise ValueError("missing or invalid notices in release archive")
        if archive.extractfile(members[0]).read() != expected:
            raise ValueError("archived notices differ from locked dependencies")
    print(f"Verified notices for {len(packages)} packages on {target}")


if __name__ == "__main__":
    main()

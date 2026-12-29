#!/usr/bin/env python3
"""Compile the Kotlin client against the public C library and exercise a live pair."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import kotlin

ROOT = kotlin.ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--profile", choices=["debug", "release"], default="debug")
    source.add_argument("--sdk", type=Path, help="test Kotlin sources and native library from this unpacked SDK")
    parser.add_argument("--target", help="the Cargo target triple, if one was given")
    parser.add_argument("--jar", type=Path, help="keep the tested client classes here")
    args = parser.parse_args()
    if args.jar and args.jar.exists():
        parser.error("use a new file for the jar")
    if args.sdk and args.target:
        parser.error("--target applies only to Cargo builds")
    sdk = args.sdk.resolve() if args.sdk else ROOT / "crates/leynet-ffi"
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    folder = sdk / "lib" if args.sdk else target / (args.target or "") / args.profile
    native = {"darwin": "libleynet_ffi.dylib", "win32": "leynet_ffi.dll"}.get(sys.platform, "libleynet_ffi.so")
    with tempfile.TemporaryDirectory(prefix="leynet-kotlin-") as directory:
        work = Path(directory)
        cp = kotlin.classpath(work)
        library, consumer = work / "leynet.jar", work / "consumer.jar"
        kotlin.client(cp, library, sdk)
        kotlin.build(cp, consumer, ROOT / "infra/scripts/fixtures/Consumer.kt", library)
        # Like a computer whose own encoding is not UTF-8.
        subprocess.run(["java", f"-Djna.library.path={folder}", "-Djna.encoding=US-ASCII",
                        "-cp", os.pathsep.join([str(consumer), str(library), cp]),
                        "ConsumerKt", ROOT / "Cargo.lock", work / "received", folder / native, library],
                       check=True, timeout=90)
        if args.jar:
            args.jar.parent.mkdir(parents=True, exist_ok=True)
            with args.jar.open("xb") as out:
                out.write(library.read_bytes())


if __name__ == "__main__":
    main()

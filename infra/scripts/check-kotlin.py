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
    parser.add_argument("--profile", choices=["debug", "release"], default="debug")
    parser.add_argument("--target", help="the Cargo target triple, if one was given")
    parser.add_argument("--jar", type=Path, help="keep the tested client classes here")
    args = parser.parse_args()
    if args.jar and args.jar.exists():
        parser.error("use a new file for the jar")
    base = Path.home() / "Documents/Developer/leynet"
    base.mkdir(parents=True, exist_ok=True)
    folder = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve() / (args.target or "") / args.profile
    native = {"darwin": "libleynet_ffi.dylib", "win32": "leynet_ffi.dll"}.get(sys.platform, "libleynet_ffi.so")
    with tempfile.TemporaryDirectory(dir=base) as directory:
        work = Path(directory)
        cp = kotlin.classpath(work)
        library, consumer = work / "leynet.jar", work / "consumer.jar"
        kotlin.client(cp, library)
        kotlin.build(cp, consumer, ROOT / "infra/scripts/fixtures/Consumer.kt", library)
        subprocess.run(["java", f"-Djna.library.path={folder}",
                        "-cp", os.pathsep.join([str(consumer), str(library), cp]),
                        "ConsumerKt", ROOT / "Cargo.lock", work / "received", folder / native, library],
                       check=True, timeout=90)
        if args.jar:
            args.jar.parent.mkdir(parents=True, exist_ok=True)
            with args.jar.open("xb") as out:
                out.write(library.read_bytes())


if __name__ == "__main__":
    main()

"""Compile the Kotlin client against the public C library and exercise a live pair."""
import argparse
import shutil
import sys
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
# Kotlin 2.0.21 embeddable compiler, its runtime dependencies, and JNA.
ARTIFACTS = {
    "org.json:json:20250517": "3ea61b2a06e31edf1c91134fe9106b0ebb16628be169f3db75bc7a2b06b45796",
    "org.jetbrains.kotlin:kotlin-compiler-embeddable:2.0.21": "9fa8cdd1de0dccffe154c997d423ec6b5f53cd6d9177e3a77a9b0de03fb1bc81",
    "org.jetbrains.kotlin:kotlin-daemon-embeddable:2.0.21": "b1a0a73c5022f8dd05a638c6b76b2bd7361818a1f3860ff2644133b1dd2bdb03",
    "org.jetbrains.kotlin:kotlin-script-runtime:2.0.21": "9c111f8d08ade455566272d561921adc2b2cb6b7a4ccee38d9829c5e3a1ca6a3",
    "org.jetbrains.kotlin:kotlin-stdlib:2.0.21": "f31cc53f105a7e48c093683bbd5437561d1233920513774b470805641bedbc09",
    "org.jetbrains.kotlin:kotlin-reflect:1.6.10": "3277ac102ae17aad10a55abec75ff5696c8d109790396434b496e75087854203",
    "org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.6.4": "c24c8bb27bb320c4a93871501a7e5e0c61607638907b197aef675513d4c820be",
    "org.jetbrains.intellij.deps:trove4j:1.0.20200330": "c5fd725bffab51846bf3c77db1383c60aaaebfe1b7fe2f00d23fe1b7df0a439d",
    "org.jetbrains:annotations:13.0": "ace2a10dc8e2d5fd34925ecac03e4988b2c0f851650c94b8cef49ba1bd111478",
    "net.java.dev.jna:jna:5.16.0": "3f5233589a799eb66dc2969afa3433fb56859d3d787c58b9bc7dd9e86f0a250c",
}


def artifact(work, key, digest):
    group, artifact_id, version = key.split(":")
    name = f"{artifact_id}-{version}.jar"
    cache = Path.home() / ".gradle/caches/modules-2/files-2.1" / group / artifact_id / version
    jar = next(cache.glob(f"*/{name}"), work / name)
    if not jar.exists():
        prefix = "https://repo.maven.apache.org/maven2"
        url = f"{prefix}/{group.replace('.', '/')}/{artifact_id}/{version}/{name}"
        with urllib.request.urlopen(url, timeout=60) as response:
            jar.write_bytes(response.read())
    if hashlib.sha256(jar.read_bytes()).hexdigest() != digest:
        raise RuntimeError(f"Wrong checksum for {name}")
    return str(jar)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, help="write a tested local SDK to a fresh directory")
    args = parser.parse_args()
    base = args.sdk.resolve().parent if args.sdk else Path.home() / "Documents/Developer/leynet"
    if args.sdk and args.sdk.exists():
        parser.error("use a new output directory")
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=base) as directory:
        work = Path(directory)
        cp = os.pathsep.join(artifact(work, key, digest) for key, digest in ARTIFACTS.items())
        target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve() / "debug"
        jar = work / "consumer.jar"
        library = work / "leynet.jar"
        compiler = ["java", "-cp", cp, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
                    "-no-stdlib", "-no-reflect", "-Werror", "-jvm-target", "17"]
        subprocess.run([*compiler, "-cp", cp, "-d", library, ROOT / "crates/leynet-ffi/kotlin/LeyNet.kt"],
                       check=True, timeout=180)
        native = {"darwin": "libleynet_ffi.dylib", "win32": "leynet_ffi.dll"}.get(sys.platform, "libleynet_ffi.so")
        if args.sdk:
            sdk = work / "sdk"
            if sys.platform == "darwin":
                names = subprocess.check_output(["otool", "-D", target / "libleynet_ffi.dylib"],
                                                text=True).splitlines()
                if names[-1] != "@rpath/libleynet_ffi.dylib":
                    raise RuntimeError("Build the relocatable LeyNet library before packaging")
            sdk.mkdir()
            source = ROOT / "crates/leynet-ffi"
            for path in [library, target / native, ROOT / "LICENSE", source / "README.md"]:
                shutil.copy2(path, sdk)
            shutil.copytree(source / "include", sdk / "include")
            shutil.copytree(source / "swift/Sources", sdk / "swift/Sources")
            shutil.copy2(source / "swift/Package.swift", sdk / "swift")
            files = sorted(path for path in sdk.rglob("*") if path.is_file())
            (sdk / "SHA256SUMS").write_text("".join(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(sdk).as_posix()}\n"
                for path in files))
            target = sdk
            library = sdk / "leynet.jar"
        cp = str(library) + os.pathsep + cp
        subprocess.run([*compiler, "-cp", cp, "-d", jar, ROOT / "infra/scripts/fixtures/Consumer.kt"],
                       check=True, timeout=180)
        subprocess.run(["java", f"-Djna.library.path={target}", "-cp", str(jar) + os.pathsep + cp,
                        "ConsumerKt", ROOT / "Cargo.lock", work / "received", target / native, library],
                       check=True, timeout=90)
        if args.sdk:
            sdk.rename(args.sdk)
            print("Local SDK verified with the JVM consumer", args.sdk)


if __name__ == "__main__":
    main()

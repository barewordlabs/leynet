"""Shared Kotlin build steps: pinned compiler artifacts and the client classes."""
import hashlib
import os
from pathlib import Path
import subprocess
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


def classpath(work):
    return os.pathsep.join(artifact(work, key, digest) for key, digest in ARTIFACTS.items())


def build(cp, output, source, *extra):
    sources = [str(source)] if isinstance(source, (str, Path)) else [str(s) for s in source]
    subprocess.run(["java", "-cp", cp, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
                    "-no-stdlib", "-no-reflect", "-Werror", "-jvm-target", "17",
                    "-cp", os.pathsep.join([*map(str, extra), cp]), "-d", output, *sources],
                   check=True, timeout=180)


def client(cp, output):
    build(cp, output, sorted((ROOT / "crates/leynet-ffi/kotlin").glob("*.kt")))

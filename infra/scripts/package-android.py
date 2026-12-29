#!/usr/bin/env python3
"""Build the Android library (AAR) and its Maven metadata.

Needs the Android NDK in ANDROID_NDK_HOME, Java 17 and these Rust targets:

    rustup target add aarch64-linux-android x86_64-linux-android

Writes a small Maven repository. Point Gradle at it and depend on
dev.bareword:leynet:VERSION@aar plus the dependencies in the POM.
"""
import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import zipfile

import kotlin
import notices
import package

ROOT = package.ROOT
API = 26
ABIS = {"aarch64-linux-android": "arm64-v8a", "x86_64-linux-android": "x86_64"}
GROUP, NAME = "dev.bareword", "leynet"
MANIFEST = f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.bareword.leynet">
    <uses-sdk android:minSdkVersion="{API}"/>
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>
</manifest>
"""
# JNA finds these classes and callbacks by name.
KEEP = """-keep class com.sun.jna.** { *; }
-keep class dev.bareword.leynet.** { *; }
-dontwarn java.awt.**
"""
DEPENDENCIES = [("net.java.dev.jna", "jna", kotlin.JNA_VERSION, "aar"),
                ("org.jetbrains.kotlin", "kotlin-stdlib", "2.0.21", "jar"),
                ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.6.4", "jar")]


def libraries(ndk):
    host = {"Darwin": "darwin-x86_64", "Linux": "linux-x86_64", "Windows": "windows-x86_64"}[platform.system()]
    tools = ndk / "toolchains/llvm/prebuilt" / host / "bin"
    if not tools.is_dir():
        sys.exit(f"No NDK compiler in {tools}")
    env = dict(os.environ, ANDROID_NDK_HOME=str(ndk))
    for target in ABIS:
        clang = tools / (f"{target}{API}-clang" + (".cmd" if os.name == "nt" else ""))
        key = target.replace("-", "_")
        env |= {f"CC_{key}": str(clang), f"AR_{key}": str(tools / "llvm-ar"),
                f"CARGO_TARGET_{key.upper()}_LINKER": str(clang),
                # Android 15 devices can use 16 KiB pages.
                f"CARGO_TARGET_{key.upper()}_RUSTFLAGS": "-C link-arg=-Wl,-z,max-page-size=16384"}
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "leynet-ffi", "--lib",
                    *(arg for target in ABIS for arg in ("--target", target))], cwd=ROOT, env=env, check=True)
    base = Path(env.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    result = {}
    for target, abi in ABIS.items():
        data = (base / target / "release/libleynet_ffi.so").read_bytes()
        if package.built_for(data) != ("linux", target.split("-")[0]):
            sys.exit(f"The library for {abi} has the wrong processor")
        result[f"jni/{abi}/libleynet_ffi.so"] = data
    return result


def pom():
    dependencies = "".join(
        f"<dependency><groupId>{group}</groupId><artifactId>{name}</artifactId>"
        f"<version>{version}</version><type>{kind}</type></dependency>"
        for group, name, version, kind in DEPENDENCIES)
    return (
        '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
        f"<groupId>{GROUP}</groupId><artifactId>{NAME}</artifactId><version>{package.version()}</version>"
        "<packaging>aar</packaging>"
        "<name>LeyNet Android SDK</name>"
        "<description>Embeddable encrypted peer-to-peer mesh and transport library for Android</description>"
        "<url>https://github.com/barewordlabs/leynet</url>"
        "<licenses><license><name>MIT License</name>"
        "<url>https://opensource.org/licenses/MIT</url></license></licenses>"
        "<developers><developer><name>Bareword Labs</name>"
        "<email>hello@barewordlabs.com</email>"
        "<organization>Bareword Labs</organization>"
        "<organizationUrl>https://github.com/barewordlabs</organizationUrl>"
        "</developer></developers>"
        "<scm><connection>scm:git:git://github.com/barewordlabs/leynet.git</connection>"
        "<developerConnection>scm:git:ssh://github.com/barewordlabs/leynet.git</developerConnection>"
        "<url>https://github.com/barewordlabs/leynet</url></scm>"
        f"<dependencies>{dependencies}</dependencies></project>\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", type=Path, help="new Maven repository directory")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("use a new output directory")
    ndk = os.environ.get("ANDROID_NDK_HOME")
    if not ndk:
        parser.error("set ANDROID_NDK_HOME")
    files = libraries(Path(ndk))
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        kotlin.client(kotlin.classpath(work), work / "classes.jar")
        files["classes.jar"] = (work / "classes.jar").read_bytes()
    files |= {"AndroidManifest.xml": MANIFEST.encode(), "proguard.txt": KEEP.encode(), "R.txt": b"",
              "LICENSE": (ROOT / "LICENSE").read_bytes(),
              notices.NAME: notices.collect(notices.dependencies("aarch64-linux-android", "leynet-ffi"))}
    data = package.write({name: (value, False) for name, value in files.items()}, True)
    folder = args.output / GROUP.replace(".", "/") / NAME / package.version()
    stem = f"{NAME}-{package.version()}"
    path = package.publish(folder, f"{stem}.aar", data)
    package.publish(folder, f"{stem}.pom", pom().encode())
    with zipfile.ZipFile(path) as archive:
        if archive.testzip():
            sys.exit("The archive is damaged")
    print(path)


if __name__ == "__main__":
    main()

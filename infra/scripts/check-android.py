#!/usr/bin/env python3
"""Check live delivery and cold recovery from an AAR on Android."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess as sp
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile

import kotlin
from mobile_lab import LabError, run, sha256

PACKAGE = "org.example.leynetsmoke"
INSTRUMENTATION = PACKAGE + ".Smoke"
ANDROID = "{http://schemas.android.com/apk/res/android}"
API = 35
PAGE_IMAGES = {4096: "default", 16384: "google_apis_ps16k"}


def build(aar, sdk, abi, work, package):
    tools = sdk / f"build-tools/{API}.0.0"
    android = sdk / f"platforms/android-{API}/android.jar"
    jna_aar = kotlin.artifact(work, kotlin.JNA, kotlin.JNA_AAR_SHA256, extension="aar")
    print(f"JNA Android AAR {kotlin.JNA_VERSION} SHA-256: {kotlin.JNA_AAR_SHA256}", flush=True)
    cp = kotlin.classpath(work)
    runtime = [p for p in cp.split(os.pathsep)
               if Path(p).name.startswith(("kotlin-stdlib-", "kotlinx-coroutines-core-jvm-"))]
    library, jna, fixture = (work / name for name in ("leynet.jar", "jna.jar", "smoke.jar"))
    with zipfile.ZipFile(aar) as leynet, zipfile.ZipFile(jna_aar) as bridge:
        library.write_bytes(leynet.read("classes.jar"))
        jna.write_bytes(bridge.read("classes.jar"))
        native = {name: source.read(f"jni/{abi}/{name}") for name, source in
                  [("libleynet_ffi.so", leynet), ("libjnidispatch.so", bridge)]}
        manifest = ET.fromstring(leynet.read("AndroidManifest.xml"))
    # Carry the AAR's minimum SDK and permissions into the test application.
    manifest.set("package", package)
    minimum = manifest.find("uses-sdk").attrib[ANDROID + "minSdkVersion"]
    ET.SubElement(manifest, "application", {ANDROID + "extractNativeLibs": "true"})
    ET.SubElement(manifest, "instrumentation", {ANDROID + "name": INSTRUMENTATION,
                                                ANDROID + "targetPackage": package})
    manifest_path = work / "AndroidManifest.xml"
    ET.register_namespace("android", ANDROID[1:-1])
    ET.ElementTree(manifest).write(manifest_path, encoding="utf-8")

    kotlin.build(cp, fixture, Path(__file__).with_name("fixtures") / "Android.kt", android, library)
    sp.run([tools / "d8", "--lib", android, "--min-api", minimum, "--output", work,
            fixture, library, jna, *runtime], check=True, timeout=120)
    # ADB's push install uses the local APK basename on the device.
    unsigned, aligned, signed = (work / f"{name}.apk" for name in ("unsigned", "aligned", package))
    sp.run([tools / "aapt2", "link", "-I", android, "--manifest", manifest_path,
            "--target-sdk-version", str(API), "-o", unsigned], check=True, timeout=30)
    with zipfile.ZipFile(unsigned, "a", compression=zipfile.ZIP_DEFLATED) as app:
        for path in sorted(work.glob("classes*.dex")):
            app.write(path, path.name)
        for name, contents in native.items():
            app.writestr(f"lib/{abi}/{name}", contents)
    sp.run([tools / "zipalign", "-f", "4", unsigned, aligned], check=True, timeout=30)
    # Android requires an APK signature. Generate a disposable key for this run.
    key = work / "smoke.p12"
    sp.run(["keytool", "-genkeypair", "-storetype", "PKCS12", "-keystore", key,
            "-storepass", "local-only", "-alias", "smoke", "-dname", "CN=LeyNet Smoke",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "2"], check=True, timeout=30)
    sp.run([tools / "apksigner", "sign", "--ks", key, "--ks-pass", "pass:local-only",
            "--out", signed, aligned], check=True, timeout=30)
    return signed


def console_port():
    for port in range(5584, 5553, -2):
        with socket.socket() as console, socket.socket() as transport:
            try:
                console.bind(("127.0.0.1", port))
                transport.bind(("127.0.0.1", port + 1))
            except OSError:
                continue
            return port
    raise RuntimeError("No free Android emulator port pair")


@contextmanager
def emulator(sdk, abi, image_tag, work):
    image = f"system-images;android-{API};{image_tag};{abi}"
    state = work / "android"
    avds = state / "avd"
    avds.mkdir(parents=True)
    env = dict(os.environ, ANDROID_HOME=str(sdk), ANDROID_SDK_ROOT=str(sdk),
               ANDROID_USER_HOME=str(state), ANDROID_EMULATOR_HOME=str(state), ANDROID_AVD_HOME=str(avds),
               ADB_USB="0", ADB_MDNS="0")
    env.pop("ADB_SERVER_SOCKET", None)
    env.pop("ANDROID_SERIAL", None)
    env.pop("ADB_VENDOR_KEYS", None)
    name = "LeyNet_" + uuid.uuid4().hex
    manager = sdk / "cmdline-tools/latest/bin/avdmanager"
    sp.run([manager, "create", "avd", "--name", name, "--package", image], input="no\n",
           text=True, env=env, check=True, timeout=60)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        server_port = str(reservation.getsockname()[1])
    env["ANDROID_ADB_SERVER_PORT"] = server_port
    server = [sdk / "platform-tools/adb", "-P", server_port]
    port = console_port()

    def adb(*args, timeout=20, check=True):
        return sp.run([*server, "-s", f"emulator-{port}", *args], env=env, timeout=timeout,
                      check=check, capture_output=True, text=True)

    sp.run([*server, "start-server"], env=env, check=True, timeout=20)
    try:
        launch = [sdk / "emulator/emulator", "-avd", name, "-port", str(port),
                  "-no-window", "-no-audio", "-no-boot-anim", "-no-snapshot", "-gpu", "swiftshader"]
        process = sp.Popen(launch, env=env, stdout=sp.DEVNULL, stderr=sp.STDOUT)
        try:
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline and process.poll() is None:
                boot = adb("shell", "getprop", "sys.boot_completed", check=False)
                if boot.returncode == 0 and boot.stdout.strip() == "1":
                    break
                time.sleep(1)
            else:
                status = process.poll()
                detail = "boot timeout" if status is None else f"exit status {status}"
                raise RuntimeError(f"The disposable emulator did not boot ({detail})")
            if process.poll() is not None or adb("emu", "avd", "name").stdout.splitlines() != [name, "OK"]:
                raise RuntimeError("ADB did not identify the disposable emulator")
            fingerprint = adb("shell", "getprop", "ro.build.fingerprint").stdout.strip()
            print(f"Android emulator {abi}: {fingerprint}", flush=True)
            yield adb
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except sp.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=15)
    finally:
        sp.run([*server, "kill-server"], env=env, check=True, timeout=20)


def exercise(adb, package, user):
    for phase in ("stage", "resume"):
        result = adb("shell", "am", "instrument", *user, "-w", "-r", "-e", "phase", phase,
                     f"{package}/{INSTRUMENTATION}", timeout=90).stdout.splitlines()
        terminal = [row for row in result if row.startswith(("INSTRUMENTATION_RESULT:",
                                                             "INSTRUMENTATION_CODE:",
                                                             "INSTRUMENTATION_FAILED:"))]
        if terminal != [f"INSTRUMENTATION_RESULT: confirmation={phase}", "INSTRUMENTATION_CODE: -1"]:
            raise LabError(f"Android instrumentation did not confirm {phase} and a successful exit")
        if phase == "stage":
            print("Verified exclusive storage, pairing and 65536 live bytes, then staged 65536 bytes", flush=True)
            adb("shell", "am", "force-stop", *user, package)
            stopped = adb("shell", "pidof", package, check=False)
            if stopped.returncode != 1 or stopped.stdout.strip() or stopped.stderr.strip():
                raise LabError("Could not confirm that the Android stage process stopped")
        else:
            print("Verified 65536 recovered bytes and their receipt after restart, plus a byte-checked file transfer", flush=True)


def physical_device(sdk, serial):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,254}", serial) or serial.lower().startswith("emulator-"):
        raise LabError("Provide the exact ADB serial of a physical Android device")
    bridge = sdk / "platform-tools/adb"
    devices = run("ADB device discovery", [bridge, "devices", "-l"]).stdout.splitlines()
    matches = [fields for line in devices if (fields := line.split()) and fields[0] == serial]
    if len(matches) != 1 or matches[0][1:2] != ["device"]:
        raise LabError("The selected Android device is absent, ambiguous, offline or unauthorized")
    transports = [value.split(":", 1)[1] for value in matches[0][2:] if value.startswith("transport_id:")]
    if len(transports) != 1 or not re.fullmatch(r"[1-9][0-9]*", transports[0]):
        raise LabError("ADB did not identify the Android device transport")

    def adb(*args, timeout=20, check=True):
        # The transport ID pins the explicitly selected connection until it disconnects.
        return run("ADB " + " ".join(str(arg) for arg in args[:2]),
                   [bridge, "-t", transports[0], *args], timeout=timeout, expected=(0,) if check else (0, 1))

    def prop(name):
        return adb("shell", "getprop", name).stdout.strip()

    if any(prop(name) not in ("", "0") for name in ("ro.boot.qemu", "ro.kernel.qemu")):
        raise LabError("The selected Android device reports emulator properties")
    hardware = prop("ro.hardware").lower()
    if not hardware or any(name in hardware for name in ("goldfish", "ranchu", "cuttlefish", "cutf")):
        raise LabError("ADB could not confirm physical Android hardware")
    abi = next((value for value in prop("ro.product.cpu.abilist").split(",")
                if value in ("arm64-v8a", "x86_64")), None)
    api = prop("ro.build.version.sdk")
    user = adb("shell", "am", "get-current-user").stdout.strip()
    if not abi or not re.fullmatch(r"[1-9][0-9]{1,2}", api) or not re.fullmatch(r"[0-9]+", user):
        raise LabError("The selected Android device did not report a supported ABI, API and active user")
    return adb, abi, int(api), ("--user", user)


def verify_installed(adb, user, package, digest):
    paths = adb("shell", "pm", "path", *user, package).stdout.splitlines()
    match = re.fullmatch(r"package:(/data/app/[A-Za-z0-9_~+./=-]+/base\.apk)", paths[0]) if len(paths) == 1 else None
    if not match or ".." in match[1].split("/"):
        raise LabError(f"Could not identify the installed Android fixture {package}")
    reported = adb("shell", "sha256sum", match[1]).stdout.split()
    if reported != [digest, match[1]]:
        raise LabError(f"The APK on the device differs from the generated fixture {package}")


def page_size(adb, expected):
    reported = adb("shell", "getconf", "PAGE_SIZE").stdout.strip()
    if reported not in {str(size) for size in PAGE_IMAGES}:
        raise LabError("Android did not report a supported kernel page size")
    size = int(reported)
    if expected is not None and size != expected:
        raise LabError(f"Android kernel page size is {size} bytes, expected {expected}")
    return size


def install_and_exercise(adb, apk, package, user, digest, api):
    packages = adb("shell", "pm", "list", "packages", "-u", *user, package).stdout.splitlines()
    if packages:
        raise LabError(f"The Android fixture identifier {package} is already in use or could not be checked")
    # Android 9 made replacement the default and added an explicit opt-out.
    no_replace = ("-R",) if api >= 28 else ()
    try:
        installed = adb("install", "--no-streaming", *no_replace, *user, apk, timeout=90).stdout.splitlines()
        if "Success" not in installed:
            raise LabError("The package manager did not confirm installation")
        verify_installed(adb, user, package, digest)
    except LabError as error:
        raise LabError(f"{error}. Installation ownership is unconfirmed for {package}") from None
    try:
        exercise(adb, package, user)
    finally:
        # Recheck ownership before uninstall, including on stage/resume failure.
        verify_installed(adb, user, package, digest)
        removed = adb("shell", "pm", "uninstall", *user, package, timeout=60)
        if removed.stdout.strip() != "Success":
            raise LabError(f"Android did not confirm removal of the fixture {package}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aar", type=Path, help="LeyNet AAR produced by package-android.py")
    parser.add_argument("--sdk", type=Path, default=Path(os.environ.get("ANDROID_HOME") or
                        os.environ.get("ANDROID_SDK_ROOT") or Path.home() / "Library/Android/sdk"))
    parser.add_argument("--device-serial", help="install, exercise and remove a fresh test APK on this physical ADB device")
    parser.add_argument("--page-size", choices=PAGE_IMAGES, type=int,
                        help="require this kernel page size in bytes and select the corresponding emulator image")
    args = parser.parse_args()
    sdk, aar = args.sdk.resolve(), args.aar.resolve()
    if aar.suffix != ".aar" or not aar.is_file():
        parser.error("provide an existing LeyNet AAR")
    artifacts = Path.home() / "Documents/Developer/leynet"
    artifacts.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="android-smoke-", dir=artifacts) as directory:
            work = Path(directory)
            snapshot = Path(shutil.copyfile(aar, work / "leynet.aar"))
            print(f"LeyNet AAR SHA-256: {sha256(snapshot)}", flush=True)
            package = f"{PACKAGE}.trial{uuid.uuid4().hex}"
            if args.device_serial is not None:
                adb, abi, api, user = physical_device(sdk, args.device_serial)
                size = page_size(adb, args.page_size)
                print(f"Android device mode: physical (API {api}, {abi}, {size}-byte pages)", flush=True)
                apk = build(snapshot, sdk, abi, work, package)
                digest = sha256(apk)
                print(f"Android test APK SHA-256: {digest}", flush=True)
                install_and_exercise(adb, apk, package, user, digest, api)
                print("Physical Android qualification passed and the test app was removed", flush=True)
            else:
                abi = {"arm64": "arm64-v8a", "aarch64": "arm64-v8a", "x86_64": "x86_64"}.get(platform.machine())
                if not abi:
                    parser.error("use an arm64 or x86_64 emulator host")
                expected = args.page_size or 4096
                image_tag = PAGE_IMAGES[expected]
                if not (sdk / f"system-images/android-{API}/{image_tag}/{abi}").is_dir():
                    parser.error(f"install 'system-images;android-{API};{image_tag};{abi}' in {sdk}")
                apk = build(snapshot, sdk, abi, work, package)
                with emulator(sdk, abi, image_tag, work) as adb:
                    size = page_size(adb, expected)
                    print(f"Android device mode: emulator (API {API}, {abi}, {size}-byte pages)", flush=True)
                    install_and_exercise(adb, apk, package, ("--user", "0"), sha256(apk), API)
    except LabError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

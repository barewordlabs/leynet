#!/usr/bin/env python3
"""Run the desktop consumer matrix against one packaged LeyNet SDK."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile

import notices
import package
from native_platform import executable_here, host_cpu

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
ABI = "leynet/v1"
PYTHON_CASES = (
    "test_samples",
    "test_version_status_names_and_abi_struct_sizes",
    "test_pairing_channels_rpc_file_transfer_and_lifecycle",
    "test_full_ffi_parity_groups_topics_review_recovery_reducers_and_policy",
    "test_asyncio_pairing_channels_rpc_file_and_cancellation",
    "test_asyncio_nobody_joins_after_accept_or_review_is_cancelled",
    "test_callback_fault_injection_and_gc_teardown_zero_leak",
)
NODE_CASES = (
    "the addon loads for this platform and never from the working directory",
    "async pairing, channels (64 KiB + queue/flush), streaming RPC, file transfer, events, and shutdown",
    "full FFI parity: review/confirm, groups, durable topics, reducers, recovery, transfer control, and policy",
    "adversarial: close() on a network, a channel, a group, a call or a watch ends the calls that wait on it",
    "adversarial: parallel worker_threads load addon and terminate abruptly mid-wait without crashing",
    "adversarial: throwing & malformed KeyStore and Extensions fail closed without leaking bridges",
)
INTEROP = (
    "[interop] paired Python owner",
    "[interop] verified bidirectional 64 KiB encrypted LNC1 channel exchange",
    "[interop] verified 256 KiB file transfer Python -> Node.js",
    "[interop] verified 192 KiB file transfer Node.js -> Python",
    "[interop] verified cross-language streaming RPC (Node.js -> Python)",
    "OK: Python ctypes, Node.js/TypeScript native bindings, and live Python <-> Node.js interop passed.",
)
LANES = ("native-abi", "python", "node", "python-node", "c", "swift", "kotlin-jvm")
SEPARATE_ARTIFACTS = {
    "static-link": "consumers in this matrix link the shared library",
    "python-wheel": "use package-python-wheel.py --verify for the wheel",
    "npm": "use package-node.py --verify for the npm distribution",
    "ios": "use check-ios.py with its Apple platform artifacts",
    "android": "use check-android.py with its Android platform artifacts",
    "wasm": "use package-wasm.py --verify for the WebAssembly package",
    "secure-enclave": "requires the physical wrapping-key fixture in check-consumers.py",
    "pkcs11": "requires the separate token adapter fixture in check-consumers.py",
}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def archive_info(path):
    match = re.fullmatch(
        r"leynet-sdk-(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?)-"
        r"((?:aarch64|x86_64)-[a-z0-9_-]+)(\.tar\.gz|\.zip)", path.name,
    )
    if not match:
        raise ValueError("expected a leynet-sdk-VERSION-TARGET archive")
    version, target, suffix = match.groups()
    system = package.system(target)
    if (system == "windows") != (suffix == ".zip"):
        raise ValueError("archive format does not match its release target")
    return version, target, system, suffix


def extract(snapshot, root, expected, suffix):
    seen = set()

    def store(name, is_file, stream):
        # Package inventory supplies the complete allowlist before any path is written.
        if name in seen or name not in expected or not is_file:
            raise ValueError(f"unexpected, duplicate or non-regular SDK member {name!r}")
        seen.add(name)
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with stream() as source, path.open("xb") as output:
            shutil.copyfileobj(source, output)

    if suffix == ".zip":
        with zipfile.ZipFile(snapshot) as archive:
            for member in archive.infolist():
                kind = stat.S_IFMT(member.external_attr >> 16)
                store(member.orig_filename, not member.is_dir() and kind in (0, stat.S_IFREG),
                      lambda: archive.open(member))
    else:
        with tarfile.open(snapshot, "r|gz") as archive:
            for member in archive:
                store(member.name, member.isfile(), lambda: archive.extractfile(member))
    if expected - seen:
        raise ValueError(f"missing SDK members: {', '.join(sorted(expected - seen))}")


def stage_archive(path, work):
    version, target, system, suffix = archive_info(path)
    snapshot = work / path.name
    shutil.copyfile(path, snapshot)
    digest = sha256(snapshot)
    sidecar = path.with_name(path.name + ".sha256")
    if sidecar.read_bytes() != f"{digest}  {path.name}\n".encode():
        raise ValueError("archive checksum sidecar does not match")
    expected = package.sdk(target)
    sdk = work / "sdk"
    extract(snapshot, sdk, {entry[0] for entry in expected} | {"LICENSE", notices.NAME, notices.BILL}, suffix)
    bill = json.loads((sdk / notices.BILL).read_bytes())
    try:
        component = bill["metadata"]["component"]
    except (KeyError, TypeError) as error:
        raise ValueError("SDK SBOM is missing its component") from error
    if not isinstance(component, dict) or (component.get("name"), component.get("version")) != ("leynet-ffi", version):
        raise ValueError("SDK SBOM component does not match archive version")
    native, = [name for name, _, program in expected if program]
    library = sdk / native
    with library.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as binary:
        if package.built_for(binary) != (system, target.split("-")[0]):
            raise ValueError("shared library architecture does not match archive target")
    return sdk, library, {
        "name": path.name, "version": version, "target": target, "sha256": digest,
        "shared_library": native, "shared_library_sha256": sha256(library),
        "header_sha256": sha256(sdk / "include/leynet.h"),
    }


def stage_fixtures(work):
    names = (
        "check-scripting.py", "check-consumers.py", "check-kotlin.py", "kotlin.py", "leynet-doctor.py",
        "process_line.py",
        "fixtures/sockets.c", "fixtures/Consumer.kt", "fixtures/main.swift", "fixtures/fanout.c",
        "fixtures/inventory.c", "fixtures/isolation.c", "fixtures/lifecycle.c", "fixtures/messages.c",
        "fixtures/peer.c", "fixtures/guide.c",
    )
    fixture_root = work / "consumer"
    harness = fixture_root / "infra/scripts"
    for name in names:
        path = harness / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SCRIPTS / name, path)
    payload = fixture_root / "Cargo.lock"
    shutil.copyfile(ROOT / "Cargo.lock", payload)
    fingerprints = {name: sha256(harness / name) for name in names}
    fingerprints["Cargo.lock"] = sha256(payload)
    return harness, fingerprints


def clean_env(work):
    # Keep toolchain selection and pinned dependency access. Use a fresh home
    # and omit language, compiler, and dynamic loader injection variables.
    variables = (
        "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "JAVA_HOME", "DEVELOPER_DIR",
        "NODE_HEADERS_DIR", "LEYNET_KOTLIN_OFFLINE", "SSL_CERT_FILE", "SSL_CERT_DIR",
        "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy",
    )
    environment = {name: os.environ[name] for name in variables if name in os.environ}
    for name in ("NODE_HEADERS_DIR", "LEYNET_KOTLIN_OFFLINE"):
        if name in environment:
            environment[name] = str(Path(environment[name]).expanduser().resolve())
    home, scratch = work / "home", work / "tmp"
    home.mkdir()
    scratch.mkdir()
    environment.update(
        PATH=os.pathsep.join(item for item in os.get_exec_path() if Path(item).is_absolute()),
        HOME=str(home), USERPROFILE=str(home), TEMP=str(scratch), TMP=str(scratch), TMPDIR=str(scratch),
        PYTHONNOUSERSITE="1", PYTHONUTF8="1", PYTHONUNBUFFERED="1",
        JDK_JAVA_OPTIONS=f'-Djava.io.tmpdir="{scratch}"',
    )
    return environment


def execute(command, cwd, env, timeout):
    # A failed harness may have started C, Python, Node or JVM child processes.
    # Bound its whole session and reap the owned process group on POSIX.
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                              stdout=output, stderr=subprocess.STDOUT,
                              start_new_session=os.name == "posix") as process:
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                if os.name == "posix":
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                else:
                    process.kill()
                process.wait()
                raise ValueError(f"consumer exceeded {timeout} seconds") from None
        output.seek(0)
        return code, output.read().decode("utf-8", errors="replace").replace("\r\n", "\n")


def verdict(status, detail, evidence=()):
    return {"status": status, "detail": detail, "evidence": list(evidence)}


def recorded(required, present, complete=True):
    missing = [entry for entry in required if not present(entry)]
    if missing:
        return verdict("FAIL", "missing successful evidence", missing)
    if not complete:
        return verdict("FAIL", "suite ended with failures or skipped tests")
    return verdict("PASS", "required behavior exercised", required)


def python_verdict(output):
    # unittest may print a description or a sample's stdout before the status.
    cases = set()
    parts = re.split(r"^(test_[a-z0-9_]+) \([^\n]+\)", output, flags=re.MULTILINE)
    for name, text in zip(parts[1::2], parts[2::2]):
        lines = text.split("\n------", 1)[0].strip().splitlines()
        if lines and (lines[-1] == "ok" or lines[-1].endswith("... ok")):
            cases.add(name)
    complete = bool(re.search(r"^Ran [1-9]\d* tests? in [^\n]+\n\nOK\r?$", output, re.MULTILINE))
    return recorded(PYTHON_CASES, cases.__contains__, complete)


def node_verdict(output):
    cases = set(re.findall(r"^ok \d+ - ([^\n]+)$", output, re.MULTILINE))
    cases.update(re.findall(r"^✔ (.+) \([0-9.]+ms\)$", output, re.MULTILINE))
    totals = dict(re.findall(r"^[#ℹ] (tests|pass|fail|cancelled|skipped|todo) (\d+)$", output, re.MULTILINE))
    complete = (int(totals.get("tests", "0")) > 0 and totals.get("tests") == totals.get("pass") and
                all(totals.get(key) == "0" for key in ("fail", "cancelled", "skipped", "todo")))
    return recorded(NODE_CASES, cases.__contains__, complete)


def markers(output, required, complete):
    lines = [line.lstrip() for line in output.splitlines()]
    return recorded(required, lambda item: any(line.startswith(item) for line in lines), complete)


def consumer_summary(output, swift):
    # Fanout runs twice, with separate normal and constrained workloads.
    required = ["guide", "messages", "inventory", "isolation", "fanout", "fanout", "lifecycle", "host"]
    if swift:
        required.append("swift")
    lines = output.splitlines()
    completed = [line.removeprefix("Consumer passed ") for line in lines if line.startswith("Consumer passed ")]
    return (sorted(completed) == sorted(required)
            and lines[-1:] == [f"All {len(required)} consumer checks passed"])


ABI_PROBE = r"""
import ctypes
import ctypes.util
from pathlib import Path
import re
import subprocess
import sys

sdk, library, expected = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
sys.path.insert(0, str(sdk / "python"))
import leynet
from leynet import _native

if (Path(leynet.__file__).resolve() != sdk / "python/leynet/__init__.py"
        or Path(_native.__file__).resolve() != sdk / "python/leynet/_native.py"):
    raise SystemExit("Python binding was loaded outside the SDK")
native = _native.get_lib()
if sys.platform == "win32":
    loaded = ctypes.create_unicode_buffer(32768)
    module_path = ctypes.WinDLL("kernel32").GetModuleFileNameW
    module_path.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
    module_path.restype = ctypes.c_uint32
    size = module_path(native._handle, loaded, len(loaded))
    if not 0 < size < len(loaded):
        raise SystemExit("could not query the loaded LeyNet DLL")
    actual = Path(loaded.value)
else:
    class DlInfo(ctypes.Structure):
        _fields_ = [("filename", ctypes.c_char_p), ("base", ctypes.c_void_p),
                    ("symbol", ctypes.c_char_p), ("address", ctypes.c_void_p)]

    info = DlInfo()
    libdl = ctypes.util.find_library("dl") if sys.platform.startswith("linux") else None
    dladdr = ctypes.CDLL(libdl).dladdr
    dladdr.argtypes = [ctypes.c_void_p, ctypes.POINTER(DlInfo)]
    dladdr.restype = ctypes.c_int
    if not dladdr(ctypes.cast(native.leynet_version, ctypes.c_void_p), ctypes.byref(info)):
        raise SystemExit("could not query the loaded LeyNet library")
    actual = Path(info.filename.decode(sys.getfilesystemencoding()))
if not actual.samefile(library) or leynet.version() != expected:
    raise SystemExit("unexpected LeyNet ABI or library path")
if sys.platform == "darwin":
    install_name = subprocess.check_output(["otool", "-D", library], text=True).splitlines()[-1]
    if install_name != f"@rpath/{library.name}":
        raise SystemExit("LeyNet dylib install name does not use the staged rpath")
header = (sdk / "include/leynet.h").read_text(encoding="utf-8")
header = re.sub(r"/\*.*?\*/", "", header, flags=re.S)
symbols = set(re.findall(r"^[A-Za-z_][^;\n()]*\b(leynet_[a-z0-9_]+)\s*\(", header, re.M))
required = {"leynet_version", "leynet_network_create", "leynet_host_create", "leynet_call_cancel"}
if required - symbols:
    raise SystemExit("the SDK header is missing required public declarations")
missing = sorted(name for name in symbols if not hasattr(native, name))
if missing:
    raise SystemExit(f"missing public ABI exports: {', '.join(missing)}")
print(f"ABI {expected}: resolved {len(symbols)} header symbols from the staged library")
"""

PYTHON_SUITE = """
import sys
import unittest
sys.path.insert(0, sys.argv[1])
unittest.main(module=None, argv=["sdk", "discover", "-s", sys.argv[1] + "/tests", "-v"])
"""


def run_lane(name, command, cwd, env, timeout, assess):
    print(f"RUN     {name}", flush=True)
    try:
        code, output = execute(command, cwd, env, timeout)
    except (OSError, ValueError) as error:
        return {name: verdict("FAIL", str(error))}
    rows = assess(output, code)
    failed = any(row["status"] == "FAIL" for row in rows.values())
    if failed or code:
        print(f"--- {name} (exit {code}) ---\n{output}", file=sys.stderr, flush=True)
    return rows


def consumers(harness, sdk, library, python, cwd, env, rows):
    path = env["PATH"]
    env = env | {"LEYNET_LIB_PATH": str(library)}
    abi_probe = [python, "-I", "-B", "-c", ABI_PROBE, sdk, library, ABI]
    result = run_lane("native-abi", abi_probe, cwd, env, 45,
                      lambda out, code: {"native-abi": markers(out, (f"ABI {ABI}:",), code == 0)})
    rows.update(result)
    if rows["native-abi"]["status"] != "PASS":
        return

    def packaged(script):
        return [python, "-B", harness / script, "--sdk", sdk]

    jobs = []
    if sys.platform == "win32":
        for name in ("node", "python-node", "c"):
            rows[name] = verdict("NOT RUN", "the desktop consumer fixture needs POSIX sockets")
    else:
        missing = [tool for tool in ("node", "tsc", "cc") if not shutil.which(tool, path=path)]
        if missing:
            rows["node"] = verdict("FAIL", "missing tools", missing)
            rows["python-node"] = verdict("FAIL", "Node consumer prerequisites unavailable", missing)
        else:
            jobs.append(("scripting", packaged("check-scripting.py"), 360,
                         lambda out, code: {
                             "python": python_verdict(out), "node": node_verdict(out),
                             "python-node": markers(out, INTEROP, code == 0),
                         }))
        host_markers = ("Consumer passed guide", "jobs=", "phase 0 writer 0 median", "3 peers recovered,",
                        "9 peers recovered,", "Verified one durable stream after 132 epochs",
                        '{"round_trips": 512')
        swift_markers = ("Swift profile round trip and rejection passed",
                         "Swift paired channels, roster changes, service, independent stream and file receipt passed",
                         "Swift to C to Swift files verified")

        def assess_c(out, code):
            complete = code == 0 and consumer_summary(out, sys.platform == "darwin")
            result = {"c": markers(out, host_markers, complete)}
            if sys.platform == "darwin":
                result["swift"] = markers(out, swift_markers, complete)
            return result

        jobs.append(("c", packaged("check-consumers.py"), 360, assess_c))
    if sys.platform != "darwin":
        rows["swift"] = verdict("NOT RUN", "the desktop Swift fixture requires macOS")
    if "node" in rows:
        jobs.append(("python", [python, "-I", "-B", "-c", PYTHON_SUITE, sdk / "python"], 240,
                     lambda out, code: {"python": python_verdict(out) if code == 0
                                        else verdict("FAIL", "Python suite exited unsuccessfully")}))
    if shutil.which("java", path=path):
        kotlin_done = "Kotlin JVM pairing, adapters, recovery, stream labels, deadlines, file receipt and lifecycle passed"
        jobs.append(("kotlin-jvm", packaged("check-kotlin.py"), 1200,
                     lambda out, code: {"kotlin-jvm": markers(out, (kotlin_done,), code == 0)}))
    else:
        rows["kotlin-jvm"] = verdict("FAIL", "missing java (JDK 17 or newer required)")
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [(name, pool.submit(run_lane, name, command, cwd, env, timeout, assess))
                   for name, command, timeout, assess in jobs]
        for name, future in futures:
            result = future.result()
            rows.update(result)
            if name == "scripting" and name in result:
                failure = rows.pop(name)
                for lane in ("python", "node", "python-node"):
                    rows[lane] = failure
            if name == "c" and sys.platform == "darwin" and "swift" not in result:
                rows["swift"] = verdict("FAIL", "the shared C/Swift harness did not complete")


def same_host(target):
    return executable_here(target) and host_cpu(platform.system()) == target.split("-")[0]


def check(path):
    report = {"schema": 1, "host": f"{platform.system()} {platform.machine()}", "archive": path.name,
              "tools": {"python": sys.executable}, "lanes": {}}
    rows = report["lanes"]
    rows.update({name: verdict("NOT RUN", reason) for name, reason in SEPARATE_ARTIFACTS.items()})
    with tempfile.TemporaryDirectory(prefix="leynet-sdk-matrix-") as folder:
        work = Path(folder).resolve()
        try:
            sdk, library, identity = stage_archive(path, work)
            report["archive"] = identity
            rows["archive"] = verdict("PASS", "checksum, inventory, SBOM version and shared library target verified")
            if not same_host(identity["target"]):
                report["result"] = "NOT RUN"
                for lane in LANES:
                    rows[lane] = verdict("NOT RUN", f"needs a native {identity['target']} host")
                return report
            env = clean_env(work)
            for tool in ("cc", "node", "tsc", "swiftc", "java"):
                report["tools"][tool] = shutil.which(tool, path=env["PATH"])
            harness, report["fixtures"] = stage_fixtures(work)
            isolated = work / "python"
            venv.EnvBuilder(with_pip=False).create(isolated)
            python = isolated / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            consumers(harness, sdk, library, python, harness.parents[1], env, rows)
            if sha256(library) != identity["shared_library_sha256"]:
                rows["native-abi"] = verdict("FAIL", "staged shared library changed during consumer tests")
        except (OSError, ValueError, EOFError, tarfile.TarError, zipfile.BadZipFile,
                subprocess.SubprocessError) as error:
            rows["setup" if "archive" in rows else "archive"] = verdict("FAIL", str(error))
        for lane in LANES:
            rows.setdefault(lane, verdict("NOT RUN", "SDK verification or ABI preflight did not complete"))
    report["result"] = "FAIL" if any(row["status"] == "FAIL" for row in rows.values()) else "PASS"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="desktop SDK package with an adjacent .sha256 file")
    parser.add_argument("--report", type=Path, help="write a JSON report to a new file")
    args = parser.parse_args()
    report = check(args.archive)
    for name, row in report["lanes"].items():
        print(f"{row['status']:7} {name}: {row['detail']}")
        if row["status"] == "FAIL":
            for item in row["evidence"]:
                print(f"          {item}")
    if args.report:
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    return {"PASS": 0, "FAIL": 1, "NOT RUN": 2}[report["result"]]


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Build the C library and exercise it from C, Swift and PKCS #11 clients."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FFI = ROOT / "crates/leynet-ffi"
FIXTURES = ROOT / "infra/scripts/fixtures"
LIBRARY = "libleynet_ffi." + ("dylib" if sys.platform == "darwin" else "so")


def build(profile):
    """Return the directory that holds the library, after checking it can move."""
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    release = ["--release"] if profile == "release" else []
    sp.run(["cargo", "build", "--locked", "-p", "leynet-ffi", "--lib", *release], cwd=ROOT, check=True)
    folder = target / profile
    if sys.platform == "darwin":
        names = sp.check_output(["otool", "-D", folder / LIBRARY], text=True).splitlines()
        if names[-1] != "@rpath/" + LIBRARY:
            raise RuntimeError("the library must be relocatable")
    return folder


class Consumers:
    def __init__(self, tmp, library, sanitize=False, sdk=FFI):
        self.sdk = sdk
        self.tmp = tmp
        self.library = library
        self.sanitize = sanitize

    def compile(self, name, *flags, output=None, libraries=()):
        binary = self.tmp / (output or name)
        san_flags = (
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            if self.sanitize
            else []
        )
        sp.run(["cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", *san_flags,
                *flags, "-I", self.sdk / "include", FIXTURES / f"{name}.c", "-L", self.library, "-lleynet_ffi",
                # GNU ld only looks in libraries that come after their users.
                *libraries, "-Wl,-rpath," + str(self.library), "-o", binary], check=True)
        return binary

    def guide(self):
        # Compile the exact first C block from the SDK the consumer received.
        readme = (self.sdk / "README.md").read_text(encoding="utf-8")
        code = readme.split("```c\n", 1)[1].split("\n```", 1)[0]
        (self.tmp / "send_document.h").write_text(code + "\n", encoding="utf-8")
        sp.run([self.compile("guide", "-I", self.tmp)], check=True, timeout=100)

    def messages(self):
        sp.run([self.compile("messages")], check=True, timeout=75)

    def inventory(self):
        sp.run([self.compile("inventory")], check=True, timeout=75)

    def isolation(self):
        sp.run([self.compile("isolation"), self.tmp / "paired"], check=True, timeout=120)

    def fanout(self, flags, peers, count, commits):
        binary = self.compile("fanout", *flags, output=f"fanout-{peers}")
        rounds = [json.loads(line) for line in sp.check_output([binary], timeout=120).splitlines()]
        if len(rounds) != count or any(r["commits"] != commits or r["peers"] != peers
                                      or r["verified_bytes"] != peers * 8192 for r in rounds):
            raise RuntimeError("recovery lost payloads or failed to coalesce commits")
        print(peers, "peers recovered,", commits, "commits per pass, ms", [r["ms"] for r in rounds])

    def lifecycle(self, generations):
        sp.run([self.compile("lifecycle"), self.tmp / "topic", str(generations)],
               check=True, timeout=60 + generations)
        profile = json.loads((self.tmp / "topic-successor/network.json").read_bytes())
        streams = profile["lifecycle"]["streams"]
        if (profile["format_version"] != 1 or profile.get("jobs") or len(streams) != 1
                or next(iter(streams.values()))["epoch"] != generations - 1):
            raise RuntimeError("writer retirement lost a counter or left completed work in the live queue")
        print(f"Verified one durable stream after {generations} epochs and owner succession")

    def pkcs11(self):
        flags, libraries = (sp.check_output(["pkg-config", kind, "p11-kit-1", "openssl"], text=True).split()
                            for kind in ("--cflags", "--libs"))
        sp.run([self.compile("pkcs11", *flags, libraries=libraries)], check=True, timeout=75)
        print("Verified PKCS #11 adapter with a software token double")

    def host(self, round_trips):
        """Two processes exchange packets through the lower-level host."""
        peer = self.compile("peer")

        def profiles(identity, value=""):
            lines = sp.check_output([peer, str(identity), value], timeout=10).decode().splitlines()
            return json.loads(lines[0]), lines[1]

        view, saved = profiles(81)
        if json.loads(saved)["format_version"] != 1 or profiles(81, saved) != (view, saved):
            raise RuntimeError("a saved profile did not reopen unchanged")
        doctor = [sys.executable, ROOT / "infra/scripts/leynet-doctor.py", "--json"]
        output = sp.check_output(doctor, input=json.dumps(view).encode(), timeout=10)
        report = json.loads(output)
        if (report["summary"]["running"] or not report["actions"]
                or any(view[key].encode() in output for key in ("id", "card", "address"))):
            raise RuntimeError("unexpected diagnostic or identifying metadata in report")

        cards = [view, profiles(82)[0]]
        sockets = [socket.socket(type=socket.SOCK_DGRAM) for _ in range(2)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        ports = [sock.getsockname()[1] for sock in sockets]
        for sock in sockets:
            sock.close()
        children = []
        try:
            for i in range(2):
                contact = dict(name="remote", card=cards[1-i]["card"], endpoint=f"127.0.0.1:{ports[1-i]}")
                profile = json.loads(saved)
                profile["networks"][0]["peers"] = [contact]
                children.append(sp.Popen(
                    [peer, str(81+i), json.dumps(profile), json.dumps(dict(port=ports[i])),
                     cards[0]["address"], cards[1]["address"], str(1-i), str(round_trips)],
                    stdout=sp.PIPE))
            times = sorted(map(float, children[0].communicate(timeout=45 + round_trips * .1)[0].split()))
            if children[0].returncode or children[1].wait(timeout=15) or len(times) != round_trips:
                raise RuntimeError("packet verification failed")
            print(json.dumps(dict(round_trips=round_trips, packet_bytes=1024, p50_ms=times[round_trips//2],
                                  p99_ms=times[int(round_trips*.99)], max_ms=times[-1])))
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait()

    def swift_client(self, fixture, output):
        source = self.sdk / "swift/Sources"
        sp.run(["swiftc", "-I", source / "CLeyNet", "-L", self.library, "-lleynet_ffi", "-Xlinker", "-rpath",
                "-Xlinker", self.library, *sorted((source / "LeyNet").glob("*.swift")),
                FIXTURES / fixture, "-o", output], check=True)

    def secure_enclave(self):
        """Run the mobile lifecycle client on a physical Mac with transient wrapping keys."""
        client = self.tmp / "wrapped-consumer"
        stores = self.tmp / "mobile"
        stores.mkdir(mode=0o700)
        self.swift_client("Mobile.swift", client)
        for step in ("stage", "resume"):
            sp.run([client, step, stores], check=True, timeout=90)

    def swift(self):
        """Check the Swift client, then pass a file from Swift to C and back."""
        client = self.tmp / "swift-consumer"
        self.swift_client("main.swift", client)
        sp.run([client], check=True, timeout=75)
        owner = self.compile("messages", output="transfer-owner")
        for n in range(5):
            files = self.tmp / f"transfer-{n}"
            files.mkdir()
            data = secrets.token_bytes(131109)
            (files / "input").write_bytes(data)
            reader, writer = os.pipe()
            with os.fdopen(reader, "rb") as pipe:
                try:
                    child = sp.Popen([owner, str(writer), files / "c"], pass_fds=(writer,))
                finally:
                    os.close(writer)
                try:
                    sp.run([client, files / "input", files / "swift"], stdin=pipe, check=True, timeout=75)
                    if child.wait(timeout=10):
                        raise RuntimeError("C transfer failed")
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.wait()
            if (files / "c").read_bytes() != data or (files / "swift").read_bytes() != data:
                raise RuntimeError("file changed in transit")
        print("Swift to C to Swift files verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--profile", choices=["debug", "release"], default="debug")
    source.add_argument("--sdk", type=Path, help="use only this unpacked SDK for headers, bindings and library")
    parser.add_argument("--secure-enclave", action="store_true", help="also test wrapping on a physical Mac")
    parser.add_argument("--pkcs11", action="store_true", help="needs p11-kit and OpenSSL headers")
    parser.add_argument("--sanitize", action="store_true", help="compile and run C consumers under ASan + UBSan")
    parser.add_argument("--extended-topics", action="store_true", help="2,048 writer generations")
    parser.add_argument("--round-trips", type=int, default=512)
    args = parser.parse_args()
    if args.secure_enclave and sys.platform != "darwin":
        parser.error("--secure-enclave needs a physical Mac")
    os.umask(0o077)
    if args.sanitize:
        os.environ.setdefault("ASAN_OPTIONS", "detect_leaks=0:halt_on_error=1")
        os.environ.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
    with tempfile.TemporaryDirectory(prefix="leynet-consumers-") as folder:
        if args.sdk:
            sdk = args.sdk.resolve()
            library = sdk / "lib"
            for required in (sdk / "include/leynet.h", library / LIBRARY):
                if not required.is_file():
                    parser.error(f"missing SDK file {required}")
        else:
            sdk, library = FFI, build(args.profile)
        run = Consumers(Path(folder), library, sanitize=args.sanitize, sdk=sdk)
        checks = [
            (run.guide,), (run.messages,), (run.inventory,), (run.isolation,),
            (run.fanout, [], 3, 5, 2), (run.fanout, ["-DCONSTRAINED"], 9, 2, 4),
            (run.lifecycle, 2048 if args.extended_topics else 132), (run.host, args.round_trips),
        ]
        if args.secure_enclave:
            checks.append((run.secure_enclave,))
        if args.pkcs11:
            checks.append((run.pkcs11,))
        if sys.platform == "darwin" and not args.sanitize:
            checks.append((run.swift,))
        # Every check has its own processes, ports and files.
        with ThreadPoolExecutor(4) as pool:
            jobs = [(check[0].__name__, pool.submit(*check)) for check in checks]
        failed = [(name, job.exception()) for name, job in jobs if job.exception()]
        for name, error in failed:
            print(f"FAIL {name}: {error}", file=sys.stderr)
        if failed:
            sys.exit(1)
        for name, _ in jobs:
            print(f"Consumer passed {name}")
        print("All", len(jobs), "consumer checks passed")


if __name__ == "__main__":
    main()

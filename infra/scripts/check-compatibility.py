"""Run an actual mixed-binary relay rollout on loopback with private disposable state."""
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess as sp
import tempfile
import time
import sys

ROOT = Path(__file__).resolve().parents[2]
BASE = "751db8b29ca7f6d15f34a0a645fec134d5c54cb7"


def build(source, dest):
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    sp.run(["cargo", "build", "--manifest-path", source / "Cargo.toml", "--locked",
            "-p", "leynet-daemon", "--features", "raft", "--bin", "leynetd"],
           cwd=ROOT, env=dict(os.environ, CARGO_TARGET_DIR=str(target)), check=True)
    shutil.copy2(target / "debug/leynetd", dest)


def consumer(source, dest):
    """Compile against the historical C header on both sides of the upgrade."""
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    sp.run(["cargo", "build", "--manifest-path", source / "Cargo.toml", "--locked",
            "-p", "leynet-ffi", "--lib"], cwd=ROOT,
           env=dict(os.environ, CARGO_TARGET_DIR=str(target)), check=True)
    dest.mkdir()
    lib = "libleynet_ffi." + ("dylib" if sys.platform == "darwin" else "so")
    shutil.copy2(target / "debug" / lib, dest / lib)
    args = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-I", dest.parent / "previous/crates/leynet-ffi/include", ROOT / "infra/scripts/fixtures/peer.c",
            "-L", dest, "-lleynet_ffi", "-Wl,-rpath," + str(dest), "-o", dest / "peer"]
    sp.run(args, check=True)
    binary = dest / "peer"
    if sys.platform == "darwin":
        if source == ROOT:
            names = sp.check_output(["otool", "-D", dest / lib], text=True).splitlines()
            if names[-1] != "@rpath/" + lib:
                raise RuntimeError("Current SDK must be relocatable")
        # The legacy library used an absolute install name. Verify actual
        # binding in a fresh process before trusting any rollout results.
        env = dict(peer_environment(binary), DYLD_PRINT_LIBRARIES="1")
        trace = sp.run([binary, "81", "[]"], env=env, check=True, timeout=10,
                       stdout=sp.DEVNULL, stderr=sp.PIPE, text=True).stderr
        paths = [line for line in trace.splitlines() if line.endswith("/" + lib)]
        if len(paths) != 1 or not paths[0].endswith(" " + str(dest / lib)):
            raise RuntimeError(f"Unexpected dynamic library for {dest.name}: {paths}")
        print("Verified loaded library for", dest.name)
    return binary


def peer_environment(binary):
    env = os.environ.copy()
    if sys.platform == "darwin":
        env.pop("DYLD_LIBRARY_PATH", None)
        if binary.parent.name == "legacy":
            env["DYLD_LIBRARY_PATH"] = str(binary.parent)
    elif sys.platform.startswith("linux"):
        env["LD_LIBRARY_PATH"] = str(binary.parent)
    return env


def profiles(binary, identity, value="[]"):
    raw = sp.check_output([binary, str(identity), value], timeout=10,
                          env=peer_environment(binary)).decode().splitlines()
    return json.loads(raw[0]), raw[1]


def exchange(a, b, count, strict):
    cards = [profiles(a, 81)[0], profiles(b, 82)[0]]
    sockets = [socket.socket(type=socket.SOCK_DGRAM) for _ in range(2)]
    for sock in sockets:
        sock.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in sockets]
    for sock in sockets:
        sock.close()
    children = []
    try:
        for i, binary in enumerate([a, b]):
            contact = dict(name="remote", card=cards[1-i]["card"], endpoint=f"127.0.0.1:{ports[1-i]}")
            children.append(sp.Popen([binary, str(81+i), json.dumps([contact]), json.dumps(dict(port=ports[i])),
                                      cards[0]["address"], cards[1]["address"], str(1-i), str(count),
                                      str(int(strict))], stdout=sp.PIPE, env=peer_environment(binary)))
        times = sorted(map(float, children[0].communicate(timeout=45+count*.1)[0].split()))
        if children[0].returncode or children[1].wait(timeout=15) or len(times) != count:
            raise RuntimeError("C interoperability or packet verification failed")
        print(json.dumps(dict(sender=a.parent.name, receiver=b.parent.name, strict=strict,
                              round_trips=count, packet_bytes=1024, p50_ms=times[count//2],
                              p99_ms=times[int(count*.99)], max_ms=times[-1])))
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait()


def native_round_trip(tmp):
    """Use two separate processes, each compiled against a public binding."""
    # Each fresh pair shuts down as soon as the final receipt arrives.
    # Never let a prior successful destination turn this into a resume.
    with tempfile.TemporaryDirectory(dir=tmp) as directory:
        transfer_once(tmp, Path(directory))


def transfer_once(tmp, files):
    original = files / "input"
    first = files / "c-received"
    second = files / "swift-received"
    data = secrets.token_bytes(131109)
    original.write_bytes(data)
    reader, writer = os.pipe()
    with os.fdopen(reader, "rb") as pipe:
        try:
            owner = sp.Popen([tmp/"messages", str(writer), first], pass_fds=(writer,))
        finally:
            os.close(writer)
        try:
            sp.run([tmp/"swift-consumer", "[]", original, second], stdin=pipe, check=True, timeout=75)
            if owner.wait(timeout=10):
                raise RuntimeError("C transfer failed")
        finally:
            if owner.poll() is None:
                owner.kill()
            owner.wait()
    if first.read_bytes() != data or second.read_bytes() != data:
        raise RuntimeError("file changed in transit")
    print("Swift to C to Swift file verified", len(data), "bytes")


def verify_topic_profile(directory, generations):
    profile = json.loads((directory / "network.json").read_bytes())
    streams = profile["lifecycle"]["streams"]
    if (profile["format_version"] != 10 or profile.get("jobs") or len(streams) != 1
            or next(iter(streams.values()))["epoch"] != generations - 1):
        raise RuntimeError("writer retirement lost a counter or left completed work in the live queue")
    print(f"Verified one durable stream after {generations} epochs and owner succession")


def consumers(tmp, original):
    old = consumer(original, tmp/"legacy")
    new = consumer(ROOT, tmp/"current-ffi")
    sp.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-I", ROOT/"crates/leynet-ffi/include", ROOT/"infra/scripts/fixtures/messages.c",
            "-L", new.parent, "-lleynet_ffi", "-Wl,-rpath," + str(new.parent),
            "-o", tmp/"messages"], check=True)
    sp.run([tmp/"messages"], check=True, timeout=75)
    sp.run(["cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-I", ROOT/"crates/leynet-ffi/include", ROOT/"infra/scripts/fixtures/inventory.c",
            "-L", new.parent, "-lleynet_ffi", "-Wl,-rpath," + str(new.parent),
            "-o", tmp/"inventory"], check=True)
    sp.run([tmp/"inventory"], check=True, timeout=75)
    for flags, peers, count, commits in [([], 3, 5, 2), (["-DCONSTRAINED"], 9, 2, 4)]:
        sp.run(["cc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", *flags,
                "-I", ROOT/"crates/leynet-ffi/include", ROOT/"infra/scripts/fixtures/fanout.c",
                "-L", new.parent, "-lleynet_ffi", "-Wl,-rpath," + str(new.parent),
                "-o", tmp/"fanout"], check=True)
        rounds = [json.loads(line) for line in sp.check_output([tmp/"fanout"], timeout=120).splitlines()]
        if len(rounds) != count or any(r["commits"] != commits or r["peers"] != peers
                                      or r["verified_bytes"] != peers * 8192 for r in rounds):
            raise RuntimeError("Recovery lost payloads or failed to coalesce commits")
        print(peers, "peers recovered,", commits, "commits per pass, ms", [r["ms"] for r in rounds])
    sp.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-I", ROOT/"crates/leynet-ffi/include", ROOT/"infra/scripts/fixtures/lifecycle.c",
            "-L", new.parent, "-lleynet_ffi", "-Wl,-rpath," + str(new.parent),
            "-o", tmp/"lifecycle"], check=True)
    sp.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-I", ROOT/"crates/leynet-ffi/include", ROOT/"infra/scripts/fixtures/isolation.c",
            "-L", new.parent, "-lleynet_ffi", "-Wl,-rpath," + str(new.parent),
            "-o", tmp/"isolation"], check=True)
    sp.run([tmp/"isolation", tmp/"paired"], check=True, timeout=120)
    generations = 2048 if "--extended-topics" in sys.argv else 132
    sp.run([tmp/"lifecycle", tmp/"topic", str(generations)], check=True, timeout=60 + generations)
    verify_topic_profile(tmp/"topic-successor", generations)
    if "--pkcs11" in sys.argv:
        flags = sp.check_output(["pkg-config", "--cflags", "--libs", "p11-kit-1", "openssl"],
                                text=True).split()
        sp.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
                "-I", ROOT/"crates/leynet-ffi/include", ROOT/"infra/scripts/fixtures/pkcs11.c",
                "-L", new.parent, "-lleynet_ffi", "-Wl,-rpath," + str(new.parent),
                *flags, "-o", tmp/"pkcs11"], check=True)
        sp.run([tmp/"pkcs11"], check=True, timeout=75)
        print("Verified PKCS #11 adapter with a software token double")
    old_view, legacy = profiles(old, 81)
    new_view, migrated = profiles(new, 81, legacy)
    doctor = [sys.executable, ROOT/"infra/scripts/leynet-doctor.py", "--json"]
    output = sp.check_output(doctor, input=json.dumps(new_view).encode(), timeout=10)
    report = json.loads(output)
    if (report["summary"]["running"] or not report["actions"]
            or any(new_view[key].encode() in output for key in ("id", "card", "address"))):
        raise RuntimeError("unexpected diagnostic or identifying metadata in report")
    if (old_view["card"] != new_view["card"] or json.loads(migrated)["format_version"] != 1
            or profiles(new, 81, migrated)[1] != migrated):
        raise RuntimeError("reader changed identity or could not reopen")
    if sys.platform == "darwin":
        swift = ROOT / "crates/leynet-ffi/swift/Sources"
        sp.run(["swiftc", "-I", swift/"CLeyNet", "-L", new.parent, "-Xlinker", "-rpath",
                "-Xlinker", new.parent, swift/"LeyNet/LeyNetHost.swift",
                ROOT/"infra/scripts/fixtures/main.swift", "-o", tmp/"swift-consumer"], check=True)
        sp.run([tmp/"swift-consumer", legacy], check=True, timeout=75)
        for _ in range(5):
            native_round_trip(tmp)
    exchange(old, new, 64, False)
    exchange(new, old, 64, False)
    exchange(new, new, int(os.environ.get("LEYNET_ROUND_TRIPS", "512")), True)


def reserve():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock


def rollout(tmp, old, new, original):
    ports = [reserve() for _ in range(10)]
    addresses = [f"127.0.0.1:{sock.getsockname()[1]}" for sock in ports]
    key = tmp / "group.key"
    key.write_bytes(secrets.token_bytes(32))
    cert = tmp / "relay.pem"
    private = tmp / "relay.key"
    sp.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "30", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
            "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", private,
            "-out", cert], check=True, stderr=sp.DEVNULL)
    configs = []
    for i in range(3):
        run = tmp / str(i)
        run.mkdir()
        config = run / "relay.json"
        config.write_text(json.dumps({
            "cluster": "rolling", "run_dir": str(run), "health": addresses[3+i],
            "raft": {"peers": addresses[:3], "id": i+1, "key_file": str(key)},
            "service": {"role": "relay", "listen": addresses[6+i],
                        "tls": {"certificate": str(cert), "private_key": str(private)}}
        }))
        configs.append(config)
    for sock in ports:
        sock.close()

    def cmd(binary, i, action):
        return [binary, "--config", configs[i], action]

    children = {}

    def stop(i):
        child = children.pop(i)
        child.terminate()
        try:
            child.wait(timeout=15)
        except sp.TimeoutExpired:
            child.kill()
            child.wait()
            raise

    def wait_leader():
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            ready = []
            for i, child in children.items():
                if child.poll() is not None:
                    raise RuntimeError(f"relay {i} exited")
                result = sp.run(cmd(new, i, "status"), capture_output=True, timeout=4)
                if result.returncode:
                    break
                if json.loads(result.stdout)["ready"]:
                    ready.append(i)
            else:
                if len(ready) > 1:
                    raise RuntimeError("multiple ready relays")
                if ready:
                    return ready[0]
            time.sleep(0.2)
        raise RuntimeError("no ready relay")

    def probe(source, i, *options):
        sp.run(["python3", "-I", source / "infra/monitoring/probe.py", "127.0.0.1",
                "--port", addresses[6+i].split(":")[1], "--ca-file", cert, *options],
               check=True, timeout=30)

    sp.run(cmd(old, 0, "init"), check=True)
    for config in configs[1:]:
        shutil.copyfile(configs[0].with_suffix(".sac"), config.with_suffix(".sac"))
    try:
        for i in range(3):
            children[i] = sp.Popen(cmd(old, i, "serve"))
        leader = wait_leader()
        probe(ROOT, leader)
        def upgrade(i):
            stop(i)
            for _ in range(2):
                sp.run(cmd(new, i, "migrate"), check=True)
            # An incompatible rollback must refuse the store without changing it.
            state = configs[i].with_suffix(".sac")
            before = state.read_bytes()
            attempt = sp.run(cmd(old, i, "check"), capture_output=True, timeout=10)
            if attempt.returncode == 0 or before != state.read_bytes():
                raise RuntimeError("old reader accepted or modified upgraded state")
            sp.run(cmd(new, i, "check"), check=True)
            children[i] = sp.Popen(cmd(new, i, "serve"))
            active = wait_leader()
            sp.run(cmd(old, active, "status"), check=True)
            probe(original, active)

        def status(i):
            return json.loads(sp.check_output(cmd(new, i, "raft") + ["status"], timeout=5))

        def converged(active, enabled):
            end = time.monotonic() + 30
            while time.monotonic() < end:
                view = status(active)
                index = view["last_index"]
                if (view["leader"] == active+1 and view["applied"] == view["commit"] == index
                        and view["membership_enabled"] == enabled and len(view["members"]) == 3
                        and all(m["matched"] == index and m["active"] for m in view["members"])):
                    if not enabled:
                        return index
                    replicas = [status(i) for i in range(3)]
                    if all(v["membership_enabled"] and v["applied"] == v["commit"] == v["last_index"] == index
                           and v["term"] == view["term"] and v["leader"] == active+1 for v in replicas):
                        return index
                time.sleep(0.2)
            raise RuntimeError("voters did not converge")

        for i in [(leader+1) % 3, (leader+2) % 3]:
            upgrade(i)
        # Reproduce the dangerous case with an upgraded leader and an old voter.
        stop(leader)
        active = wait_leader()
        children[leader] = sp.Popen(cmd(old, leader, "serve"))
        before = converged(active, False)
        add = ["add", "--id", "4", "--address", addresses[9]]
        attempt = sp.run(cmd(new, active, "raft") + add, capture_output=True, timeout=6)
        if not attempt.returncode or b"every voter upgrades" not in attempt.stdout:
            raise RuntimeError("mixed cluster did not explicitly refuse the change")
        if converged(active, False) != before or wait_leader() != active:
            raise RuntimeError("refused change disturbed the cluster")
        upgrade(leader)
        active = wait_leader()
        index = converged(active, True)
        if index <= before:
            raise RuntimeError("missing activation commit")
        sp.run(cmd(new, active, "raft") + add, check=True)
        sp.run(cmd(new, active, "raft") + ["remove", "--id", "4"], check=True)
        probe(ROOT, active, "--pairs", "4", "--rounds", "128")
        print("All voters applied activation and accepted membership changes", converged(active, True))
    finally:
        for i in list(children):
            stop(i)


def main():
    os.umask(0o077)
    parent = Path.home() / "Documents/Developer/leynet"
    parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=parent) as folder:
        tmp = Path(folder)
        original = tmp / "previous"
        original.mkdir()
        with tempfile.TemporaryFile(dir=tmp) as archive:
            sp.run(["git", "archive", BASE], cwd=ROOT, stdout=archive, check=True)
            archive.seek(0)
            sp.run(["tar", "-xf", "-", "-C", original], stdin=archive, check=True)
        consumers(tmp, original)
        if "--consumers-only" in sys.argv:
            return
        old, new = tmp / "old", tmp / "current"
        build(original, old)
        build(ROOT, new)
        rollout(tmp, old, new, original)


if __name__ == "__main__":
    main()

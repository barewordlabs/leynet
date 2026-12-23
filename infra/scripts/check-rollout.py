#!/usr/bin/env python3
"""Restart a three-voter relay cluster one voter at a time, on loopback."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess as sp
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def reserve():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock


class Cluster:
    def __init__(self, tmp):
        ports = [reserve() for _ in range(10)]
        self.addresses = [f"127.0.0.1:{sock.getsockname()[1]}" for sock in ports]
        key = tmp / "group.key"
        key.write_bytes(secrets.token_bytes(32))
        self.cert = tmp / "relay.pem"
        private = tmp / "relay.key"
        sp.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "30", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", private,
                "-out", self.cert], check=True, stderr=sp.DEVNULL)
        self.configs = []
        self.children = {}
        for i in range(3):
            run = tmp / str(i)
            run.mkdir()
            config = run / "relay.json"
            config.write_text(json.dumps({
                "cluster": "rolling", "run_dir": str(run), "health": self.addresses[3+i],
                "raft": {"peers": self.addresses[:3], "id": i+1, "key_file": str(key)},
                "service": {"role": "relay", "listen": self.addresses[6+i],
                            "tls": {"certificate": str(self.cert), "private_key": str(private)}}
            }))
            self.configs.append(config)
        for sock in ports:
            sock.close()

    def command(self, binary, i, *action):
        return [binary, "--config", self.configs[i], *action]

    def start(self, binary, i):
        self.children[i] = sp.Popen(self.command(binary, i, "serve"))

    def stop(self, i):
        child = self.children.pop(i)
        child.terminate()
        try:
            child.wait(timeout=15)
        except sp.TimeoutExpired:
            child.kill()
            child.wait()
            raise

    def leader(self, binary):
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            ready = []
            for i, child in self.children.items():
                if child.poll() is not None:
                    raise RuntimeError(f"relay {i} exited")
                result = sp.run(self.command(binary, i, "status"), capture_output=True, timeout=4)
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

    def raft(self, binary, i, *action):
        sp.run(self.command(binary, i, "raft", *action), check=True, timeout=30)

    def converged(self, binary, active):
        end = time.monotonic() + 30
        while time.monotonic() < end:
            views = [json.loads(sp.check_output(self.command(binary, i, "raft", "status"), timeout=5))
                     for i in range(3)]
            index = views[active]["last_index"]
            if (all(v["leader"] == active+1 and v["applied"] == v["commit"] == v["last_index"] == index
                    for v in views)
                    and len(views[active]["members"]) == 3
                    and all(m["matched"] == index and m["active"] for m in views[active]["members"])):
                return index
            time.sleep(0.2)
        raise RuntimeError("voters did not converge")

    def probe(self, i, *options):
        sp.run(["python3", "-I", ROOT / "infra/monitoring/probe.py", "127.0.0.1",
                "--port", self.addresses[6+i].split(":")[1], "--ca-file", self.cert, *options],
               check=True, timeout=30)


def rollout(tmp, previous, current):
    cluster = Cluster(tmp)
    sp.run(cluster.command(previous, 0, "init"), check=True)
    for config in cluster.configs[1:]:
        shutil.copyfile(cluster.configs[0].with_suffix(".sac"), config.with_suffix(".sac"))
    try:
        for i in range(3):
            cluster.start(previous, i)
        leader = cluster.leader(current)
        cluster.probe(leader)
        before = cluster.converged(current, leader)
        # Followers first, then the leader, so the service moves only once.
        for i in [(leader+1) % 3, (leader+2) % 3, leader]:
            cluster.stop(i)
            sp.run(cluster.command(current, i, "check"), check=True)
            cluster.start(current, i)
            active = cluster.leader(current)
            cluster.probe(active)
        if cluster.converged(current, active) < before:
            raise RuntimeError("the restarted voters lost entries")
        cluster.raft(current, active, "add", "--id", "4", "--address", cluster.addresses[9])
        cluster.raft(current, active, "remove", "--id", "4")
        cluster.probe(active, "--pairs", "4", "--rounds", "128")
        print("Every voter restarted and accepted membership changes at", cluster.converged(current, active))
    finally:
        for i in list(cluster.children):
            cluster.stop(i)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path, help="leynetd from the last release, to roll forward from")
    args = parser.parse_args()
    os.umask(0o077)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    sp.run(["cargo", "build", "--locked", "-p", "leynet-daemon", "--features", "raft", "--bin", "leynetd"],
           cwd=ROOT, check=True)
    parent = Path.home() / "Documents/Developer/leynet"
    parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=parent) as folder:
        current = Path(folder) / "leynetd"
        shutil.copy2(target / "debug/leynetd", current)
        rollout(Path(folder), args.previous.resolve() if args.previous else current, current)


if __name__ == "__main__":
    main()

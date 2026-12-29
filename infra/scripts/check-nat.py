#!/usr/bin/env python3
"""Pair two devices behind separate routers and check how they connect.

Each device sits in its own private network behind a router in user space.
They share nothing but a public meeting point. Ordinary routers must give a
direct path. When both routers are symmetric no IPv4 path exists, so the
relay must keep working, unless both devices also have IPv6. Needs Docker and static Linux programs:

    cargo zigbuild --release -p leynet-daemon --bins --target aarch64-unknown-linux-musl
    python3 infra/scripts/check-nat.py target/aarch64-unknown-linux-musl/release
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from process_line import exchange

FIXTURES = Path(__file__).resolve().parent / "fixtures"
CASES = [("cone", "cone", False, "direct"), ("cone", "symmetric", False, "relay"),
         ("symmetric", "symmetric", False, "relay"), ("symmetric", "symmetric", True, "direct")]


def docker(*args, **options):
    result = subprocess.run(["docker", *map(str, args)], capture_output=True, text=True, timeout=120, **options)
    if result.returncode:
        raise RuntimeError(f"docker {' '.join(map(str, args[:4]))}: {result.stderr.strip()[-600:]}")
    return result.stdout.strip()


class Lab:
    def __init__(self, index, programs, images):
        self.name = f"leynet-nat-{os.getpid()}-{index}"
        self.programs, self.images, self.made = programs, images, []
        self.index, self.octet = index, 200 + 3 * index

    def subnet(self, n):
        # Peers only accept a public address from outside their own network,
        # so the lab's isolated internet uses one.
        return f"{10 if n else 11}.{self.octet + n}.7"

    def network(self, n):
        name = f"{self.name}-{n}"
        docker("network", "create", "--internal", "--subnet", f"{self.subnet(n)}.0/24", name)
        self.made.append(("network", name))
        return name

    def container(self, role, image, network, command, *options):
        name = f"{self.name}-{role}"
        docker("run", "-d", "--rm", "--name", name, "--network", network, *options, image, *command)
        self.made.append(("container", name))
        return name

    def device(self, side, networks):
        name = self.container(f"device{side}", self.images[0], networks[side], ["sleep", "600"],
                              "--cap-add", "NET_ADMIN", "-v", f"{self.programs}:/leynet:ro",
                              "-e", "LEYNET_HOME=/root/net")
        docker("exec", name, "ip", "route", "replace", "default", "via", f"{self.subnet(side)}.200")
        return name

    def ipv6(self, devices):
        """Join the devices on an IPv6 internet that has no IPv4."""
        name = f"{self.name}-ipv6"
        docker("network", "create", "--internal", "--ipv6", "--ipv4=false",
               "--subnet", f"2a11:7a7:{self.index}::/64", name)
        self.made.insert(0, ("network", name))
        for device in devices:
            docker("network", "connect", name, device)
            docker("exec", device, "ip", "-6", "route", "add", "default", "dev", "eth1")

    def run(self, kinds, ipv6, expected):
        networks = [self.network(n) for n in range(3)]
        meet, alias = f"{self.subnet(0)}.10", "10.255.7.10"
        self.container("meet", self.images[0], networks[0],
                       ["/leynet/leynet-meet", "--listen", "0.0.0.0:8080", "--insecure-plaintext",
                        "--stun-listen", "0.0.0.0:3478"],
                       "--ip", meet, "-v", f"{self.programs}:/leynet:ro")
        for side, kind in enumerate(kinds, 1):
            name = f"{self.name}-router{side}"
            docker("create", "--rm", "--name", name, "--network", networks[0], "--cap-add", "NET_ADMIN",
                   "--cap-add", "NET_RAW", "--sysctl", "net.ipv4.ip_forward=0", "-v", f"{FIXTURES}:/fixtures:ro",
                   self.images[1], "python3", "/fixtures/nat.py", kind,
                   f"{self.subnet(side)}.200", f"{self.subnet(0)}.{200 + side}", alias, meet)
            self.made.append(("container", name))
            docker("network", "connect", networks[side], name)
            docker("start", name)
        a, b = self.device(1, networks), self.device(2, networks)
        if ipv6:
            self.ipv6([a, b])
        docker("exec", a, "/leynet/leynet", "create", "--meeting", f"{alias}:8080", "--stun", f"{meet}:3478")
        with subprocess.Popen(["docker", "exec", a, "/leynet/leynet", "invite", "--name", "far", "--yes"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as invite:
            try:
                code = exchange(invite)
                docker("exec", "-i", b, "/leynet/leynet", "join", "--stun", f"{meet}:3478", input=code)
                if invite.wait(timeout=60):
                    raise RuntimeError("invite failed")
            finally:
                if invite.poll() is None:
                    invite.kill()
                    invite.wait(timeout=5)
        docker("exec", a, "sh", "-c", "head -c 5000000 /dev/urandom > /root/file")
        docker("exec", "-d", b, "/leynet/leynet", "up", "--inbox", "/root/inbox")
        docker("exec", "-d", a, "/leynet/leynet", "up")
        path, started = None, time.monotonic()
        limit = 30 if expected == "direct" else 15
        while time.monotonic() - started < limit and path != "direct":
            time.sleep(0.5)
            status = docker("exec", a, "/leynet/leynet", "status", "--json", "--wait", "0")
            peer = json.loads(status)["peers"][0]
            path = ("relay" if peer["relayed"] else "direct") if peer["online"] else None
        took = time.monotonic() - started
        if path != expected:
            raise RuntimeError(f"expected a {expected} path, found {path}")
        docker("exec", a, "/leynet/leynet", "send", "far", "/root/file")
        sums = [docker("exec", name, "sha256sum", file).split()[0]
                for name, file in ((a, "/root/file"), (b, "/root/inbox/file"))]
        if sums[0] != sums[1]:
            raise RuntimeError("the file changed on the way")
        return took

    def clean(self):
        for kind, name in reversed(self.made):
            command = ["rm", "-f", name] if kind == "container" else ["network", "rm", name]
            subprocess.run(["docker", *command], capture_output=True, timeout=60)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("programs", type=Path)
    parser.add_argument("--image", default="alpine:latest", help="runs the static programs")
    parser.add_argument("--router-image", default="python:3-alpine", help="needs python3")
    parser.add_argument("--keep", action="store_true", help="leave containers running after a failure")
    args = parser.parse_args()
    programs = args.programs.resolve()

    def case(item):
        index, (left, right, ipv6, expected) = item
        name = f"{left} + {right}" + (" with IPv6" if ipv6 else "")
        lab, failed = Lab(index, programs, (args.image, args.router_image)), True
        try:
            took = lab.run((left, right), ipv6, expected)
            failed = False
            print(f"ok    {name}: {expected} path after {took:.1f} s, file verified", flush=True)
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            print(f"FAIL  {name}: {error}", flush=True)
        finally:
            if not (failed and args.keep):
                lab.clean()
        return not failed

    with ThreadPoolExecutor(len(CASES)) as pool:
        sys.exit(not all(list(pool.map(case, enumerate(CASES)))))


if __name__ == "__main__":
    main()

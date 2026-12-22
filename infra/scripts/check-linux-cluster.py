"""Install a release archive on three disposable isolated Debian systemd machines."""
import argparse
import contextlib
import ipaddress
import json
import secrets
import statistics
import subprocess as sp
import time
from pathlib import Path

SERVICE = "leynet@relay.service"
STATE = "/var/lib/leynet-relay"
CFG = "/etc/leynet/relay"
CLI = f"runuser -u leynet-relay -- env HOME={STATE} /usr/local/libexec/leynetd --config {CFG}/config.json"


def inventory():
    return {m["name"]: m["id"] for m in json.loads(sp.check_output(["orbctl", "list", "-f", "json"]))}


@contextlib.contextmanager
def machine(archive):
    name = "leynet-test-" + secrets.token_hex(6)
    if name in inventory():
        raise RuntimeError("test machine name collision")
    sp.run(["orbctl", "create", "--isolated", "--cpus", "2", "--memory", "1G",
            "debian:trixie", name], check=True)
    ident = inventory()[name]

    def run(script, data=None):
        return sp.run(["orbctl", "run", "-m", name, "-u", "root", "-w", "/",
                       "sh", "-ec", script], input=data, stdout=sp.PIPE, check=True, timeout=70).stdout

    try:
        run(f"""umask 077
            useradd --system --user-group leynet-relay
            install -d -o leynet-relay -g leynet-relay -m 700 {STATE} {CFG}
            mkdir /opt/leynet
            tar -xzf - -C /opt/leynet leynetd leynet@.service relay.json probe.py
            install -Dm755 /opt/leynet/leynetd /usr/local/libexec/leynetd
            install -m644 /opt/leynet/leynet@.service /etc/systemd/system/
            systemctl daemon-reload
            systemd-analyze verify /etc/systemd/system/leynet@.service
        """, archive)
        run(f"""umask 077
            if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null; then
                apt-get update -qq
                DEBIAN_FRONTEND=noninteractive apt-get install -yqq --no-install-recommends python3 openssl >/dev/null
            fi
            cd {CFG}
            openssl req -new -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost \
                -addext subjectAltName=IP:127.0.0.1 -addext basicConstraints=critical,CA:FALSE \
                -keyout private.pem -out fullchain.pem 2>/dev/null
            chown leynet-relay:leynet-relay private.pem fullchain.pem
        """)
        yield run
    except Exception:
        with contextlib.suppress(Exception):
            print(run(f"journalctl -b -u {SERVICE} --no-pager -n 10").decode())
        raise
    finally:
        # Never act on an existing or renamed machine.
        if inventory().get(name) == ident:
            sp.run(["orbctl", "delete", "--force", ident], check=True)


def exercise(nodes, duration):
    peers = []
    for run in nodes:
        addr = next(ip for ip in run("hostname -I").decode().split()
                    if ipaddress.ip_address(ip).version == 4 and ipaddress.ip_address(ip).is_private)
        peers.append(addr + ":9403")
    if len(set(peers)) != 3:
        raise RuntimeError("expected three independent addresses")

    def configure(fresh):
        key = secrets.token_bytes(32)
        for i, run in enumerate(nodes):
            config = json.loads(run("cat /opt/leynet/relay.json"))
            config["service"]["listen"] = "127.0.0.1:8443"
            if fresh:
                config["state_file"] = STATE + "/recovered.sac"
                run(f"mv {CFG}/group {CFG}/previous")
            config["raft"] = {"id": i+1, "peers": peers, "key_file": CFG + "/group"}
            for file, data in [("config.json", json.dumps(config).encode()), ("group", key)]:
                run(f"umask 077; cat >{CFG}/{file}; chown leynet-relay:leynet-relay {CFG}/{file}", data)
        path = config["state_file"]
        if fresh:
            nodes[0](f"{CLI} raft-recover --input {STATE}/backup.bin --previous-key-file {CFG}/previous "
                     "--revision 0 --confirm-fenced")
        else:
            nodes[0](f"{CLI} init")
        seed = nodes[0](f"cat {path}")
        for run in nodes[1:]:
            run(f"umask 077; cat >{path}; chown leynet-relay:leynet-relay {path}", seed)
        for run in nodes:
            run(f"systemctl start {SERVICE}")

    def wait(active, target=None):
        deadline = time.monotonic() + 55
        while time.monotonic() < deadline:
            states = [json.loads(nodes[i](f"{CLI} status")) for i in active]
            ready = [i for i, state in zip(active, states) if state["ready"]]
            if len(ready) > 1:
                raise RuntimeError("concurrent active services")
            if ready and (target is None or ready == [target]):
                views = [json.loads(nodes[i](f"{CLI} raft status")) for i in active]
                index = views[0]["commit"]
                if all(v["leader"] == ready[0]+1 and v["applied"] == v["commit"] == v["last_index"] == index
                       and v["membership_enabled"] for v in views):
                    return ready[0]
            time.sleep(.3)
        raise RuntimeError("quorum did not converge")

    verified = 0

    def verify(i):
        nonlocal verified
        report = json.loads(nodes[i](f"python3 -I /opt/leynet/probe.py 127.0.0.1 --port 8443 "
                                    f"--ca-file {CFG}/fullchain.pem --rounds 32 --pairs 2"))
        if not report["ok"] or report["verified_bytes"] != 216320:
            raise RuntimeError("incomplete relay traffic")
        verified += report["verified_bytes"]

    all_ids = range(3)
    configure(False)
    leader = wait(all_ids)
    verify(leader)
    initial = json.loads(nodes[leader](f"{CLI} raft status"))["term"]
    samples = []
    start = time.monotonic()
    while len(samples) < 2 or time.monotonic() - start < duration:
        target = (leader+1) % 3
        before = time.monotonic()
        nodes[leader](f"{CLI} raft transfer --id {target+1}")
        leader = wait(all_ids, target)
        samples.append(time.monotonic()-before)
        verify(leader)
    nodes[leader](f"systemctl stop {SERVICE}")
    successor = wait([i for i in all_ids if i != leader])
    verify(successor)
    nodes[leader](f"systemctl start {SERVICE}")
    wait(all_ids, successor)
    nodes[successor](f"{CLI} raft export --output {STATE}/backup.bin")
    if successor != 0:
        nodes[0](f"umask 077; cat >{STATE}/backup.bin; chown leynet-relay:leynet-relay {STATE}/backup.bin",
                 nodes[successor](f"cat {STATE}/backup.bin"))
    for run in nodes:
        run(f"systemctl stop {SERVICE}; test ! -S /run/leynet-relay/control.sock")
    configure(True)
    winner = wait(all_ids)
    verify(winner)
    if json.loads(nodes[winner](f"{CLI} raft status"))["term"] <= initial:
        raise RuntimeError("recovery term did not advance")
    for run in nodes:
        run(f"systemctl stop {SERVICE}")
    print(json.dumps(dict(machines=3, transfers=len(samples), median_handoff_s=statistics.median(samples),
                          max_handoff_s=max(samples), verified_bytes=verified, recovery=True)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--seconds", type=int, default=30)
    args = parser.parse_args()
    payload = args.archive.read_bytes()
    with contextlib.ExitStack() as stack:
        exercise([stack.enter_context(machine(payload)) for _ in range(3)], args.seconds)

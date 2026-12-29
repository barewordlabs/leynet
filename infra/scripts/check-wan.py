#!/usr/bin/env python3
"""Run and verify LeyNet's field workload on two independently routed hosts."""

import argparse
import contextlib
import hashlib
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import plistlib
import re
import secrets
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid

MAX_JSON = 16 * 1024
MESSAGE_BYTES = 65536
ROLES = ("send", "receive")
HEX = re.compile(r"[a-f0-9]{64}")
METRICS = {
    "sender", "seconds", "messages", "verified_bytes", "mib_per_second",
    "p99_echo_ms", "retransmitted_frames", "relayed", "reconnects", "confirmed_messages",
}


class CheckError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckError(message)


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON field")
    return obj


def object_json(raw, label):
    require(len(raw) <= MAX_JSON, f"{label} exceeds the report size limit")
    try:
        obj = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise CheckError(f"{label} is not valid JSON") from None
    require(isinstance(obj, dict), f"{label} must be a JSON object")
    return obj


def read_json(path, label):
    try:
        require(path.is_file(), f"missing or unreadable {label}")
        with path.open("rb") as file:
            return object_json(file.read(MAX_JSON + 1), label)
    except OSError:
        raise CheckError(f"missing or unreadable {label}") from None


def write_json(path, obj):
    # Readers see a complete file and existing artifacts are never replaced.
    staging = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
            staging = Path(file.name)
            file.write(json.dumps(obj, indent=2, sort_keys=True, allow_nan=False).encode() + b"\n")
            file.flush()
            os.fsync(file.fileno())
        os.link(staging, path)
    except FileExistsError:
        raise CheckError("output already exists; use a fresh artifact path") from None
    except OSError:
        raise CheckError("could not write output; check the parent directory") from None
    finally:
        if staging is not None:
            staging.unlink()


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def is_digest(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def integer(value, low=0, high=(1 << 64) - 1):
    return type(value) is int and low <= value <= high


def number(value, low=0, high=sys.float_info.max):
    return type(value) in (int, float) and low <= value <= high


def limits(seconds, min_mib, p99_ms):
    require(integer(seconds, 1, 604800), "duration must be 1 through 604800 seconds")
    require(number(min_mib) and min_mib > 0, "minimum throughput must be positive and finite")
    require(integer(p99_ms, 0, 39999), "p99 limit must be 0 through 39999 ms")
    return {"seconds": seconds, "min_mib": min_mib, "p99_ms": p99_ms}


def public_ip(text):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise CheckError("egress must be a public IP address") from None
    require(
        address.is_global and not address.is_multicast and "%" not in text
        and not getattr(address, "ipv4_mapped", None) and not getattr(address, "is_site_local", False),
        "egress must be a public IP address",
    )
    return address


def witness_url(url):
    require(isinstance(url, str) and len(url) <= 1024 and url.isascii()
            and all(32 < ord(char) < 127 for char in url),
            "invalid witness URL")
    try:
        parts = urllib.parse.urlsplit(url)
        require(parts.scheme == "https" and parts.hostname and not parts.username
                and parts.password is None and all(char not in url for char in "?#@\\")
                and (parts.port is None or parts.port > 0),
                "witness requires an HTTPS URL without credentials, query or fragment")
        return parts
    except ValueError:
        raise CheckError("invalid witness URL") from None


def get_egress(url):
    parts = witness_url(url)
    connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=10)
    with contextlib.closing(connection):
        try:
            connection.request("GET", parts.path or "/", headers={"Cache-Control": "no-cache"})
            with connection.getresponse() as response:
                require(response.status == 200, "egress witness did not return HTTP 200")
                raw = response.read(65)
            require(len(raw) < 65, "egress witness response is oversized")
            return public_ip(raw.decode("ascii").strip())
        except (OSError, UnicodeError, http.client.HTTPException):
            raise CheckError("egress witness could not be read over HTTPS") from None


def make_plan(sender_ip, receiver_ip, url, route, policy):
    left, right = public_ip(sender_ip), public_ip(receiver_ip)
    require(left.version == right.version and left != right, "sites need distinct public IPs of the same family")
    if left.version == 6:
        require(int(left) >> 64 != int(right) >> 64, "sites need separate IPv6 /64 prefixes")
    witness_url(url)
    run = secrets.token_hex(32)
    return {
        "schema": 1, "kind": "wan-plan", "run": run, "witness": url, "route": route,
        "limits": policy, "egress": {role: digest([run, str(ip)]) for role, ip in zip(ROLES, (left, right))},
    }


def load_plan(path):
    plan = read_json(path, "WAN plan")
    require(set(plan) == {"schema", "kind", "run", "witness", "route", "limits", "egress"}
            and integer(plan["schema"], 1, 1) and plan["kind"] == "wan-plan"
            and is_digest(plan["run"]) and plan["route"] in ("relay", "direct"), "invalid WAN plan")
    witness_url(plan["witness"])
    policy, egress = plan["limits"], plan["egress"]
    require(isinstance(policy, dict) and set(policy) == {"seconds", "min_mib", "p99_ms"}, "invalid WAN limits")
    limits(**policy)
    require(isinstance(egress, dict) and set(egress) == set(ROLES)
            and all(is_digest(value) for value in egress.values())
            and egress["send"] != egress["receive"], "WAN plan needs distinct egress commitments")
    return plan


def machine_tokens(run):
    try:
        if sys.platform == "darwin":
            raw = subprocess.check_output(
                ["/usr/sbin/ioreg", "-a", "-r", "-d", "1", "-c", "IOPlatformExpertDevice"],
                stderr=subprocess.DEVNULL, timeout=5,
            )
            hardware = uuid.UUID(plistlib.loads(raw)[0]["IOPlatformUUID"])
            ids = {"platform": hardware}
        elif sys.platform.startswith("linux"):
            ids = {
                "installation": uuid.UUID(Path("/etc/machine-id").read_text().strip()),
                "kernel_boot": uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()),
            }
        else:
            raise CheckError("WAN endpoints require macOS or Linux machine evidence")
    except (OSError, ValueError, TypeError, KeyError, IndexError, plistlib.InvalidFileException,
            subprocess.SubprocessError):
        raise CheckError("could not obtain local machine evidence") from None
    require(all(value.int for value in ids.values()), "machine evidence contains an empty identifier")
    return [digest([run, kind, value.hex]) for kind, value in sorted(ids.items())]


def field_binary(path):
    binary = path.resolve()
    require(binary.is_file() and os.access(binary, os.X_OK), "field executable is missing or not executable")
    return binary


def field_hash(binary):
    with binary.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def stop_field(process):
    if process.poll() is None:
        process.kill()
    process.wait()


def field_runs(binary, commands, relay, timeout):
    """Run fixed field commands under one deadline and bound captured stdout."""
    env = os.environ.copy()
    env.pop("LEYNET_FIELD_RELAY_ONLY", None)
    if relay:
        env["LEYNET_FIELD_RELAY_ONLY"] = "1"
    deadline = time.monotonic() + timeout
    reports = []
    try:
        with contextlib.ExitStack() as stack:
            selector = stack.enter_context(selectors.DefaultSelector())
            for arguments, identity in commands:
                process = stack.enter_context(subprocess.Popen(
                    [binary, *arguments], env=env, stderr=subprocess.DEVNULL,
                    stdin=None if identity is None else subprocess.PIPE, stdout=subprocess.PIPE,
                ))
                stack.callback(stop_field, process)
                if identity is not None:
                    with process.stdin as pipe:
                        pipe.write(identity)
                data = bytearray()
                reports.append(data)
                selector.register(process.stdout, selectors.EVENT_READ, (process, arguments[0], data))

            while selector.get_map():
                ready = selector.select(max(0, deadline - time.monotonic()))
                require(time.monotonic() < deadline, "field timed out")
                for key, _ in ready:
                    process, role, data = key.data
                    chunk = os.read(key.fd, MAX_JSON + 1 - len(data))
                    data.extend(chunk)
                    require(len(data) <= MAX_JSON, f"field {role} output exceeds the report size limit")
                    if not chunk:
                        selector.unregister(key.fileobj)
                        require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0,
                                f"field {role} failed; check enrollment, identity and connectivity")
    except subprocess.TimeoutExpired:
        raise CheckError("field timed out") from None
    except OSError:
        raise CheckError("could not launch or communicate with field") from None
    return reports


def field_report(report, role, route):
    require(isinstance(report, dict) and set(report) == METRICS and report["sender"] is (role == "send"),
            f"invalid field {role} report or role")
    count, verified = report["messages"], report["verified_bytes"]
    require(integer(count, 1) and integer(verified, 1) and count * MESSAGE_BYTES == verified
            and integer(report["confirmed_messages"], 1) and report["confirmed_messages"] == count,
            f"field {role} did not confirm the exact message and byte counts")
    elapsed, rate = report["seconds"], report["mib_per_second"]
    require(number(elapsed, 0, 605000) and elapsed > 0 and number(rate) and rate > 0
            and math.isclose(rate, verified / (1048576 * elapsed), rel_tol=1e-8),
            f"field {role} returned inconsistent timing and throughput")
    require(report["relayed"] is (route == "relay"), f"field {role} did not end on the requested path")
    require(integer(report["retransmitted_frames"]) and integer(report["reconnects"], 0, 0),
            f"field {role} returned invalid counters or reconnected during the run")
    p99 = report["p99_echo_ms"]
    require(integer(p99, 0, 40000) if role == "send" else p99 is None, f"invalid field {role} echo p99")
    return report


def compare(sender, receiver, policy, route):
    sender = field_report(sender, "send", route)
    receiver = field_report(receiver, "receive", route)
    require(sender["verified_bytes"] == receiver["verified_bytes"], "field peers disagree on delivered bytes")
    require(sender["seconds"] >= policy["seconds"], "field sender finished before the planned duration")
    require(sender["mib_per_second"] >= policy["min_mib"], "field throughput is below the minimum")
    require(sender["p99_echo_ms"] <= policy["p99_ms"], "field p99 echo exceeds the limit")


def endpoint(args):
    plan = load_plan(args.plan)
    require(not sys.stdin.isatty(), "supply the 32-byte field identity over redirected standard input")
    require(args.store.is_dir() and not args.store.is_symlink(), "pre-enrolled field store is missing")
    require(not args.artifact.exists(), "output already exists; use a fresh artifact path")
    binary = field_binary(args.field)
    before = field_hash(binary)
    run, route, seconds = plan["run"], plan["route"], plan["limits"]["seconds"]
    machine = machine_tokens(run)

    def check_egress():
        observed = get_egress(plan["witness"])
        require(digest([run, str(observed)]) == plan["egress"][args.role], "witness observed the wrong egress for this role")

    check_egress()
    [raw] = field_runs(binary, [([args.role, args.namespace, args.store, str(seconds)], None)],
                       relay=route == "relay", timeout=seconds + 135)
    report = field_report(object_json(raw, "field report"), args.role, route)
    check_egress()
    require(before == field_hash(binary), "field executable changed during the run")
    write_json(args.artifact, {
        "schema": 1, "kind": "wan-endpoint", "plan": digest(plan), "role": args.role,
        "machine": machine, "egress_checked": True, "field_sha256": before, "metrics": report,
    })
    print("WAN endpoint artifact written")


def load_endpoint(path, plan, role):
    report = read_json(path, "sender artifact" if role == "send" else "receiver artifact")
    require(set(report) == {"schema", "kind", "plan", "role", "machine", "egress_checked", "field_sha256", "metrics"}
            and integer(report["schema"], 1, 1) and report["kind"] == "wan-endpoint"
            and report["plan"] == digest(plan) and report["role"] == role
            and report["egress_checked"] is True and is_digest(report["field_sha256"]),
            f"invalid or mismatched {role} artifact")
    machine = report["machine"]
    require(isinstance(machine, list) and 1 <= len(machine) <= 2 and all(is_digest(item) for item in machine)
            and len(set(machine)) == len(machine), f"missing or invalid {role} machine evidence")
    return report


def receipt(path, kind, run, route, policy, sender, receiver):
    compare(sender["metrics"], receiver["metrics"], policy, route)
    write_json(path, {
        "schema": 1, "kind": kind, "run": run, "route_at_completion": route, "limits": policy,
        "sender": {key: sender[key] for key in ("field_sha256", "metrics")},
        "receiver": {key: receiver[key] for key in ("field_sha256", "metrics")},
    })


def verify(args):
    plan = load_plan(args.plan)
    sender = load_endpoint(args.sender, plan, "send")
    receiver = load_endpoint(args.receiver, plan, "receive")
    require(not set(sender["machine"]).intersection(receiver["machine"]),
            "same machine evidence appeared on both endpoints")
    receipt(args.receipt, "operator-attested-wan", plan["run"], plan["route"], plan["limits"], sender, receiver)
    print("WAN qualification passed for the operator-attested sites")


def loopback(args):
    binary = field_binary(args.field)
    policy = limits(args.seconds, args.min_mib, args.p99_ms)
    require(not args.receipt.exists(), "output already exists; use a fresh artifact path")
    run, before = secrets.token_hex(32), field_hash(binary)
    namespace = "org.example.field." + secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="leynet-wan-") as directory:
        owner, guest = Path(directory) / "owner", Path(directory) / "guest"
        left, right = secrets.token_bytes(32), secrets.token_bytes(32)
        field_runs(binary, [(["init-local", namespace, owner, guest], left + right)], relay=True, timeout=60)
        seconds = str(args.seconds)
        receiver, sender = field_runs(binary, [
            (["receive", namespace, owner, seconds], left), (["send", namespace, guest, seconds], right),
        ], relay=True, timeout=args.seconds + 135)
    require(before == field_hash(binary), "field executable changed during the run")
    receipt(args.receipt, "loopback", run, "relay", policy,
            {"field_sha256": before, "metrics": object_json(sender, "field sender report")},
            {"field_sha256": before, "metrics": object_json(receiver, "field receiver report")})
    print("Loopback functional check passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    planned = commands.add_parser("plan", help="create a private plan for a single WAN trial")
    planned.add_argument("--independent-sites", required=True, action="store_true",
                         help="attest the hosts and their upstream networks are physically independent")
    planned.add_argument("--sender-egress", required=True)
    planned.add_argument("--receiver-egress", required=True)
    planned.add_argument("--witness-url", required=True, help="operator-controlled HTTPS address reflection")
    planned.add_argument("--route", required=True, choices=("direct", "relay"))
    planned.add_argument("--plan", required=True, type=Path)
    measured = commands.add_parser("endpoint", help="run one pre-enrolled WAN endpoint")
    measured.add_argument("role", choices=ROLES)
    measured.add_argument("--plan", required=True, type=Path)
    measured.add_argument("--store", required=True, type=Path)
    measured.add_argument("--namespace", required=True)
    measured.add_argument("--artifact", required=True, type=Path)
    checked = commands.add_parser("verify", help="verify the two endpoint artifacts offline")
    checked.add_argument("--plan", required=True, type=Path)
    checked.add_argument("--sender", required=True, type=Path)
    checked.add_argument("--receiver", required=True, type=Path)
    checked.add_argument("--receipt", required=True, type=Path)
    local = commands.add_parser("loopback", help="run a two-process functional check on one machine")
    local.add_argument("--receipt", required=True, type=Path)
    for command in (measured, local):
        command.add_argument("--field", required=True, type=Path)
    for command, defaults in ((planned, {}), (local, {"seconds": 3, "min_mib": 0.01, "p99_ms": 500})):
        for name, convert in (("seconds", int), ("min_mib", float), ("p99_ms", int)):
            command.add_argument("--" + name.replace("_", "-"), type=convert,
                                 required=name not in defaults, default=defaults.get(name))
    args = parser.parse_args()

    def interrupted(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    try:
        if args.command == "plan":
            policy = limits(args.seconds, args.min_mib, args.p99_ms)
            write_json(args.plan, make_plan(args.sender_egress, args.receiver_egress,
                                           args.witness_url, args.route, policy))
            print("WAN plan written")
        else:
            {"endpoint": endpoint, "verify": verify, "loopback": loopback}[args.command](args)
    except CheckError as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    except OSError:
        print("FAIL could not access a required file or directory", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("FAIL interrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())

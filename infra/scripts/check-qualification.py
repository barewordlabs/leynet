"""Check LeyNet loopback performance, replay and diagnostic privacy."""
import argparse
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def check_report(report, duration, minimum, maximum):
    n = report["samples"]
    if (type(n) is not int or n < 1 or report["revision"] != 4 or report["messages"] != 4 * n
            or report["verified_bytes"] != 65536 * 4 * n or not duration <= report["seconds"] <= duration + 45):
        raise ValueError("invalid delivery accounting")
    rate = report["verified_bytes"] / report["seconds"] / 1048576
    if not math.isclose(rate, report["mib_per_second"]) or rate < minimum:
        raise ValueError("throughput below budget or invalid byte rate")
    if not 0 <= report["p50_echo_ms"] <= report["p95_echo_ms"] <= report["p99_echo_ms"] <= maximum:
        raise ValueError("invalid latency distribution or p99 above budget")


def doctor():
    stream = [{"running": True, "dropped": dropped, "card": "private",
               "peers": [{"relayed": True, "state": "online", "name": "private"}]}
              for dropped in (1, 4)]
    with tempfile.TemporaryDirectory() as directory:
        capture = Path(directory) / "redacted.jsonl"
        raw = subprocess.check_output([sys.executable, ROOT / "infra/scripts/leynet-doctor.py",
                                       "--watch", "--capture", capture, "--peer", "1", "--json"],
                                      input="".join(json.dumps(x) + "\n" for x in stream).encode(), timeout=10)
        last = json.loads(raw.splitlines()[-1])
        if (b"private" in raw or raw != capture.read_bytes() or last["changes"]["dropped"] != 3
                or not last["actions"]):
            raise ValueError("live diagnostics lost a change or disclosed private fields")


    timeline = {"channels_in_use": 2, "channel_limit": 8, "suspended": False, "observations": [
        {"sequence": i, "elapsed_ms": 2*i, "channel": i, "cause": "sack_repair", "guidance": "private"}
        for i in (1, 2)]}
    command = [sys.executable, ROOT / "infra/scripts/leynet-doctor.py", "--channel", "2", "--json"]
    data = subprocess.check_output(command, input=json.dumps(timeline).encode(), timeout=10)
    if b"private" in data or [r["sequence"] for r in json.loads(data)["history"]] != [2]:
        raise ValueError("diagnostic timeline disclosed text or selected a different channel")

    # Select the last peer at the profile budget, then exceed the bound.
    cmd = [sys.executable, ROOT / "infra/scripts/leynet-doctor.py", "--peer", "65023", "--json"]
    view = stream[0]
    view["peers"] *= 65023
    raw = subprocess.check_output(cmd, input=json.dumps(view).encode(), timeout=10)
    summary = json.loads(raw)["summary"]
    if b"private" in raw or summary["online"] != 65023 or not summary["selected_relay"]:
        raise ValueError("full roster diagnostics lost a peer or disclosed a field")
    view["peers"].append(view["peers"][0])
    if subprocess.run(cmd, input=json.dumps(view).encode(), capture_output=True, timeout=10).returncode == 0:
        raise ValueError("oversized diagnostic input was accepted")


def field(binary, seconds=3, relay=False):
    env = os.environ.copy()
    env.pop("LEYNET_FIELD_RELAY_ONLY", None)
    if relay:
        env["LEYNET_FIELD_RELAY_ONLY"] = "1"
    with tempfile.TemporaryDirectory() as root:
        owner, guest = Path(root) / "owner", Path(root) / "guest"
        a, b = os.urandom(32), os.urandom(32)
        domain = "org.example.field"
        subprocess.run([binary, "init-local", domain, owner, guest], input=a + b, check=True, timeout=60, env=env)
        with subprocess.Popen([binary, "receive", domain, owner, str(seconds)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as receiver:
            try:
                receiver.stdin.write(a)
                receiver.stdin.close()
                sender = json.loads(subprocess.check_output([binary, "send", domain, guest, str(seconds)],
                                                             input=b, timeout=seconds + 90, env=env))
                if receiver.wait(timeout=60):
                    raise ValueError("field receiver failed")
                stored = json.load(receiver.stdout)
            finally:
                if receiver.poll() is None:
                    receiver.kill()
        if (sender["verified_bytes"] != stored["verified_bytes"] or sender["messages"] < 1
                or not sender["sender"] or stored["messages"] != sender["messages"]
                or any(r["confirmed_messages"] != sender["messages"] for r in (sender, stored))
                or sender["verified_bytes"] != sender["messages"] * 65536 or stored["sender"]
                or (relay and not (sender["relayed"] and stored["relayed"]))
                or sender["p99_echo_ms"] is None or sender["seconds"] < seconds):
            raise ValueError("separate hosts disagree on verified workload")
        print("Separate process accounting verified", sender["verified_bytes"], "bytes", "relay only" if relay else "automatic")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=15)
    parser.add_argument("--min-mib", type=float, required=True, help="minimum verified MiB/s")
    parser.add_argument("--p99-ms", type=int, required=True, help="maximum p99 echo (milliseconds)")
    parser.add_argument("--bin-dir", type=Path, default=Path(os.getenv("CARGO_TARGET_DIR", ROOT / "target")) / "debug/examples")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 604800 or args.min_mib <= 0 or not math.isfinite(args.min_mib) or args.p99_ms <= 0:
        parser.error("invalid duration or budget")
    doctor()
    field(args.bin_dir / "field")
    field(args.bin_dir / "field", relay=True)
    trace = args.bin_dir / "trace"
    fixture = subprocess.check_output([trace, "capture"], timeout=60)
    first = subprocess.check_output([trace, "replay"], input=fixture, timeout=30)
    second = subprocess.check_output([trace, "replay"], input=fixture, timeout=30)
    if first != second or json.loads(first)["delivered"] < 1:
        raise ValueError("schedule replay diverged")
    modified = json.loads(fixture)
    modified["expected"]["sent"] += 1
    if subprocess.run([trace, "replay"], input=json.dumps(modified).encode(),
                      stderr=subprocess.DEVNULL, timeout=30).returncode == 0:
        raise ValueError("replay accepted changed counters")
    binary = args.bin_dir / "qualification"
    report = json.loads(subprocess.check_output([binary, str(args.seconds), binary], timeout=args.seconds + 120))
    print(json.dumps(report, sort_keys=True), flush=True)
    check_report(report, args.seconds, args.min_mib, args.p99_ms)


if __name__ == "__main__":
    main()

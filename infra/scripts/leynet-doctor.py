#!/usr/bin/env python3
"""Inspect LeyNet network snapshots and channel counters without disclosing peer identities."""
import argparse
import json
import sys
import os
from contextlib import nullcontext

LIMIT = 32 * 1024 * 1024
PEERS = {
    "connecting": "Check the meeting endpoint and network generation.",
    "negotiating": "Check that both peers support authenticated offers.",
    "incompatible": "Upgrade the incompatible endpoint before opening a channel.",
    "awaiting_directory": "Restore owner connectivity and refresh the directory lease.",
    "online": "",
}
DIRECTORIES = {
    "current": "",
    "offline": "The owner is away. Members stay connected until the remaining time runs out.",
    "missing": "Restore the owner. Other members are unreachable until it returns.",
}
CHANNELS = {
    "opening": "Check the authorized peer, channel name and delivery mode on both ends.",
    "ready": "",
    "reconnecting": "Wait for a fresh path and verify roster membership.",
    "denied": "Check roster access, and the application policy on both ends.",
    "unavailable": "Check peer reachability and inspect retry and queue counters.",
    "closed": "Open a fresh channel if the application still needs it.",
    "delivery_uncertain": "Check the remote receipt before retrying any mutation.",
}


def count(value):
    if type(value) is not int or value < 0 or value >= 2**64:
        raise ValueError
    return value


CAUSES = {
    **CHANNELS,
    "sack_repair": "Check for loss or reordering if fast repairs persist.",
    "retransmit_timeout": "Inspect sustained loss, delay and pacing.",
    "partial_group_delivery": "Reconcile uncertain group receipts before resending.",
    "enrollment_pending": "Reconcile saved enrollments before pairing again.",
    "suspended": "Resume the network before sending.",
    **dict.fromkeys(("device_replaced", "membership_changed", "removed", "paired", "carrier_changed",
                     "resumed", "shutdown", "direct_path", "relay_path"), ""),
}


def timeline(view, channel):
    rows = view["observations"]
    used, limit = count(view["channels_in_use"]), count(view["channel_limit"])
    if (not isinstance(rows, list) or len(rows) > 128 or used > limit
            or not isinstance(view["suspended"], bool)):
        raise ValueError
    summary = {"channels_in_use": used, "channel_limit": limit, "suspended": view["suspended"]}
    actions, history = [], []
    previous, elapsed = 0, 0
    if channel is not None:
        count(channel)
    for row in rows:
        seq, ms, local = count(row["sequence"]), count(row["elapsed_ms"]), row["channel"]
        if seq <= previous or ms < elapsed:
            raise ValueError
        previous, elapsed = seq, ms
        if local is not None:
            count(local)
        cause = row["cause"]
        advice = CAUSES[cause]
        if channel is not None and local not in (None, channel):
            continue
        history.append({"sequence": seq, "elapsed_ms": ms, "channel": local, "cause": cause})
        if advice:
            actions.append(advice)
    if used == limit:
        actions.append("Close unused channels before opening more.")
    return {"summary": summary, "history": history, "actions": list(dict.fromkeys(actions))}


def diagnose(view, selected=None, channel=None):
    # Only emit fixed labels, booleans and validated numbers. Never echo input.
    if not isinstance(view, dict):
        raise ValueError
    if "observations" in view and selected is None:
        return timeline(view, channel)
    if channel is not None:
        raise ValueError
    actions = []
    if "peers" in view:
        running, peers = view["running"], view["peers"]
        if not isinstance(running, bool) or not isinstance(peers, list) or len(peers) > 256 * 254 - 1:
            raise ValueError
        summary = {"running": running, "peers": len(peers), "relayed": 0, "dropped": count(view["dropped"])}
        if view.get("directory") is not None:
            state = view["directory"]["state"]
            advice = DIRECTORIES[state]
            if advice and view.get("owner") is not True:
                actions.append(advice)
            summary["directory"] = state
            if state == "offline":
                summary["remaining_seconds"] = count(view["directory"]["remaining_seconds"])
        # CLI status adds application health. A fresh owner can be ready
        # before the first invitation starts the transport worker.
        health = view.get("health")
        if (not peers and view.get("owner") is True and isinstance(health, dict)
                and health.get("state") == "ready"):
            if view.get("inviting") is not True:
                actions.append("Invite a device to this network.")
        elif not running:
            actions.append("Start or resume this host before opening a channel.")
        if selected is not None and not 1 <= selected <= len(peers):
            raise ValueError
        for index, peer in enumerate(peers, start=1):
            if not isinstance(peer, dict) or not isinstance(peer["relayed"], bool):
                raise ValueError
            state = peer["state"]
            advice = PEERS[state]
            summary[state] = summary.get(state, 0) + 1
            summary["relayed"] += int(peer["relayed"])
            if index == selected:
                summary["selected_state"] = state
                summary["selected_relay"] = peer["relayed"]
                for field in ("latency_ms", "path_revision"):
                    if peer.get(field) is not None:
                        summary[field] = count(peer[field])
                if peer["relayed"]:
                    actions.append("This peer uses a relay. Check UDP reachability before tuning windows.")
            if running and advice and selected in (None, index):
                actions.append(advice)
    else:
        if selected is not None:
            raise ValueError
        state = view["state"]
        advice = CHANNELS[state]
        summary = {field: count(view[field]) for field in (
            "waiting_writes", "unread_messages", "retransmitted_frames",
            "backpressure", "reconnects", "sent", "received", "dropped",
        )}
        summary["state"] = state
        if advice:
            actions.append(advice)
        for field in ("peer_window_bytes", "pacing_queue", "delivered_bytes_per_second", "smoothed_rtt_us",
                      "observation_id", "pacing_bytes_per_second", "fast_retransmitted_frames"):
            if view.get(field) is not None:
                summary[field] = count(view[field])
        capacity = count(view.get("queue_capacity", 8))
        if summary["unread_messages"] >= capacity:
            actions.append("Drain the receive queue concurrently with sends.")
        if summary["waiting_writes"] >= capacity:
            actions.append("Bound concurrent writes and check the remote reader.")
    return {"summary": summary, "actions": list(dict.fromkeys(actions))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit a redacted JSON object")
    parser.add_argument("--watch", action="store_true", help="read newline-delimited live JSON")
    parser.add_argument("--channel", type=int, help="filter a timeline by channel observation ID")
    parser.add_argument("--peer", type=int, help="explain one peer by its one-based position")
    parser.add_argument("--capture", help="create a new file containing only redacted reports")
    args = parser.parse_args()
    stream = sys.stdin.buffer
    read = stream.readline if args.watch else stream.read
    capture = (open(args.capture, "x", opener=lambda path, flags: os.open(path, flags, 0o600))
               if args.capture else nullcontext())
    previous = {}
    try:
        with capture as output:
            while True:
                data = read(LIMIT + 1)
                if not data and args.watch:
                    break
                if len(data) > LIMIT:
                    raise ValueError
                report = diagnose(json.loads(data), args.peer, args.channel)
                summary = report["summary"]
                if args.watch:
                    report["changes"] = {k: n - previous[k] for k, n in summary.items()
                                         if k in previous and type(n) is int and type(previous[k]) is int}
                    previous = summary
                encoded = json.dumps(report, sort_keys=True)
                if output:
                    print(encoded, file=output, flush=True)
                if args.json:
                    print(encoded, flush=True)
                else:
                    for key, value in summary.items():
                        print(f"{key:<28} {value}")
                    for row in report.get("history", []):
                        channel = "network" if row["channel"] is None else row["channel"]
                        print(f"{row['elapsed_ms']:>8} ms   {channel}   {row['cause']}")
                    for action in report["actions"]:
                        print(f"* {action}")
                    sys.stdout.flush()
                if not args.watch:
                    break
    except (ValueError, KeyError, TypeError, RecursionError):
        sys.exit("Expected a valid timeline, snapshot or channel counters of at most 32 MiB per sample.")


if __name__ == "__main__":
    main()

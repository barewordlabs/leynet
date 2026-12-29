#!/usr/bin/env python3
"""Focused WAN harness tests. No network calls or builds."""

import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("wan", Path(__file__).with_name("check-wan.py"))
wan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wan)


def metrics(role, messages=64):
    send = role == "send"
    return {
        "sender": send, "seconds": 4, "messages": messages,
        "verified_bytes": messages * wan.MESSAGE_BYTES, "mib_per_second": messages / 64,
        "p99_echo_ms": 38 if send else None, "relayed": True, "reconnects": 0,
        "confirmed_messages": messages, "retransmitted_frames": 3,
    }


class Wan(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.args = SimpleNamespace(
            plan=root / "plan.json", sender=root / "sender.json",
            receiver=root / "receiver.json", receipt=root / "receipt.json",
        )
        self.plan = wan.make_plan("1.1.1.1", "8.8.8.8", "https://witness.example/address", "relay",
                                  wan.limits(3, 0.5, 50))
        wan.write_json(self.args.plan, self.plan)
        self.sender = self.artifact("send", ["0" * 64, "1" * 64])
        self.receiver = self.artifact("receive", ["2" * 64, "3" * 64])

    def artifact(self, role, machine):
        return {
            "schema": 1, "kind": "wan-endpoint", "plan": wan.digest(self.plan), "role": role,
            "machine": machine, "egress_checked": True, "field_sha256": "4" * 64, "metrics": metrics(role),
        }

    def write_artifacts(self):
        self.args.sender.write_text(json.dumps(self.sender))
        self.args.receiver.write_text(json.dumps(self.receiver))

    def test_matching_reports_write_a_redacted_receipt(self):
        self.write_artifacts()
        wan.verify(self.args)
        report = wan.read_json(self.args.receipt, "test receipt")
        self.assertEqual(report["kind"], "operator-attested-wan")
        self.assertEqual(report["sender"]["metrics"]["verified_bytes"], 4194304)
        self.assertEqual(report["sender"]["metrics"]["p99_echo_ms"], 38)
        self.assertEqual(report["route_at_completion"], "relay")
        self.assertEqual(stat.S_IMODE(self.args.receipt.stat().st_mode), 0o600)
        for private in ("https://", "1.1.1.1", "8.8.8.8", "machine", "egress", self.sender["machine"][0]):
            self.assertNotIn(private, self.args.receipt.read_text())

    def test_missing_host_and_missing_machine_evidence_fail(self):
        wan.write_json(self.args.sender, self.sender)
        with self.assertRaisesRegex(wan.CheckError, "missing or unreadable receiver artifact"):
            wan.verify(self.args)
        self.receiver["machine"] = []
        self.write_artifacts()
        with self.assertRaisesRegex(wan.CheckError, "receive machine evidence"):
            wan.verify(self.args)
        self.assertFalse(self.args.receipt.exists())

    def test_shared_kernel_and_stale_plan_fail(self):
        self.receiver["machine"][0] = self.sender["machine"][1]
        self.write_artifacts()
        with self.assertRaisesRegex(wan.CheckError, "same machine"):
            wan.verify(self.args)
        self.receiver["plan"] = "5" * 64
        self.write_artifacts()
        with self.assertRaisesRegex(wan.CheckError, "mismatched receive artifact"):
            wan.verify(self.args)
        self.assertFalse(self.args.receipt.exists())

    def test_loopback_receipt_cannot_stand_in_for_wan_endpoint(self):
        self.write_artifacts()
        wan.receipt(self.args.receiver.with_name("loopback.json"), "loopback", "5" * 64,
                    "relay", self.plan["limits"], self.sender, self.receiver)
        self.args.receiver = self.args.receiver.with_name("loopback.json")
        with self.assertRaisesRegex(wan.CheckError, "mismatched receive artifact"):
            wan.verify(self.args)
        self.assertFalse(self.args.receipt.exists())

    def test_mismatched_delivery_latency_and_route_fail(self):
        cases = [
            (metrics("send"), metrics("receive", 63), "disagree on delivered bytes"),
            (dict(metrics("send"), confirmed_messages=63), metrics("receive"), "exact message and byte counts"),
            (dict(metrics("send"), p99_echo_ms=51), metrics("receive"), "p99 echo exceeds"),
            (dict(metrics("send"), p99_echo_ms=True), metrics("receive"), "invalid field send echo p99"),
            (dict(metrics("send"), relayed=False), metrics("receive"), "requested path"),
            (dict(metrics("send"), reconnects=1), metrics("receive"), "reconnected"),
            (dict(metrics("send"), seconds=float("nan")), metrics("receive"), "inconsistent timing"),
            (dict(metrics("send"), mib_per_second=10), metrics("receive"), "inconsistent timing"),
            (metrics("send", 16), metrics("receive", 16), "throughput is below"),
        ]
        for sender, receiver, error in cases:
            with self.subTest(error=error):
                self.sender["metrics"] = sender
                self.receiver["metrics"] = receiver
                self.write_artifacts()
                with self.assertRaisesRegex(wan.CheckError, error):
                    wan.verify(self.args)
                self.assertFalse(self.args.receipt.exists())

    def test_rejects_shared_egress_and_credentials(self):
        cases = [
            ("1.1.1.1", "1.1.1.1", "https://witness.example", "distinct public"),
            ("127.0.0.1", "8.8.8.8", "https://witness.example", "public IP"),
            ("224.0.0.1", "8.8.8.8", "https://witness.example", "public IP"),
            ("2606:4700::123", "2606:4700::456", "https://witness.example", "separate IPv6"),
            ("1.1.1.1", "2606:4700::123", "https://witness.example", "same family"),
            ("1.1.1.1", "8.8.8.8", "https://user:secret@witness.example", "without credentials"),
            ("1.1.1.1", "8.8.8.8", "https://witness.example?token=secret", "without credentials"),
        ]
        for left, right, witness, error in cases:
            with self.subTest(error=error):
                with self.assertRaisesRegex(wan.CheckError, error):
                    wan.make_plan(left, right, witness, "relay", self.plan["limits"])

    def test_endpoint_checks_egress_before_and_after_field(self):
        self.enterContext(patch.object(wan.sys, "stdin", io.BytesIO()))
        args = SimpleNamespace(
            plan=self.args.plan, role="send", artifact=self.args.sender,
            field=Path(sys.executable), store=self.args.plan.parent, namespace="org.private.namespace",
        )
        addresses = [wan.public_ip("1.1.1.1"), wan.public_ip("8.8.8.8")]
        with patch.object(wan, "machine_tokens", return_value=self.sender["machine"]), \
                patch.object(wan, "get_egress", side_effect=addresses) as witness, \
                patch.object(wan, "field_runs", return_value=[json.dumps(metrics("send")).encode()]) as field:
            with self.assertRaisesRegex(wan.CheckError, "wrong egress"):
                wan.endpoint(args)
        self.assertEqual(witness.call_count, 2)
        self.assertIsNone(field.call_args.args[1][0][1])
        self.assertFalse(args.artifact.exists())

        with patch.object(wan, "machine_tokens", return_value=self.sender["machine"]), \
                patch.object(wan, "get_egress", return_value=addresses[0]), \
                patch.object(wan, "field_runs", return_value=[json.dumps(metrics("send")).encode()]):
            wan.endpoint(args)
        raw = args.artifact.read_text()
        for private in (args.namespace, str(args.field), str(args.store), "https://", "1.1.1.1"):
            self.assertNotIn(private, raw)
        self.assertEqual(wan.load_endpoint(args.artifact, self.plan, "send")["metrics"], metrics("send"))

    def test_timeout_reaps_both_children(self):
        popen = wan.subprocess.Popen
        pids = []

        def track(*args, **kwargs):
            process = popen(*args, **kwargs)
            pids.append(process.pid)
            return process

        commands = [(["-c", "import signal; signal.pause()"], b"")] * 2
        with patch.object(wan.subprocess, "Popen", side_effect=track):
            with self.assertRaisesRegex(wan.CheckError, "timed out"):
                wan.field_runs(Path(sys.executable), commands, relay=True, timeout=0.2)
        self.assertEqual(len(pids), 2)
        for pid in pids:
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_loopback_cleans_stores_after_pairing_failure(self):
        root = self.args.plan.parent
        owner_dirs = []

        def fail(_binary, commands, **_options):
            self.assertEqual(len(commands[0][1]), 64)
            _, _, owner, guest = commands[0][0]
            owner_dirs.extend((owner, guest))
            owner.mkdir()
            guest.mkdir()
            raise wan.CheckError("fixture pairing failed")

        args = SimpleNamespace(field=Path(sys.executable), receipt=root / "local.json",
                               seconds=3, min_mib=0.1, p99_ms=500)
        with patch.object(wan, "field_runs", side_effect=fail):
            with self.assertRaisesRegex(wan.CheckError, "pairing failed"):
                wan.loopback(args)
        self.assertTrue(owner_dirs)
        for store in owner_dirs:
            self.assertFalse(store.parent.exists())
        self.assertFalse(args.receipt.exists())

    def test_output_cannot_overwrite_and_never_exposes_invalid_field_output(self):
        self.write_artifacts()
        self.args.receipt.write_bytes(b"previous receipt")
        with self.assertRaisesRegex(wan.CheckError, "output already exists"):
            wan.verify(self.args)
        self.assertEqual(self.args.receipt.read_bytes(), b"previous receipt")
        self.assertEqual(sorted(path.name for path in self.args.plan.parent.iterdir()),
                         ["plan.json", "receipt.json", "receiver.json", "sender.json"])
        with self.assertRaisesRegex(wan.CheckError, "^field -c output exceeds"):
            wan.field_runs(Path(sys.executable), [(["-c", "print('private' * 16384)"], b"")],
                           relay=False, timeout=5)


if __name__ == "__main__":
    unittest.main()

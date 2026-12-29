#!/usr/bin/env python3
"""Test the sync recovery verifier's failure detection."""

import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


CHECK = runpy.run_path(str(Path(__file__).with_name("check-sync-recovery.py")))
verify = CHECK["verify"]
original = CHECK["original"]
filename = CHECK["filename"]
wait_for = CHECK["wait_for"]
recorded_edit = CHECK["recorded_edit"]
edit_plan = CHECK["edit_plan"]
rewrite = CHECK["rewrite"]
sample_resources = CHECK["sample_resources"]


class Corpus(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for index in range(3):
            (self.root / filename(index)).write_bytes(original(index))

    def test_checks_expected_edits_and_ignores_known_state(self):
        (self.root / ".leynet-sync.json").touch()
        (self.root / ".leynet-sync.next").touch()
        (self.root / f".leynet-sync-{'0' * 16}.tmp").touch()
        (self.root / f".leynet-sync-{'0' * 32}-{'f' * 32}.part").touch()
        (self.root / filename(1)).write_bytes(b"edited")
        verify(self.root, 3, {1: b"edited"})
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            verify(self.root, 3, {})

    def test_rejects_trailing_bytes(self):
        (self.root / filename(2)).write_bytes(original(2) + b"extra")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            verify(self.root, 3, {})

    def test_partial_count_requires_valid_files(self):
        (self.root / filename(2)).unlink()
        self.assertEqual(verify(self.root, 3, {}, complete=False), 2)
        (self.root / filename(1)).write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            verify(self.root, 3, {}, complete=False)

    def test_rejects_missing_files_and_unknown_hidden_entries(self):
        (self.root / filename(1)).unlink()
        with self.assertRaisesRegex(ValueError, "first missing 000001.bin"):
            verify(self.root, 3, {})
        (self.root / ".leynet-sync-unexpected").touch()
        with self.assertRaisesRegex(ValueError, "unexpected entry"):
            verify(self.root, 3, {})

    def test_rejects_extra_numbered_file_and_metadata_directory(self):
        extra = self.root / filename(3)
        extra.write_bytes(original(3))
        with self.assertRaisesRegex(ValueError, "unexpected file"):
            verify(self.root, 3, {})
        extra.unlink()
        (self.root / ".leynet-sync.json").mkdir()
        with self.assertRaisesRegex(ValueError, "unexpected entry"):
            verify(self.root, 3, {})

    def test_local_edit_requires_matching_complete_journal_record(self):
        state = self.root / ".leynet-sync.json"
        name = filename(1)
        digest = hashlib.sha256(b"edited").hexdigest()
        record = {"path": name, "entry": {"sha256": digest, "deleted": False}}
        line = json.dumps(record)
        state.write_text('{"format_version":2}\n' + line)
        self.assertFalse(recorded_edit(self.root, name, digest))
        with state.open("a") as journal:
            journal.write("\n")
        self.assertTrue(recorded_edit(self.root, name, digest))
        record["entry"]["deleted"] = True
        with state.open("a") as journal:
            journal.write(json.dumps(record) + "\n")
        self.assertFalse(recorded_edit(self.root, name, digest))

    def test_repeated_edits_choose_distinct_paths_and_preserve_sizes(self):
        choices = Mock(return_value=[2, 0, 1])
        with patch.dict(edit_plan.__globals__, random=SimpleNamespace(
            SystemRandom=lambda: SimpleNamespace(sample=choices)
        )):
            live, (offline_index, offline_data) = edit_plan(3, 2)
        choices.assert_called_once_with(range(3), 3)
        self.assertEqual(list(live), [2, 0])
        self.assertEqual(offline_index, 1)
        edits = {**live, offline_index: offline_data}
        for index, data in edits.items():
            path = self.root / filename(index)
            old = path.stat()
            self.assertNotEqual(data, original(index))
            rewrite(path, data)
            self.assertEqual(path.stat().st_ino, old.st_ino)
            self.assertEqual(path.stat().st_size, old.st_size)
        verify(self.root, 3, edits)


class Deadline(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def process(code):
        return SimpleNamespace(transport=SimpleNamespace(get_returncode=lambda: code),
                               diagnostic=lambda: f"exit {code}")

    async def test_each_rolling_upgrade_direction_and_journal(self):
        transfers, reopened = [], []

        @asynccontextmanager
        async def command(binary, directory, profile, action, *args):
            async def finish(_timeout):
                if action == "send":
                    target, source = args[-2:]
                    transfers.append((binary, profile, target))
                    (directory / f"inbox-{target}" / Path(source).name).write_bytes(Path(source).read_bytes())
                elif action == "transfers":
                    reopened.append((binary, profile))
            if action == "up":
                Path(args[-1]).mkdir(exist_ok=True)
            child = self.process(None)
            child.finish = finish
            yield child

        upgrade = CHECK["rolling_upgrade"]
        with tempfile.TemporaryDirectory() as root, patch.dict(upgrade.__globals__, client=command, report=lambda _: None):
            await upgrade("old", "new", Path(root), 1)
        self.assertEqual(len(transfers), 8)
        for side, other in (("member", "owner"), ("owner", "member")):
            for binary in ("old", "new"):
                self.assertEqual(transfers.count((binary, side, other)), 2)
                self.assertEqual(reopened.count((binary, side)), 1)

    async def test_a_stalled_replica_has_a_deadline(self):
        with self.assertRaisesRegex(ValueError, "did not finish within"):
            await asyncio.wait_for(
                wait_for({"member": self.process(None)}, lambda: False, 0.02, 0.003), 1
            )

    async def test_a_dead_process_fails_even_when_the_files_are_present(self):
        with self.assertRaisesRegex(ValueError, "owner exited during sync .*exit 7"):
            await wait_for({"owner": self.process(7)}, lambda: True, 1, 0.1)

    async def test_resource_gates_require_samples_for_each_client(self):
        peers = {name: self.process(None) for name in ("owner", "member")}
        with patch.dict(sample_resources.__globals__,
                        cpu_seconds=Mock(side_effect=[{"owner": 1.0, "member": 1.0}, {"owner": 1.0}]),
                        descriptor_counts=Mock(side_effect=[{"member": 40}, {"owner": 40, "member": 40}]),
                        report=lambda _: None):
            with self.assertRaisesRegex(
                ValueError, "member missing from idle CPU sample.*owner missing from open descriptor sample"
            ):
                await sample_resources(peers, 0.001, 40, 1)

    async def test_resource_gates_enforce_each_clients_budget(self):
        peers = {name: self.process(None) for name in ("owner", "member")}
        before = {"owner": 1.0, "member": 1.0}
        after = {"owner": 1.5, "member": 1.0}
        fd_start = {"owner": 40, "member": 41}
        fd_end = {"owner": 40, "member": 40}
        with patch.dict(sample_resources.__globals__,
                        cpu_seconds=Mock(side_effect=[before, after]),
                        descriptor_counts=Mock(side_effect=[fd_start, fd_end]),
                        time=SimpleNamespace(monotonic=Mock(side_effect=[1.0, 11.0])),
                        report=lambda _: None):
            with self.assertRaisesRegex(
                ValueError, "owner used 5.00% of one core, limit 4%.*member had 41 open descriptors, limit 40"
            ):
                await sample_resources(peers, 0.001, 40, 4)


if __name__ == "__main__":
    unittest.main()

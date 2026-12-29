#!/usr/bin/env python3
"""Check the release steps that otherwise only run with real credentials."""

import asyncio
from contextlib import contextmanager, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from unittest import mock

HERE = Path(__file__).resolve().parent
PROGRAMS = ("leynet", "leynetd", "leynet-meet", "libleynet_ffi.dylib")
# Stands in for codesign, ditto and xcrun. It notes each call.
TOOL = """#!/bin/sh
echo "$(basename "$0") $*" >> "$CALLS"
case "$1 $2" in
"notarytool submit") printf '%s\\n' "$ANSWER"; exit "$CODE" ;;
"notarytool log") echo "the signature is not valid" ;;
esac
"""

# Exercises the actual pipe and process lifecycle on all package CI platforms.
FIRST_USE_CLIENT = r"""
import os, pathlib, shutil, sys, threading

fault, action, *args = sys.argv[1:]
directory = pathlib.Path(os.environ['LEYNET_HOME']).parent
code = b'lyn1/127.0.0.1:12345/98765432'
if action == 'invite':
    if fault == 'occupied' or (fault == 'occupied-once' and not (directory / 'tried').exists()):
        home = pathlib.Path(os.environ['LEYNET_HOME'])
        home.mkdir()
        (home.parent / 'tried').touch()
        os.write(2, b'Address already in use')
        raise SystemExit(1)
    if fault == 'invite-eof':
        raise SystemExit(7)
    if fault == 'invite-silent':
        threading.Event().wait(20)
    elif fault == 'invite-overlong':
        os.write(1, b'x' * 512)
    elif fault == 'invite-partial':
        os.write(1, code)
    else:
        os.write(1, code + b'\n')
    if fault in ('invite-partial', 'invite-overlong', 'invite-complete'):
        threading.Event().wait(20)
elif action == 'join':
    assert sys.stdin.buffer.readline().strip() == code
    if fault == 'join':
        os.write(2, b'Waiting for approval. Sensitive stdout or stderr: ' + code + b'\n')
        threading.Event().wait(20)
elif action == 'up':
    if fault == 'up-exit':
        raise SystemExit(6)
    threading.Event().wait(20)
elif action == 'send':
    if fault == 'send-exit':
        os.write(2, b'The peer is unavailable or timed out. ' + code + b'\n')
        raise SystemExit(4)
    if fault == 'send':
        threading.Event().wait(20)
    if fault != 'receipt':
        inbox = directory / 'inbox'
        inbox.mkdir()
        shutil.copyfile(args[1], inbox / 'sent.bin')
elif fault == 'create':
    threading.Event().wait(20)
"""


@unittest.skipIf(os.name == "nt", "a shell script")
class Notarize(unittest.TestCase):
    def sign(self, answer, code=0):
        with tempfile.TemporaryDirectory(prefix="leynet-sign-") as folder:
            folder = Path(folder)
            tools, release, calls = folder / "tools", folder / "release", folder / "calls"
            tools.mkdir()
            release.mkdir()
            for name in ("codesign", "ditto", "xcrun"):
                (tools / name).write_text(TOOL)
                (tools / name).chmod(0o755)
            for name in PROGRAMS:
                (release / name).write_bytes(b"program")
            env = os.environ | {
                "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
                "CALLS": str(calls), "ANSWER": answer, "CODE": str(code),
                "SIGNING_IDENTITY": "Developer ID Application: Test", "NOTARY_KEY": "key.p8",
                "NOTARY_KEY_ID": "id", "NOTARY_ISSUER": "issuer",
            }
            done = subprocess.run([HERE / "sign-macos.sh", release], env=env, capture_output=True, text=True)
            return done, calls.read_text()

    def test_goes_on_when_apple_accepts(self):
        done, calls = self.sign(json.dumps({"id": "1-2", "status": "Accepted"}))
        self.assertEqual(done.returncode, 0, done.stderr)
        for line, step in zip(calls.splitlines(), ("--sign", "--verify")):
            self.assertIn(step, line)
            self.assertEqual([Path(name).name for name in line.split()[-4:]], list(PROGRAMS))
        self.assertNotIn("notarytool log", calls)

    def test_stops_and_shows_why_when_apple_refuses(self):
        for status in ("Invalid", "Rejected", "In Progress"):
            done, calls = self.sign(json.dumps({"id": "1-2", "status": status}))
            self.assertEqual(done.returncode, 1, status)
            self.assertIn("the signature is not valid", done.stderr)
            self.assertIn("notarytool log 1-2 --key key.p8", calls)

    def test_stops_without_an_answer(self):
        done, _ = self.sign("no network", code=69)
        self.assertEqual(done.returncode, 1)
        self.assertIn("no network", done.stderr)
        for answer in ("", "not JSON", "{}"):
            self.assertNotEqual(self.sign(answer)[0].returncode, 0, answer)


class ToolArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("check_package", HERE / "check-package.py")
        cls.check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.check)

    def test_archive_rejects_duplicate_members_before_collapsing_names(self):
        with tempfile.TemporaryDirectory() as folder:
            for suffix in ["zip", "tar.gz"]:
                path = Path(folder) / f"tools.{suffix}"
                for duplicate in [False, True]:
                    with self.subTest(suffix=suffix, duplicate=duplicate):
                        entries = [("README.md" if duplicate else "LICENSE", b"first"),
                                   ("README.md", b"second")]
                        if suffix == "zip":
                            with zipfile.ZipFile(path, "w") as archive, warnings.catch_warnings():
                                warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
                                for name, data in entries:
                                    archive.writestr(name, data)
                        else:
                            with tarfile.open(path, "w:gz") as archive:
                                for name, data in entries:
                                    item = tarfile.TarInfo(name)
                                    item.size = len(data)
                                    archive.addfile(item, io.BytesIO(data))
                        if duplicate:
                            with self.assertRaisesRegex(ValueError, "duplicate archive member"):
                                self.check.read(path)
                        else:
                            self.assertEqual(self.check.read(path),
                                             {name: (data, False) for name, data in entries})

    def test_sdk_runs_the_staged_guide_and_library_in_isolation(self):
        files = {"lib/leynet_ffi.dll": (b"staged", True),
                 "python/tests/test_guide.py": (b"fixture", False)}

        def verify(command, *, cwd, env, check, timeout):
            self.assertTrue(check and timeout > 0)
            self.assertIn("-I", command)
            self.assertEqual(Path(env["LEYNET_LIB_PATH"]).read_bytes(), b"staged")
            self.assertEqual((cwd / "python/tests/test_guide.py").read_bytes(), b"fixture")
            raise subprocess.CalledProcessError(1, command)

        with mock.patch.object(subprocess, "run", side_effect=verify) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                self.check.run_sdk(files)
            self.assertFalse(run.call_args.kwargs["cwd"].exists())

    def test_cross_target_is_distinguished_from_native(self):
        with (mock.patch.object(self.check.platform, "system", return_value="Darwin"),
              mock.patch.object(self.check.platform, "machine", return_value="arm64")):
            self.assertTrue(self.check.executable_here("aarch64-apple-darwin"))
            self.assertFalse(self.check.executable_here("x86_64-apple-darwin"))
            self.assertFalse(self.check.executable_here("aarch64-unknown-linux-gnu"))

    def test_windows_cleanup_does_not_repeat_first_use_or_hide_its_error(self):
        with (mock.patch.object(self.check.sys, "platform", "win32"),
              mock.patch.object(self.check.time, "sleep"),
              mock.patch.object(self.check.tempfile, "TemporaryDirectory") as temp,
              mock.patch.object(self.check, "first_use", side_effect=ValueError("delivery")) as use):
            temp.return_value.name = "unused"
            remove = temp.return_value.cleanup
            remove.side_effect = [PermissionError(), PermissionError(), None]
            with self.assertRaisesRegex(ValueError, "delivery"):
                self.check.run_programs({})
            use.assert_called_once()
            self.assertEqual(remove.call_count, 3)

    def test_only_transient_windows_permission_errors_are_tolerated(self):
        for platform, error, calls in [("win32", PermissionError, 21),
                                       ("win32", OSError, 1), ("darwin", PermissionError, 1)]:
            with (self.subTest(platform=platform, error=error),
                  mock.patch.object(self.check.sys, "platform", platform),
                  mock.patch.object(self.check.time, "sleep")):
                directory = mock.Mock()
                directory.cleanup.side_effect = error
                with self.assertRaises(error):
                    self.check.cleanup(directory)
                self.assertEqual(directory.cleanup.call_count, calls)

    @contextmanager
    def stub_first_use(self, fault):
        started = []
        subprocess_exec = asyncio.BaseEventLoop.subprocess_exec

        async def launch(loop, factory, program, action, *arguments, **options):
            transport, protocol = await subprocess_exec(
                loop, factory, sys.executable, "-I", "-B", "-c", FIRST_USE_CLIENT,
                fault, action, *arguments, **options)
            started.append((action, transport))
            if fault == "up-exit" and action == "up":
                # The fake sender writes the file itself, even if the receiver
                # never starts. Deliver the simulated receiver exit first.
                await asyncio.wait_for(asyncio.shield(protocol.closed), timeout=5)
            return transport, protocol

        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            program = directory / ("leynet.exe" if os.name == "nt" else "leynet")
            program.touch()
            with mock.patch.object(asyncio.BaseEventLoop, "subprocess_exec", launch):
                yield directory, started
            self.assertEqual(list(directory.iterdir()), [program])
            for action, transport in started:
                self.assertIsNotNone(transport.get_returncode(), action)

    def test_first_use_completes_stages_and_reaps_the_receiver(self):
        with self.stub_first_use("none") as (directory, started):
            stages = []
            self.check.first_use(directory, report=stages.append, timeout=2)
            self.assertTrue(stages[0].startswith("LAN route is "))
            self.assertEqual([line.split()[0] for line in stages[1:]],
                             ["lan", "create", "invite-code", "join", "invite-complete",
                              "start-inbox", "send", "verify-receipt"])
            self.assertEqual([action for action, _ in started],
                             ["create", "invite", "join", "up", "send"])

    def test_first_use_bounds_each_subprocess_and_hides_the_code(self):
        cases = [
            ("create", "create.*exceeded", ["create"]),
            ("invite-eof", "invite-code.*complete invitation line.*exit 7", ["create", "invite"]),
            ("invite-overlong", "invite-code.*complete invitation line", ["create", "invite"]),
            ("invite-silent", "invite-code.*no invitation line", ["create", "invite"]),
            ("invite-partial", "invite-code.*no invitation line", ["create", "invite"]),
            ("join", "join.*exceeded.*awaiting approval", ["create", "invite", "join"]),
            ("invite-complete", "invite-complete.*exceeded", ["create", "invite", "join"]),
            ("send", r"send.*exceeded.*up \(stopped by verifier", ["create", "invite", "join", "up", "send"]),
            ("send-exit", "send.*failed.*exit 4.*peer unavailable", ["create", "invite", "join", "up", "send"]),
            ("up-exit", r"verify-receipt.*up exited.*up \(exit 6", ["create", "invite", "join", "up", "send"]),
            ("receipt", "verify-receipt.*inbox did not contain", ["create", "invite", "join", "up", "send"]),
        ]
        for fault, message, actions in cases:
            with self.subTest(fault=fault), self.stub_first_use(fault) as (directory, started):
                with self.assertRaisesRegex(ValueError, message) as failure:
                    self.check.first_use(directory, timeout=0.75)
                self.assertNotIn("98765432", str(failure.exception))
                self.assertNotIn("Sensitive stdout", str(failure.exception))
                self.assertEqual([action for action, _ in started], actions)

    def test_first_use_retries_only_a_confirmed_bind_collision(self):
        with self.stub_first_use("occupied-once") as (directory, started):
            self.check.first_use(directory, timeout=3)
            self.assertEqual([action for action, _ in started],
                             ["create", "invite", "create", "invite", "join", "up", "send"])
        with self.stub_first_use("occupied") as (directory, started):
            with self.assertRaisesRegex(ValueError, "address already in use"):
                self.check.first_use(directory, timeout=3)
            self.assertEqual([action for action, _ in started], ["create", "invite"] * 4)

    def test_repeat_runs_every_attempt_and_fails_after_any_failure(self):
        output = io.StringIO()
        with (mock.patch.object(self.check, "first_use", side_effect=[None, ValueError("send failed"), None]) as use,
              redirect_stdout(output)):
            with self.assertRaisesRegex(ValueError, "1/3 first-use attempts failed"):
                self.check.repeat_first_use(Path("staged"), 3)
        self.assertEqual(use.call_count, 3)
        self.assertIn("2/3 FAILED", output.getvalue())
        self.assertIn("3/3 PASSED", output.getvalue())


class Qualification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("qualification", HERE / "check-qualification.py")
        cls.check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.check)

    def test_route_clock_loss_and_budget_must_match(self):
        report = dict(mode="shaped", virtual_time=True, messages=16, message_bytes=65536,
                      verified_bytes=1048576, echoes=128, direct_afterwards=True,
                      wire=dict(delivered=2000, dropped=3), echo_p50_us=90000, echo_p99_us=220000,
                      bulk_allocations=None, bulk_allocated_bytes=None,
                      echo_allocations=None, echo_allocated_bytes=None)
        counted = dict(report, bulk_allocations=2000, bulk_allocated_bytes=4000000,
                       echo_allocations=1600, echo_allocated_bytes=2000000)

        def run(plain, measured):
            with mock.patch.object(self.check, "passes", return_value=[(False, plain), (True, measured)]):
                self.check.allocation_pass("throughput", "shaped", 1, 128, 500)

        run(report, counted)
        for change in [dict(direct_afterwards=False), dict(mode="warm"), dict(virtual_time=False),
                       dict(wire=dict(delivered=2000, dropped=0)), dict(verified_bytes=1048575),
                       dict(echo_p99_us=500001), dict(echo_allocations=1)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                run(report | change, counted)
        for change in [dict(bulk_allocations=True), dict(echo_allocations=0), dict(bulk_allocated_bytes=8388608)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                run(report, counted | change)

    def test_active_peers_must_still_deliver_after_replacement(self):
        def phase(messages):
            return dict(verified_messages=messages, verified_bytes=messages * 65536,
                        seconds=1, mib_per_second=messages / 16, allocations=None, allocated_bytes=None,
                        direct_pairs_before=0, direct_pairs_after=2)
        report = dict(members=4, pairs=2, message_bytes=65536, continued_pairs=1,
                      revoked_pair_rejected=True, window_messages=4,
                      initial_transfer=phase(32), recovery_transfer=phase(8))
        for change in [dict(continued_pairs=0), dict(revoked_pair_rejected=False),
                       dict(recovery_transfer=phase(7)), dict(initial_transfer=phase(33))]:
            with (self.subTest(change=change), self.assertRaises(ValueError),
                  mock.patch.object(self.check, "passes", return_value=[(False, report | change)])):
                self.check.active_roster("roster", 4)


class Formula(unittest.TestCase):
    def test_description_follows_the_rules_of_homebrew(self):
        spec = importlib.util.spec_from_file_location("formula", HERE / "homebrew-formula.py")
        formula = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(formula)
        text = formula.render_formula(version="1.2.3", repo="a/b", digests=dict.fromkeys(formula.TARGETS, "0" * 64))
        description = re.search(r'^  desc "(.*)"$', text, re.MULTILINE).group(1)
        self.assertLess(len(description), 80)
        self.assertNotRegex(description, r"(?i)^(an?|the|leynet)\b|\.$")


if __name__ == "__main__":
    unittest.main()

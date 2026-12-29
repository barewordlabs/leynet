#!/usr/bin/env python3
"""Test the packaged SDK matrix harness without compiling a client."""

import importlib.util
import json
import os
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sdk_matrix", HERE / "check-sdk-matrix.py")
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)


class Archive(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.target = "aarch64-apple-darwin"
        self.version = matrix.package.version()
        self.archive = self.root / f"leynet-sdk-{self.version}-{self.target}.tar.gz"
        self.snapshot = self.root / "snapshot"
        self.snapshot.mkdir()

    def artifact(self, cpu=0x0100000C):
        files = {name: (name.encode(), program) for name, _, program in matrix.package.sdk(self.target)}
        files["lib/libleynet_ffi.dylib"] = (struct.pack("<II", 0xFEEDFACF, cpu), True)
        files["LICENSE"] = (b"license", False)
        files[matrix.notices.NAME] = (b"notices", False)
        component = {"name": "leynet-ffi", "version": self.version}
        files[matrix.notices.BILL] = (json.dumps({"metadata": {"component": component}}).encode(), False)
        matrix.package.publish(self.root, self.archive.name, matrix.package.write(files, windows=False))

    def test_tracks_hashes_and_blocks_non_native_execution(self):
        self.artifact()
        with mock.patch.object(matrix, "same_host", return_value=False), mock.patch.object(matrix, "consumers") as run:
            report = matrix.check(self.archive)
        run.assert_not_called()
        self.assertEqual(report["archive"]["sha256"], matrix.sha256(self.archive))
        self.assertEqual(report["archive"]["shared_library"], "lib/libleynet_ffi.dylib")
        self.assertEqual(report["lanes"]["archive"]["status"], "PASS")
        self.assertEqual(report["result"], "NOT RUN")
        self.assertTrue(all(report["lanes"][name]["status"] == "NOT RUN" for name in matrix.LANES))

    def test_rejects_checksum_mismatch_before_execution(self):
        self.artifact()
        with self.archive.open("ab") as output:
            output.write(b"changed")
        report = matrix.check(self.archive)
        self.assertEqual(report["result"], "FAIL")
        self.assertIn("checksum", report["lanes"]["archive"]["detail"])

    def test_rejects_library_architecture_mismatch_even_with_matching_digest(self):
        self.artifact(cpu=0x01000007)
        with self.assertRaisesRegex(ValueError, "architecture"):
            matrix.stage_archive(self.archive, self.snapshot)

    def test_rejects_duplicate_traversal_and_non_regular_tar_members(self):
        cases = (
            [("include/leynet.h", tarfile.REGTYPE), ("include/leynet.h", tarfile.REGTYPE)],
            [("../escaped", tarfile.REGTYPE)],
            [("include/leynet.h", tarfile.SYMTYPE)],
        )
        for index, members in enumerate(cases):
            with self.subTest(members=members):
                with tarfile.open(self.archive, "w:gz") as output:
                    for name, kind in members:
                        member = tarfile.TarInfo(name)
                        member.type = kind
                        member.linkname = "../escaped"
                        output.addfile(member)
                with self.assertRaisesRegex(ValueError, "unexpected, duplicate or non-regular"):
                    matrix.extract(self.archive, self.snapshot / str(index), {"include/leynet.h"}, ".tar.gz")
        self.assertFalse((self.snapshot / "escaped").exists())

    def test_reads_regular_zip_members_and_requires_complete_inventory(self):
        archive = self.root / "sdk.zip"
        archive.write_bytes(matrix.package.write({"include/leynet.h": (b"header", False)}, windows=True))
        matrix.extract(archive, self.snapshot, {"include/leynet.h"}, ".zip")
        self.assertEqual((self.snapshot / "include/leynet.h").read_bytes(), b"header")
        with self.assertRaisesRegex(ValueError, "missing SDK members"):
            matrix.extract(archive, self.root / "second", {"include/leynet.h", "lib/leynet_ffi.dll"}, ".zip")


class Lifecycle(unittest.TestCase):
    def test_sanitizes_environment_and_stages_only_consumer_fixtures(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {
            "PATH": f".{os.pathsep}{HERE}",
            "PYTHONPATH": str(HERE),
            "NODE_OPTIONS": "--import=wrong.mjs",
            "LEYNET_LIB_PATH": "installed",
            "DYLD_LIBRARY_PATH": str(HERE),
            "CLASSPATH": "foreign.jar",
            "JAVA_TOOL_OPTIONS": "-javaagent:foreign.jar",
        }, clear=True):
            work = Path(folder)
            env = matrix.clean_env(work)
            harness, fixtures = matrix.stage_fixtures(work)
            self.assertFalse((harness.parents[1] / "crates").exists())
            self.assertEqual(matrix.sha256(harness / "fixtures/Consumer.kt"), fixtures["fixtures/Consumer.kt"])
            self.assertEqual(matrix.sha256(harness / "fixtures/guide.c"), fixtures["fixtures/guide.c"])
        self.assertEqual(env["PATH"], str(HERE))
        expected_clean = {"PYTHONPATH", "NODE_OPTIONS", "LEYNET_LIB_PATH", "DYLD_LIBRARY_PATH",
                          "CLASSPATH", "JAVA_TOOL_OPTIONS"}
        self.assertFalse(expected_clean & env.keys())
        self.assertIn("Cargo.lock", fixtures)
        self.assertIn("fixtures/Consumer.kt", fixtures)
        self.assertEqual(harness.parents[1], work / "consumer")


class Evidence(unittest.TestCase):
    def test_native_evidence_requires_each_consumer_including_the_guide(self):
        for swift in (False, True):
            checks = ["guide", "messages", "inventory", "isolation", "fanout", "fanout", "lifecycle", "host"]
            if swift:
                checks.append("swift")
            evidence = "".join(f"Consumer passed {name}\n" for name in checks)
            summary = f"All {len(checks)} consumer checks passed\n"
            self.assertTrue(matrix.consumer_summary(evidence + summary, swift))
            self.assertFalse(matrix.consumer_summary(evidence.replace("guide", "host") + summary, swift))
            self.assertFalse(matrix.consumer_summary(evidence + summary, not swift))
            self.assertFalse(matrix.consumer_summary(evidence, swift))
            self.assertFalse(matrix.consumer_summary(summary, swift))

    def test_requires_successful_python_cases_and_a_completed_unskipped_suite(self):
        entries = []
        for index, case in enumerate(matrix.PYTHON_CASES):
            messages = (" ... ok", "\nA docstring. ... ok", " ... stdout from a guide sample\nok")
            entries.append(f"{case} (module.Fixture.{case})" + messages[index % len(messages)])
        tail = f"\n\n------\nRan {len(entries)} tests in 0.01s\n\nOK\n"
        self.assertEqual(matrix.python_verdict("\n".join(entries) + tail)["status"], "PASS")
        self.assertEqual(matrix.python_verdict("\n".join(entries[1:]) + tail)["status"], "FAIL")
        self.assertEqual(matrix.python_verdict("\n".join(entries) + tail.replace("OK", "OK (skipped=1)"))["status"], "FAIL")

    def test_recognizes_node_tap_and_spec_reporters_without_accepting_skipped_cases(self):
        for symbol, template in (("#", "ok {n} - {name}"), ("ℹ", "✔ {name} (1.5ms)")):
            cases = [template.format(n=n, name=name) for n, name in enumerate(matrix.NODE_CASES, start=1)]
            count = len(cases)
            totals = {"tests": count, "pass": count, "fail": 0, "cancelled": 0, "skipped": 0, "todo": 0}
            summary = "".join(f"\n{symbol} {name} {value}" for name, value in totals.items())
            self.assertEqual(matrix.node_verdict("\n".join(cases) + summary)["status"], "PASS")
            self.assertEqual(matrix.node_verdict("\n".join(cases[1:]) + summary)["status"], "FAIL")
            self.assertEqual(matrix.node_verdict("\n".join(cases) + summary.replace("skipped 0", "skipped 1"))["status"], "FAIL")

    def test_interop_demands_every_step_and_successful_exit(self):
        output = "\n".join(f"  {marker}" for marker in matrix.INTEROP)
        self.assertEqual(matrix.markers(output, matrix.INTEROP, True)["status"], "PASS")
        self.assertEqual(matrix.markers(output, matrix.INTEROP, False)["status"], "FAIL")
        self.assertEqual(matrix.markers(output.rsplit("\n", 1)[0], matrix.INTEROP, True)["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()

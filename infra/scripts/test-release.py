#!/usr/bin/env python3
"""Check the release steps that otherwise only run with real credentials."""

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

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

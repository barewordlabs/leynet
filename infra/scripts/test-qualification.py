#!/usr/bin/env python3
from pathlib import Path
import json
import runpy
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

import notices
import package
import required_tests
from process_line import exchange

HERE = Path(__file__).parent
native = runpy.run_path(str(HERE / "check-native.py"))
perf = runpy.run_path(str(HERE / "check-performance.py"))
diagnose = runpy.run_path(str(HERE / "leynet-doctor.py"))["diagnose"]


class Qualification(unittest.TestCase):
    def test_linux_builds_cannot_overstate_runtime_compatibility(self):
        wheel = runpy.run_path(str(HERE / "package-python-wheel.py"))["wheel_platform"]
        elf = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00"
        target = "x86_64-unknown-linux-gnu"
        with patch("shutil.which", return_value="readelf"), patch("subprocess.check_output") as inspect:
            with self.assertRaisesRegex(ValueError, "does not match"):
                wheel("aarch64-unknown-linux-gnu", elf)
            inspect.return_value = "Name: GLIBC_2.2.5 Flags: none\nName: GLIBC_2.17 Flags: none"
            self.assertEqual(wheel(target, elf), "manylinux_2_28_x86_64")
            inspect.return_value += "\nName: GLIBC_2.35 Flags: none"
            self.assertEqual(package.glibc_minor(elf, maximum=35), 35)
            inspect.return_value += "\nName: GLIBC_2.38 Flags: none"
            self.assertEqual(wheel(target, elf), "manylinux_2_38_x86_64")
            with self.assertRaisesRegex(ValueError, "requires glibc 2.38"):
                package.glibc_minor(elf, maximum=35)
            for incomplete in ("", "Name: GLIBC_PRIVATE", "Name: GLIBC_2.17\nName: GLIBC_UNKNOWN"):
                inspect.return_value = incomplete
                with self.assertRaises(ValueError):
                    wheel(target, elf)

    def test_native_requires_both_process_and_host_match(self):
        target = "x86_64-pc-windows-msvc"
        path = Path(f"leynet-{package.version()}-{target}.zip")
        check = native["check_target"]
        for process, cpu in [(False, "x86_64"), (True, "aarch64"), (True, None)]:
            with patch.dict(native["CHECK"], executable_here=lambda _: process):
                with self.assertRaises(ValueError):
                    check(path, "tools", target, cpu)
        with patch.dict(native["CHECK"], executable_here=lambda _: True):
            check(path, "tools", target, "x86_64")
            with self.assertRaises(ValueError):
                check(path, "sdk", target, "x86_64")

    def test_release_requires_named_powershell_execution(self):
        name = native["POWERSHELL_TEST"]
        line = f"test {name} ... ok"
        success = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out"
        check = native["check_powershell"]
        for result in ("running 0 tests", f"test {name} ... ignored", success,
                       f"test different ... ok\n{success}", line, f"{line}\n{line}\n{success}"):
            with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout=result)), self.assertRaises(ValueError):
                check("x86_64-pc-windows-msvc")
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, stdout=f"{line}\n{success}")) as run:
            check("x86_64-pc-windows-msvc")
            self.assertIn("--ignored", run.call_args.args[0])
            self.assertIn("--exact", run.call_args.args[0])

    def test_windows_requires_every_scenario_even_when_other_filters_pass(self):
        names = required_tests.WINDOWS
        lines = [f"test {name} ... ok" for name in names]
        def report(passes, count):
            return "\n".join([*passes, f"test result: ok. {count} passed; 0 failed; 0 ignored;"])
        for i, name in enumerate(names):
            with self.subTest(name=name):
                rest = lines[:i] + lines[i+1:]
                for replacement in ([], [lines[i-1]], [f"test {name} ... ignored"], [f"test {name}_other ... ok"]):
                    observed = rest + replacement
                    with self.assertRaises(ValueError):
                        required_tests.require_passes(report(observed, len(observed)), names)
        complete = report(lines[:4], 4) + "\n" + report(lines[4:], len(lines)-4)
        required_tests.require_passes(complete, names)
        for invalid in [report(lines, 0), complete.replace("0 ignored", "1 ignored"),
                        complete.replace("0 failed", "1 failed")]:
            with self.assertRaises(ValueError):
                required_tests.require_passes(invalid, names)
        power = native["POWERSHELL_TEST"]
        target = "x86_64-pc-windows-msvc"
        results = [subprocess.CompletedProcess([], 0, stdout=output)
                   for output in (complete, report([f"test {power} ... ok"], 1))]
        with patch("subprocess.run", side_effect=results) as run:
            self.assertEqual(native["check_windows"](target), [*names, power])
            normal, ignored = (call.args[0] for call in run.call_args_list)
            self.assertEqual(run.call_args_list[0].kwargs["env"]["LEYNET_REQUIRE_WINDOWS_SHELLS"], "1")
            self.assertTrue(set(names).issubset(normal))
            self.assertIn("--exact", normal)
            self.assertNotIn("--ignored", normal)
            self.assertIn("--ignored", ignored)
            self.assertIn(power, ignored)

    def test_release_requires_native_execution_before_writing_report(self):
        target = "x86_64-apple-darwin"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tools, sdk = [base / f"{prefix}-{package.version()}-{target}.tar.gz"
                          for prefix in ("leynet", "leynet-sdk")]
            for path in (tools, sdk):
                path.write_bytes(b"test archive")
            output = base / "report.json"
            main = native["main"]
            with (patch.object(sys, "argv", ["check-native", target, str(tools), "--sdk", str(sdk),
                                            "--release", "--report", str(output)]),
                  patch.dict(main.__globals__, host_cpu=lambda _: "x86_64"),
                  patch.dict(native["CHECK"], executable_here=lambda _: True)):
                for skip in (tools, sdk):
                    def checked(path, repeat):
                        return "inspected" if path == skip else "executed"

                    with patch.dict(native["CHECK"], check=checked), self.assertRaises(ValueError):
                        main()
                    self.assertFalse(output.exists())
                with patch.dict(native["CHECK"], check=lambda *_: "executed"):
                    main()
                record = json.loads(output.read_text())
                self.assertEqual((record["first_use_passes"], record["sdk_guide"]), (5, "passed"))

    def test_watcher_binding_notices_require_the_known_license_choice(self):
        with tempfile.TemporaryDirectory() as tmp:
            binding = dict(name="dispatch2", version="0.3.1", source=None,
                           manifest_path=str(Path(tmp) / "Cargo.toml"), license_file=None,
                           license="Zlib OR Apache-2.0 OR MIT", repository="https://github.com/madsmtm/objc2")
            result = notices.collect([binding, dict(binding, name="objc2-core-services")])
            self.assertIn(b"dispatch2 v0.3.1 | Apache-2.0", result)
            self.assertIn(b"objc2-core-services v0.3.1 | Apache-2.0", result)
            self.assertIn(b"Apache License", result)
            for unknown in (dict(binding, name="other"), dict(binding, license="MIT")):
                with self.assertRaisesRegex(ValueError, "missing license text"):
                    notices.collect([unknown])

    def test_release_matrix(self):
        kinds = native["release_kinds"]
        self.assertEqual(kinds("x86_64-unknown-linux-musl"), {"tools"})
        self.assertEqual(kinds("aarch64-unknown-linux-gnu"), {"sdk"})
        self.assertEqual(kinds("x86_64-apple-darwin"), {"tools", "sdk"})
        self.assertEqual(kinds("x86_64-pc-windows-msvc"), {"tools", "sdk"})

    def test_translated_mac(self):
        with patch("subprocess.check_output", return_value="1\n"):
            self.assertIsNone(native["host_cpu"]("Darwin"))

    def test_linux_translation_cannot_qualify_native_x64(self):
        for vendor, expected in [("VirtualApple", None), ("GenuineIntel", "x86_64"),
                                 ("AuthenticAMD", "x86_64")]:
            with patch("pathlib.Path.read_text", return_value=f"vendor_id\t: {vendor}\nflags : fpu\n"):
                self.assertEqual(native["host_cpu"]("Linux"), expected)
        with patch("pathlib.Path.read_text", return_value="CPU architecture : 8\nFeatures : fp asimd\n"):
            self.assertEqual(native["host_cpu"]("Linux"), "aarch64")

    def test_bound_both_directions(self):
        for code, request in [("import time; time.sleep(30)", "x" * 1000000),
                              ("import time; print('partial', end='', flush=True); time.sleep(30)", None)]:
            with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True) as proc:
                with self.assertRaises(TimeoutError):
                    exchange(proc, request, timeout=0.25)
                self.assertIsNotNone(proc.poll())

    def test_require_a_complete_bounded_reply(self):
        for code in ("print('secret', end='')", "print('secret' * 1000)", "print()"):
            with subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True) as proc:
                with self.assertRaises(RuntimeError) as issue:
                    exchange(proc, limit=16)
                self.assertNotIn("secret", str(issue.exception))

    def test_counters_require_instructions(self):
        log = "  2.5 real 0.35 user 0.65 sys\n   65536 maximum resident set size\n"
        with self.assertRaises(ValueError):
            perf["counters"](log)
        counters = perf["counters"](log + " 34500 instructions retired\n")
        self.assertEqual(counters, dict(cpu_seconds=1, user_seconds=0.35, system_seconds=0.65,
                                        wall_seconds=2.5, instructions=34500, rss_bytes=65536))
        for label in ("0.35", "0.65"):
            split = perf["counters"](log.replace(label, "0.00") + " 34500 instructions retired\n")
            self.assertEqual(split["cpu_seconds"], split["user_seconds"] + split["system_seconds"])

    def test_cost_limits(self):
        for name in perf["COSTS"]:
            self.assertEqual(perf["growth_limit"](name + "=0.25"), (name, 0.25))
        for invalid in ("rss=0", "rss_bytes=nan", "user_seconds=inf", "cpu_seconds", "mib_per_second=0"):
            with self.assertRaises(ValueError):
                perf["growth_limit"](invalid)

    def test_owner_before_first_invite(self):
        view = dict(owner=True, peers=[], running=False, dropped=0, directory={"state": "missing"},
                    health={"state": "ready", "summary": "private"})
        self.assertEqual(diagnose(view)["actions"], ["Invite a device to this network."])
        self.assertEqual(diagnose(dict(view, inviting=True, running=True))["actions"], [])
        for health in ({"state": "paused"}, None):
            self.assertEqual(diagnose(dict(view, health=health))["actions"],
                             ["Start or resume this host before opening a channel."])
        member = diagnose(dict(view, owner=False))
        self.assertIn("Restore the owner.", member["actions"][0])
        self.assertNotIn("private", str(member))

    def test_same_build_control_is_explicit(self):
        repeated = dict(before="a", after="a")
        contrasted = dict(before="a", after="b")
        for identity, noise in [(repeated, True), (contrasted, False)]:
            perf["validate_inputs"](identity, noise)
            with self.assertRaises(ValueError):
                perf["validate_inputs"](identity, not noise)

    def test_paired_outlier(self):
        rows = [dict(before=dict(rss=a), after=dict(rss=b)) for a, b in [(1, 10), (30, 31), (10, 9)]]
        self.assertEqual(perf["summarize"](rows)["rss"]["paired_delta"], 1)

    def test_reject_wrong_route(self):
        report = dict(messages=256, message_bytes=65536, verified_bytes=16777216, echoes=256,
                      mode="direct", virtual_time=False, direct_afterwards=False)
        with self.assertRaisesRegex(ValueError, "wrong route"):
            perf["validate_route"](report, "direct", 16, 256, 1500, False)


if __name__ == "__main__":
    unittest.main()

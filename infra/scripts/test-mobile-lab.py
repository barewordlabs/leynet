#!/usr/bin/env python3
"""Exercise device selection, phase confirmation, and ownership with fake commands."""

from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import plistlib
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from mobile_lab import LabError


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f'{name}.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


android, ios = load('check-android'), load('check-ios')
DIGEST = 'f' * 64
PRIVATE = 'private diagnostic that must never be reported'
SERIAL = 'TEST_SER_1'
UDID = '12345678-9abcdef012345678'
ANDROID_PACKAGE = android.PACKAGE + '.trial' + '1' * 32
APPLE_BUNDLE = ios.TRIAL_PREFIX + '2' * 32
APK = Path('fixture.apk')
APP = Path('fixture.app')
INSTALL_PATH = '/private/var/containers/Bundle/Application/new-fixture/Smoke.app'
APK_PATH = '/data/app/~~random+/org.example.test-Something==/base.apk'


class MobileLab(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.log = io.StringIO()
        output = redirect_stdout(self.log)
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def android_run(self, fault=None, serial=SERIAL):
        calls = []
        installed = False
        api = 26 if fault == 'oreo' else 35

        def runner(command, **kwargs):
            nonlocal installed
            tool, *args = command
            self.assertEqual(tool, self.work / 'platform-tools/adb')
            if args == ['devices', '-l']:
                row = f'{SERIAL}\tdevice usb:1-4 transport_id:7\n'
                reported = {'missing': '', 'ambiguous': row * 2,
                            'unauthorized': row.replace('device', 'unauthorized')}.get(fault, row)
                return sp.CompletedProcess(command, 0, 'List of devices attached\n' + reported, '')
            self.assertEqual(args[:2], ['-t', '7'])
            args = args[2:]
            calls.append(args)
            properties = {'ro.boot.qemu': '1' if fault == 'qemu' else '', 'ro.kernel.qemu': '',
                          'ro.hardware': 'testchip', 'ro.product.cpu.abilist': 'arm64-v8a,armeabi-v7a',
                          'ro.build.version.sdk': str(api)}
            code, stdout, stderr = 0, '', ''
            if args[:2] == ['shell', 'getprop']:
                stdout = properties[args[2]]
            elif args == ['shell', 'getconf', 'PAGE_SIZE']:
                stdout = '16384' if fault == '16k' else '4096'
            elif args == ['shell', 'am', 'get-current-user']:
                stdout = '12'
            elif args == ['shell', 'pm', 'list', 'packages', '-u', '--user', '12', ANDROID_PACKAGE]:
                stdout = 'package:' + ANDROID_PACKAGE if fault == 'collision' else ''
            elif args == ['install', '--no-streaming', *(['-R'] if api == 35 else []), '--user', '12', APK]:
                self.assertFalse(installed)
                installed = fault != 'install_failed'
                stdout = 'Success\n' if installed else PRIVATE
            elif args == ['shell', 'pm', 'path', '--user', '12', ANDROID_PACKAGE]:
                self.assertTrue(installed)
                stdout = 'package:' + APK_PATH
            elif args == ['shell', 'sha256sum', APK_PATH]:
                digest = 'a' * 64 if fault == 'wrong_apk' or (fault == 'replaced' and any(
                    row[:3] == ['shell', 'am', 'instrument'] for row in calls)) else DIGEST
                stdout = f'{digest}  {APK_PATH}'
            elif args[:3] == ['shell', 'am', 'instrument']:
                self.assertTrue(installed)
                phase = args[9]
                self.assertEqual(args[3:], ['--user', '12', '-w', '-r', '-e', 'phase', phase,
                                            f'{ANDROID_PACKAGE}/{android.INSTRUMENTATION}'])
                stdout = f'INSTRUMENTATION_RESULT: confirmation={phase}\nINSTRUMENTATION_CODE: -1\n'
                if fault == 'negative_result':
                    stdout += f'INSTRUMENTATION_RESULT: failure={PRIVATE}\n'
                if fault == 'resume_exit' and phase == 'resume':
                    code, stderr = 1, PRIVATE
                if fault == 'timeout':
                    raise sp.TimeoutExpired(command, kwargs['timeout'], output=PRIVATE)
            elif args == ['shell', 'am', 'force-stop', '--user', '12', ANDROID_PACKAGE]:
                pass
            elif args == ['shell', 'pidof', ANDROID_PACKAGE]:
                code, stdout = (0, '321') if fault == 'running' else (1, '')
            elif args == ['shell', 'pm', 'uninstall', '--user', '12', ANDROID_PACKAGE]:
                self.assertTrue(installed)
                installed = False
                stdout = 'Success'
            else:
                self.fail(f'Unexpected Android command {args}')
            return sp.CompletedProcess(command, code, stdout, stderr)

        self.calls = calls
        with patch('mobile_lab.sp.run', side_effect=runner):
            adb, abi, api, user = android.physical_device(self.work, serial)
            self.assertEqual((abi, api, user), ('arm64-v8a', 26 if fault == 'oreo' else 35, ('--user', '12')))
            expected = 16384 if fault in ('16k', 'wrong_page') else None
            self.assertEqual(android.page_size(adb, expected), 16384 if fault == '16k' else 4096)
            android.install_and_exercise(adb, APK, ANDROID_PACKAGE, user, DIGEST, api)
        self.assertFalse(installed)

    def test_android_live_and_cold_resume(self):
        for fixture in (None, 'oreo', '16k'):
            with self.subTest(fixture=fixture):
                self.android_run(fixture)
                stages = [args[9] for args in self.calls if args[:3] == ['shell', 'am', 'instrument']]
                self.assertEqual(stages, ['stage', 'resume'])
        self.assertIn('65536 recovered bytes', self.log.getvalue())

    def test_android_preflight_refuses_mutation(self):
        for fault in ('missing', 'ambiguous', 'unauthorized', 'qemu', 'collision', 'wrong_page'):
            with self.subTest(fault=fault), self.assertRaises(LabError):
                self.android_run(fault)
            self.assertFalse(any(args[0] == 'install' for args in self.calls))
        for serial in ('emulator-5554', '-d', 'any device'):
            with self.subTest(serial=serial), self.assertRaises(LabError):
                self.android_run(serial=serial)
            self.assertFalse(self.calls)

    def test_android_failures_restrict_cleanup_to_owned_apk(self):
        for fault in ('wrong_apk', 'install_failed', 'replaced', 'negative_result', 'resume_exit', 'timeout', 'running'):
            with self.subTest(fault=fault), self.assertRaises(LabError) as error:
                self.android_run(fault)
            self.assertNotIn(PRIVATE, str(error.exception))
            removed = any(args[:3] == ['shell', 'pm', 'uninstall'] for args in self.calls)
            self.assertEqual(removed, fault not in ('wrong_apk', 'install_failed', 'replaced'))
            if fault in ('wrong_apk', 'install_failed', 'negative_result', 'timeout', 'running'):
                self.assertFalse(any(args[9:10] == ['resume'] for args in self.calls))

    def test_jna_version_matches_packaged_pom_and_gradle(self):
        package_android = load('package-android')
        dependencies = ET.fromstring(package_android.pom()).findall('.//{*}dependency')
        dependencies = {row.findtext('{*}artifactId'): row for row in dependencies}
        jna = dependencies['jna']
        self.assertEqual(jna.findtext('{*}version'), android.kotlin.JNA_VERSION)
        self.assertEqual(jna.findtext('{*}type'), 'aar')
        gradle = android.kotlin.ROOT / 'crates/leynet-ffi/kotlin/build.gradle.kts'
        self.assertIn(f'implementation("{android.kotlin.JNA}")', gradle.read_text())

    def ios_run(self, fault=None):
        calls = []
        installed = False

        def runner(command, **kwargs):
            nonlocal installed
            self.assertEqual(command[:2], ['xcrun', 'devicectl'])
            timeout_index = command.index('--timeout')
            self.assertEqual(command[timeout_index + 2], '--json-output')
            output = command[timeout_index + 3]
            args = command[2:timeout_index] + command[timeout_index + 4:]
            calls.append(args)
            stdout, stderr, code = PRIVATE + '\n', '', 0
            if args == ['list', 'devices']:
                key = 'hardwareProperties' if fault == 'legacy' else 'properties'
                hardware = dict(udid=UDID, fidelity='simulated' if fault == 'simulator' else 'physical',
                                productFamily='iPad' if fault == 'ipad' else 'iPhone', osPlatform='iOS')
                if fault == 'legacy':
                    hardware['reality'] = hardware.pop('fidelity')
                    hardware['deviceType'] = hardware.pop('productFamily')
                    hardware['platform'] = hardware.pop('osPlatform')
                device = {key: hardware if key == 'hardwareProperties' else {'hardware': hardware}}
                result = {'devices': [device] * (2 if fault == 'ambiguous' else 1)}
            else:
                self.assertEqual(args[3:5], ['--device', UDID])
                if args[:3] == ['device', 'info', 'apps']:
                    self.assertEqual(args[5:], ['--include-all-apps', '--bundle-id', APPLE_BUNDLE])
                    url = INSTALL_PATH if fault != 'replaced' else INSTALL_PATH.replace('new-fixture', 'other')
                    result = {'apps': [{'bundleIdentifier': APPLE_BUNDLE, 'url': 'file:///' + url + '/'}]
                              if installed or fault == 'collision' else []}
                elif args == ['device', 'install', 'app', '--device', UDID, str(APP)]:
                    self.assertFalse(installed)
                    installed = True
                    result = {'installedApplications': [{'bundleID': APPLE_BUNDLE if fault != 'wrong_install' else 'other',
                                                         'installationURL': 'file:///' + INSTALL_PATH + '/'}]}
                elif args[:3] == ['device', 'process', 'launch']:
                    self.assertTrue(installed)
                    phase = args[7]
                    self.assertEqual(args[5:], ['--console', INSTALL_PATH, phase])
                    pid = 501 if phase == 'stage' or fault == 'same_pid' else 502
                    result = {'process': {'processIdentifier': pid, 'executable': 'file:///' + INSTALL_PATH + '/Smoke'}}
                    if phase == 'stage':
                        stdout += 'Verified Secure Enclave wrapping and reopen\n'
                    if fault != 'missing_bytes':
                        stdout += ios.CONFIRMATIONS[phase] + '\n'
                    if fault != 'no_exit':
                        status = 99 if fault == 'bad_exit' else 0
                        stdout += f'The app terminated with the exit code {status}.\n'
                    if fault == 'tool_exit' and phase == 'resume':
                        code, stderr = 1, PRIVATE
                elif args == ['device', 'uninstall', 'app', '--device', UDID, APPLE_BUNDLE]:
                    self.assertTrue(installed)
                    installed = False
                    result = {}
                else:
                    self.fail(f'Unexpected Apple command {args}')
            outcome = 'failure' if fault == 'discovery_failure' else 'success'
            if fault != 'no_json':
                output.write_text(json.dumps({'info': {'outcome': outcome}, 'result': result}))
            return sp.CompletedProcess(command, code, stdout, stderr)

        self.calls = calls
        with patch('mobile_lab.sp.run', side_effect=runner):
            ctl = ios.device_control(self.work)
            device = ios.physical_iphone(ctl, UDID)
            ios.physical_test(ctl, device, APP, APPLE_BUNDLE)
        self.assertFalse(installed)

    def test_ios_pairing_staging_and_distinct_cold_process(self):
        for fixture in (None, 'legacy'):
            with self.subTest(fixture=fixture):
                self.ios_run(fixture)
                self.assertEqual([args[-1] for args in self.calls if args[2:3] == ['launch']], ['stage', 'resume'])
        self.assertIn(ios.CONFIRMATIONS['resume'], self.log.getvalue())
        self.assertNotIn(UDID, self.log.getvalue())
        self.assertNotIn(PRIVATE, self.log.getvalue())

    def test_ios_refuses_simulator_other_hardware_and_existing_app(self):
        for fault in ('simulator', 'ipad', 'ambiguous', 'collision', 'discovery_failure', 'no_json'):
            with self.subTest(fault=fault), self.assertRaises(LabError):
                self.ios_run(fault)
            self.assertFalse(any(args[:2] == ['device', 'install'] for args in self.calls))

    def test_ios_requires_byte_confirmation_normal_exit_and_install_ownership(self):
        for fault in ('wrong_install', 'replaced', 'missing_bytes', 'bad_exit', 'no_exit', 'same_pid', 'tool_exit'):
            with self.subTest(fault=fault), self.assertRaises(LabError) as error:
                self.ios_run(fault)
            self.assertNotIn(PRIVATE, str(error.exception))
            removed = any(args[:2] == ['device', 'uninstall'] for args in self.calls)
            self.assertEqual(removed, fault not in ('wrong_install', 'replaced'))
            if fault not in ('same_pid', 'tool_exit'):
                self.assertFalse(any(args[-1] == 'resume' for args in self.calls))

    def test_ios_validates_signed_bundle_and_hashes_a_snapshot(self):
        app = self.work / 'Export.app'
        app.mkdir()
        (app / 'Smoke').write_text('app bytes')
        (app / 'Info.plist').write_bytes(plistlib.dumps(dict(CFBundleIdentifier=APPLE_BUNDLE,
            CFBundleExecutable='Smoke', CFBundlePackageType='APPL', CFBundleSupportedPlatforms=['iPhoneOS'])))
        with self.assertRaisesRegex(LabError, 'provisioning profile'):
            ios.signed_fixture(app, self.work)
        (app / 'embedded.mobileprovision').write_text('profile bytes')

        def runner(command, **kwargs):
            if command[0] == 'codesign':
                return sp.CompletedProcess(command, 0, '', 'TeamIdentifier=ABCDE12345\n')
            return sp.CompletedProcess(command, 0, '    platform IOS\n', '')

        with patch('mobile_lab.sp.run', side_effect=runner):
            copied, identifier, digest = ios.signed_fixture(app, self.work / 'snapshot')
            self.assertEqual(identifier, APPLE_BUNDLE)
            (app / 'Smoke').write_text('new app bytes')
            self.assertEqual((copied / 'Smoke').read_text(), 'app bytes')
            self.assertNotEqual(ios.signed_fixture(app, self.work / 'snapshot2')[2], digest)
        (app / 'link').symlink_to(app / 'Smoke')
        with self.assertRaisesRegex(LabError, 'link or special file'):
            ios.signed_fixture(app, self.work / 'snapshot3')

    def test_ios_malformed_bundle_plist_fails_locally(self):
        app = self.work / 'Broken.app'
        app.mkdir()
        (app / 'Info.plist').write_text('<?xml version="1.0"?><plist><dict>')
        with patch('mobile_lab.sp.run') as runner, self.assertRaisesRegex(LabError, 'Could not read'):
            ios.signed_fixture(app, self.work / 'snapshot')
        runner.assert_not_called()


if __name__ == '__main__':
    unittest.main()

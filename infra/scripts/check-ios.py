#!/usr/bin/env python3
"""Consume a standalone LeyNet Swift package and run a cold restart on an isolated simulator."""
import argparse
import json
from pathlib import Path
import plistlib
import shutil
import subprocess as sp
import tempfile
import uuid


def client(sdk, work):
    sp.run(['shasum', '-a', '256', '-c', 'SHA256SUMS'], cwd=sdk, check=True)
    manifest = """// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "Smoke", platforms: [.iOS(.v16)],
    dependencies: [.package(name: "LeyNet", path: %s)],
    targets: [.executableTarget(name: "Smoke", dependencies: [
        .product(name: "LeyNet", package: "LeyNet")])])
"""
    (work / 'Package.swift').write_text(manifest % json.dumps(str(sdk), ensure_ascii=False))
    sources = work / 'Sources/Smoke'
    sources.mkdir(parents=True)
    shutil.copyfile(Path(__file__).with_name('fixtures') / 'Mobile.swift', sources / 'Mobile.swift')

    def link(platform, target, expected):
        path = sp.check_output(['xcrun', '--sdk', platform, '--show-sdk-path'], text=True).strip()
        cmd = ['swift', 'build', '--sdk', path, '--triple', target]
        sp.run(cmd, cwd=work, check=True, timeout=600)
        binary = Path(sp.check_output([*cmd, '--show-bin-path'], cwd=work, text=True).strip()) / 'Smoke'
        header = sp.check_output(['xcrun', 'vtool', '-show-build', binary], text=True)
        if ['platform', expected] not in [line.split() for line in header.splitlines()]:
            raise RuntimeError(f'Wrong client platform for {platform}')
        if 'leynet_ffi' in sp.check_output(['otool', '-L', binary], text=True):
            raise RuntimeError('Unexpected reference to a host dylib')
        print('Linked Swift client for', target, flush=True)
        return binary

    phone = link('iphoneos', 'arm64-apple-ios16.0', 'IOS')
    simulator = link('iphonesimulator', 'arm64-apple-ios16.0-simulator', 'IOSSIMULATOR')
    return phone, simulator


def device_app(binary, output):
    # A new identifier protects existing apps. Provisioning, credentialed
    # signing and installation always belong to the device operator.
    identifier = 'org.example.leynet.trial' + uuid.uuid4().hex
    info = dict(CFBundleIdentifier=identifier, CFBundleDevelopmentRegion='en',
                CFBundleDisplayName='LeyNet Test', CFBundleName='Smoke',
                CFBundleInfoDictionaryVersion='6.0', CFBundleExecutable='Smoke',
                CFBundlePackageType='APPL', CFBundleShortVersionString='1.0',
                CFBundleVersion='1', CFBundleSupportedPlatforms=['iPhoneOS'],
                MinimumOSVersion='16.0', UIDeviceFamily=[1], LSRequiresIPhoneOS=True,
                UILaunchScreen={})
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        bundle = Path(tmp) / 'Smoke.app'
        bundle.mkdir()
        shutil.copy2(binary, bundle / 'Smoke')
        (bundle / 'Info.plist').write_bytes(plistlib.dumps(info))
        sp.run(['plutil', '-lint', bundle / 'Info.plist'], check=True)
        bundle.rename(output)
    print('Prepared unprovisioned test bundle', identifier, output)


def simulate(binary, work):
    ctl = ['xcrun', 'simctl']
    runtimes = json.loads(sp.check_output([*ctl, 'list', 'runtimes', '-j']))['runtimes']
    available = [r for r in runtimes if r['isAvailable'] and r['name'].startswith('iOS ')
                 and int(r['version'].split('.')[0]) >= 18]
    if not available:
        raise RuntimeError('Install an iOS 18 or newer simulator runtime')
    runtime = min(available, key=lambda r: tuple(map(int, r['version'].split('.'))))
    print('Testing on', runtime['name'], runtime['buildversion'], flush=True)
    device = sp.check_output([*ctl, 'create', f'LeyNet-{uuid.uuid4()}',
                              'com.apple.CoreSimulator.SimDeviceType.iPhone-16',
                              runtime['identifier']], text=True).strip()
    try:
        # This command-line client only needs launchd. Waiting for the home
        # screen also waits for unrelated migrations such as location data.
        sp.run([*ctl, 'boot', device], timeout=120, check=True)
        for phase, expected in [('stage', 'Staged 65536 bytes during suspension'),
                                ('resume', 'Restored 65536 bytes and verified receipt')]:
            result = sp.check_output([*ctl, 'spawn', device, binary, phase, work], text=True, timeout=100)
            if expected not in result.splitlines():
                raise RuntimeError('Missing confirmation for ' + phase)
            print(expected, flush=True)
    finally:
        try:
            sp.run([*ctl, 'shutdown', device], check=False, timeout=90)
        finally:
            sp.run([*ctl, 'delete', device], check=True, timeout=90)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sdk', type=Path)
    parser.add_argument('--device-app', type=Path, help='export a new, unprovisioned iPhone test .app')
    args = parser.parse_args()
    sdk = args.sdk.resolve(strict=True)
    if args.device_app and (args.device_app.suffix != '.app' or args.device_app.exists()
                            or args.device_app.is_symlink() or sdk in args.device_app.resolve().parents):
        parser.error('use a fresh .app path outside the SDK')
    with tempfile.TemporaryDirectory(dir=sdk.parent) as tmp:
        work = Path(tmp)
        phone, simulator = client(sdk, work)
        simulate(simulator, work)
        if args.device_app:
            device_app(phone, args.device_app)

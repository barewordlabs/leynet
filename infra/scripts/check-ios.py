#!/usr/bin/env python3
"""Check the LeyNet Swift client on a simulator or a selected physical iPhone."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import subprocess as sp
import tempfile
from urllib.parse import unquote, urlsplit
import uuid
from xml.parsers.expat import ExpatError

from mobile_lab import LabError, run, sha256


TRIAL_PREFIX = 'org.example.leynet.trial'
CONFIRMATIONS = {
    'stage': 'Staged 65536 bytes during suspension',
    'resume': 'Restored 65536 bytes and verified receipt',
}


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
    # Each export gets an identifier the operator can provision and sign.
    identifier = TRIAL_PREFIX + uuid.uuid4().hex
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
        for phase, expected in CONFIRMATIONS.items():
            result = sp.check_output([*ctl, 'spawn', device, binary, phase, work], text=True, timeout=100)
            if expected not in result.splitlines():
                raise RuntimeError('Missing confirmation for ' + phase)
            print(expected, flush=True)
    finally:
        try:
            sp.run([*ctl, 'shutdown', device], check=False, timeout=90)
        finally:
            sp.run([*ctl, 'delete', device], check=True, timeout=90)


def signed_fixture(app, work):
    if app.suffix != '.app' or not app.is_dir() or app.is_symlink():
        raise LabError('Provide the signed iPhone test .app exported by --device-app')
    bundle = work / 'Smoke.app'
    try:
        shutil.copytree(app, bundle, symlinks=True)
        digest = hashlib.sha256()
        for path in sorted(bundle.rglob('*')):
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise LabError('The signed iPhone test bundle contains a link or special file')
            if path.is_file():
                digest.update(path.relative_to(bundle).as_posix().encode('utf-8') + b'\0')
                digest.update(bytes.fromhex(sha256(path)))
        info = plistlib.loads((bundle / 'Info.plist').read_bytes())
    except (OSError, ValueError, ExpatError):
        raise LabError('Could not read the signed iPhone test bundle') from None
    identifier = info.get('CFBundleIdentifier') if isinstance(info, dict) else None
    if (not isinstance(identifier, str) or not re.fullmatch(re.escape(TRIAL_PREFIX) + '[0-9a-f]{32}', identifier)
            or info.get('CFBundleExecutable') != 'Smoke' or info.get('CFBundlePackageType') != 'APPL'
            or info.get('CFBundleSupportedPlatforms') != ['iPhoneOS']):
        raise LabError('Use the generated bundle identity and executable from --device-app')
    if not (bundle / 'embedded.mobileprovision').is_file():
        raise LabError('The iPhone test bundle must include its operator-supplied provisioning profile')
    run('iPhone bundle signature verification', ['codesign', '--verify', '--strict', bundle])
    signature = run('iPhone bundle signing identity inspection', ['codesign', '-dv', bundle]).stderr
    if not any(re.fullmatch(r'TeamIdentifier=[A-Z0-9]{10}', line) for line in signature.splitlines()):
        raise LabError('The iPhone test app must be signed with an Apple development team')
    header = run('iPhone executable platform inspection', ['xcrun', 'vtool', '-show-build', bundle / 'Smoke']).stdout
    if [line.split()[1:] for line in header.splitlines() if line.split()[:1] == ['platform']] != [['IOS']]:
        raise LabError('The signed test executable must target physical iPhoneOS')
    return bundle, identifier, digest.hexdigest()


def device_control(work):
    # Use the documented machine output file so stdout can carry the remote console.
    output = work / 'device.json'
    env = {key: value for key, value in os.environ.items() if not key.startswith('DEVICECTL_CHILD_')}

    def ctl(*args, timeout=30, operands=()):
        output.unlink(missing_ok=True)
        command = ['xcrun', 'devicectl', *args, '--timeout', str(timeout), '--json-output', output, *operands]
        result = run('devicectl ' + ' '.join(args[:2]), command, timeout=timeout + 5, env=env)
        try:
            payload = json.loads(output.read_text())
            if payload['info']['outcome'] != 'success' or not isinstance(payload.get('result', {}), dict):
                raise ValueError
        except (OSError, ValueError, KeyError, TypeError):
            raise LabError('devicectl did not return a successful JSON result') from None
        return payload.get('result', {}), result.stdout.splitlines() + result.stderr.splitlines()

    return ctl


def records(result, key):
    values = result.get(key)
    if not isinstance(values, list) or any(not isinstance(row, dict) for row in values):
        raise LabError(f'devicectl did not return the expected {key} list')
    return values


def physical_iphone(ctl, udid):
    if not re.fullmatch(r'(?:[0-9a-f]{8}-[0-9a-f]{16}|[0-9a-f]{40})', udid, flags=re.IGNORECASE):
        raise LabError('Provide the exact hardware UDID of a physical iPhone')
    result, _ = ctl('list', 'devices')
    matches = []
    for row in records(result, 'devices'):
        properties = row.get('properties') or {}
        if not isinstance(properties, dict):
            raise LabError('CoreDevice returned an invalid device inventory')
        hardware = properties.get('hardware') or row.get('hardwareProperties') or {}
        if not isinstance(hardware, dict):
            raise LabError('CoreDevice returned invalid hardware properties')
        if str(hardware.get('udid', '')).casefold() == udid.casefold():
            matches.append(hardware)
    if len(matches) != 1:
        raise LabError('The selected iPhone UDID was absent or ambiguous in CoreDevice')
    hardware = matches[0]
    if (hardware.get('fidelity', hardware.get('reality')) != 'physical'
            or hardware.get('productFamily', hardware.get('deviceType')) != 'iPhone'
            or hardware.get('osPlatform', hardware.get('platform')) != 'iOS'):
        raise LabError('CoreDevice must identify the selected hardware as a physical iPhone')
    return ('--device', hardware['udid'])


def remote_path(value):
    if isinstance(value, str):
        try:
            url = urlsplit(value)
            decoded = unquote(url.path)
            path = PurePosixPath('/' + decoded.lstrip('/'))
            if (url.scheme == 'file' and not (url.netloc or url.query or url.fragment)
                    and decoded.startswith('/') and '\0' not in decoded and '..' not in path.parts):
                return path
        except ValueError:
            pass
    raise LabError('CoreDevice did not report a valid installed fixture path')


def physical_test(ctl, device, app, identifier):
    def apps():
        result, _ = ctl('device', 'info', 'apps', *device, '--include-all-apps', '--bundle-id', identifier)
        return records(result, 'apps')

    if apps():
        raise LabError(f'The iPhone fixture identifier {identifier} is already in use')
    try:
        result, _ = ctl('device', 'install', 'app', *device, timeout=90, operands=(str(app),))
        installed = records(result, 'installedApplications')
        if len(installed) != 1 or installed[0].get('bundleID') != identifier:
            raise LabError('CoreDevice did not confirm installation of the requested iPhone fixture')
        path = remote_path(installed[0].get('installationURL'))
        if path.suffix != '.app' or not str(path).startswith('/private/var/containers/Bundle/Application/'):
            raise LabError('CoreDevice did not report a private installation for the test app')
    except LabError as error:
        raise LabError(f'{error}. Installation ownership is unconfirmed for {identifier}') from None

    def verify_owner():
        current = apps()
        if (len(current) != 1 or current[0].get('bundleIdentifier') != identifier
                or remote_path(current[0].get('url')) != path):
            raise LabError(f'Could not verify ownership of the installed iPhone fixture {identifier}')

    try:
        previous_pid = None
        for phase, expected in CONFIRMATIONS.items():
            verify_owner()
            process, lines = ctl('device', 'process', 'launch', *device, '--console', timeout=100,
                                 operands=(str(path), phase))
            process = process.get('process')
            pid = process.get('processIdentifier') if isinstance(process, dict) else None
            if (type(pid) is not int or pid <= 0 or pid == previous_pid
                    or remote_path(process.get('executable')) != path / 'Smoke'):
                raise LabError(f'CoreDevice did not confirm a fresh iPhone fixture process for {phase}')
            exits = [line for line in lines if line.startswith(('The app terminated with the exit code ',
                                                                'App terminated due to signal '))]
            if (len(exits) != 1 or not re.fullmatch(r'The app terminated with the exit code 0\.?', exits[0])):
                raise LabError(f'The iPhone {phase} process did not confirm a clean exit')
            if lines.count(expected) != 1 or (phase == 'stage' and lines.count('Verified Secure Enclave wrapping and reopen') != 1):
                raise LabError(f'The iPhone fixture did not confirm the byte and recovery checks for {phase}')
            previous_pid = pid
            if phase == 'stage':
                print('Verified pairing, 65536 live bytes, 65536 staged bytes and Secure Enclave wrapping', flush=True)
            else:
                print(expected, flush=True)
    finally:
        verify_owner()
        ctl('device', 'uninstall', 'app', *device, timeout=60, operands=(identifier,))
        if apps():
            raise LabError(f'CoreDevice did not confirm removal of the iPhone fixture {identifier}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sdk', type=Path, nargs='?')
    parser.add_argument('--device-app', type=Path, help='export a new, unprovisioned iPhone test .app')
    parser.add_argument('--signed-app', type=Path, help='use an exported, externally signed iPhone test .app')
    parser.add_argument('--device-udid', help='install, exercise and remove the signed test app on this physical iPhone')
    args = parser.parse_args()
    if args.signed_app is not None or args.device_udid is not None:
        if args.sdk or args.device_app or not args.signed_app or not args.device_udid:
            parser.error('use --signed-app and --device-udid together, without a simulator SDK or --device-app')
        artifacts = Path.home() / 'Documents/Developer/leynet'
        artifacts.mkdir(parents=True, exist_ok=True)
        try:
            with tempfile.TemporaryDirectory(prefix='ios-smoke-', dir=artifacts) as directory:
                work = Path(directory)
                bundle, identifier, digest = signed_fixture(args.signed_app, work)
                ctl = device_control(work)
                device = physical_iphone(ctl, args.device_udid)
                print('iOS device mode: physical iPhone', flush=True)
                print(f'Signed iPhone bundle SHA-256: {digest}', flush=True)
                physical_test(ctl, device, bundle, identifier)
                print('Physical iPhone qualification passed and the test app was removed', flush=True)
        except LabError as error:
            parser.exit(1, f'{error}\n')
        return
    if not args.sdk:
        parser.error('provide the SDK path for a simulator run')
    sdk = args.sdk.resolve(strict=True)
    if args.device_app and (args.device_app.suffix != '.app' or args.device_app.exists()
                            or args.device_app.is_symlink() or sdk in args.device_app.resolve().parents):
        parser.error('use a fresh .app path outside the SDK')
    with tempfile.TemporaryDirectory(dir=sdk.parent) as tmp:
        work = Path(tmp)
        phone, simulator = client(sdk, work)
        print('iOS device mode: simulator', flush=True)
        simulate(simulator, work)
        if args.device_app:
            device_app(phone, args.device_app)


if __name__ == '__main__':
    main()

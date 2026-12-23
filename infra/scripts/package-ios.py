#!/usr/bin/env python3
"""Build a relocatable local Swift package for Apple silicon and test it on iOS Simulator."""
import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import shutil
import subprocess as sp
import sys
import tempfile

import notices

ROOT = Path(__file__).resolve().parents[2]
FFI = ROOT / 'crates/leynet-ffi'
TARGETS = ('aarch64-apple-ios', 'aarch64-apple-ios-sim')


def build(work, sdk, profile):
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
    sp.run(['cargo', 'build', '--locked', '-p', 'leynet-ffi', '--lib',
            '--profile', {'debug': 'dev'}.get(profile, profile),
            '--target', TARGETS[0], '--target', TARGETS[1]], cwd=ROOT,
           env=dict(os.environ, IPHONEOS_DEPLOYMENT_TARGET='16.0'), check=True)
    headers = work / 'include'
    headers.mkdir()
    shutil.copyfile(FFI / 'include/leynet.h', headers / 'leynet.h')
    (headers / 'module.modulemap').write_text('module CLeyNet { header "leynet.h" export * }\n')
    args = ['xcodebuild', '-create-xcframework']
    for platform in TARGETS:
        lib = work / platform / 'libCLeyNet.a'
        lib.parent.mkdir()
        shutil.copyfile(target / platform / profile / 'libleynet_ffi.a', lib)
        args.extend(['-library', lib, '-headers', headers])
    bundle = sdk / 'CLeyNet.xcframework'
    sp.run([*args, '-output', bundle], check=True)
    slices = plistlib.loads((bundle / 'Info.plist').read_bytes())['AvailableLibraries']
    actual = [(s['SupportedPlatform'], s.get('SupportedPlatformVariant', ''), s['SupportedArchitectures'])
              for s in slices]
    if sorted(actual) != [('ios', '', ['arm64']), ('ios', 'simulator', ['arm64'])]:
        raise RuntimeError(f'Unexpected slices {actual}')
    shutil.copytree(FFI / 'swift/Sources/LeyNet', sdk / 'Sources/LeyNet')
    shutil.copyfile(ROOT / 'LICENSE', sdk / 'LICENSE')
    (sdk / notices.NAME).write_bytes(notices.collect(notices.dependencies(TARGETS[0], 'leynet-ffi')))
    (sdk / 'Package.swift').write_text("""// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "LeyNet", platforms: [.iOS(.v16)],
    products: [.library(name: "LeyNet", targets: ["LeyNet"])],
    targets: [
        .binaryTarget(name: "CLeyNet", path: "CLeyNet.xcframework"),
        .target(name: "LeyNet", dependencies: ["CLeyNet"])
    ])
""")
    files = sorted(p for p in sdk.rglob('*') if p.is_file())
    with (sdk / 'SHA256SUMS').open('w') as out:
        for path in files:
            with path.open('rb') as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
            print(digest, path.relative_to(sdk), sep='  ', file=out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='new package directory')
    parser.add_argument('--profile', choices=['debug', 'release'], default='release')
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error('use a new output directory')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        work = Path(directory)
        sdk = work / 'LeyNet'
        build(work, sdk, args.profile)
        sp.run([sys.executable, ROOT / 'infra/scripts/check-ios.py', sdk], check=True)
        sdk.rename(output)
    print('Verified local iOS package', output)


if __name__ == '__main__':
    main()

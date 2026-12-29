# Mobile device qualification

Use the same staged SDK packages for the virtual and physical runs. Both physical commands require an explicit device identifier and install a disposable test app. Keep the selected device connected and available through both phases and cleanup.

## Android

Use the LeyNet AAR from `package-android.py`, Android platform-tools, Android 35 platform and build tools 35.0.0, and Java. Authorize ADB on the device and use the exact serial shown by `adb devices -l`.

```sh
python3 infra/scripts/check-android.py /path/to/leynet-0.1.0.aar \
  --device-serial "$ANDROID_DEVICE_SERIAL"
```

The check selects the ABI reported by the device, pins its ADB transport, and uses its current Android user. It builds a new test APK with a disposable signing key and a unique package name. The package manager must accept a no-replace install, and the installed APK must match the generated APK digest. If the package name is present or ownership is uncertain, the check stops. Use `--sdk PATH` to choose the SDK.

The test checks exclusive storage, pairing and delivery of 65,536 live bytes. It stages another 65,536 bytes while suspended. After confirming the instrumentation exited and the process is absent, it starts a second instrumentation run. That run verifies the recovered bytes, receipt, and a byte-checked file transfer. The report includes the mode, API level, ABI, kernel page size, LeyNet and JNA AAR digests, and generated APK digest for physical runs. The test verifies the installed APK again before removing it.

Omit `--device-serial` to run the disposable Android 35 emulator with the same fixture. The default run uses the 4 KiB image for the host ABI. To qualify 16 KiB pages, install the matching Android 35 system image and run the command below. On Apple silicon, use `system-images;android-35;google_apis_ps16k;arm64-v8a`.

```sh
python3 infra/scripts/check-android.py /path/to/leynet-0.1.0.aar --page-size 16384
```

For a 16 KiB physical result, pass `--page-size 16384` alongside `--device-serial`. Both modes query the underlying kernel page size and reject a mismatch before installing the fixture. LeyNet pins JNA 5.17.0, which includes the follow-up `jnidispatch` fix for 16 KiB Android pages. [Android page size testing](https://developer.android.com/guide/practices/page-sizes#test) and [JNA release notes](https://github.com/java-native-access/jna/blob/master/CHANGES.md#release-5170).

## iPhone

Use a Mac with Xcode 16 or later and a paired, unlocked physical iPhone running iOS 17 or later with Developer Mode enabled. Use the iPhone hardware UDID shown by `xcrun devicectl list devices`.

Export a fresh test app from the packaged SDK.

```sh
python3 infra/scripts/check-ios.py /path/to/LeyNet-iOS --device-app /path/to/Smoke.app
```

The export links the device client and runs the recovery check in an isolated simulator. Provision the generated bundle identifier for the selected iPhone and sign the exported app with your Apple development team. Keep the generated identifier and `Smoke` executable. Pass the signed app to the physical run before installing a copy on the phone.

```sh
python3 infra/scripts/check-ios.py --signed-app /path/to/Smoke.app \
  --device-udid "$IPHONE_UDID"
```

The run checks the signature, provisioning profile presence, executable platform and exact physical device selection. It queries the installed applications before installing and refuses an existing bundle identifier. Use a fresh export for each independent run and reserve its generated identifier for the lab. On success the script reports the mode and a SHA-256 digest over the signed bundle's sorted relative file paths and per-file SHA-256 digests. Raw console output and device identifiers stay out of the report.

The first console launch checks pairing, 65,536 live bytes, suspended staging of 65,536 bytes, and Secure Enclave wrapping and reopening of a software identity. After the first process exits successfully, a second process reopens the same stores, checks the recovered bytes and receipt, and must also exit successfully. The script removes the fixture only while its installed bundle path matches the path reported at installation.

## Results

A successful physical qualification ends with a confirmation that both phases passed and the test app was removed. Retain that report alongside the SDK artifact being qualified. If a connection drops during install or cleanup, the script can leave the test app in place. Inspect the generated fixture identifier on the selected device before manually removing it.

The command fixtures exercise failure handling without installing anything. Use a physical run to qualify hardware behavior, an emulator or simulator run to qualify the virtual environment, and two independent devices to qualify communication between phones.

```sh
python3 -B infra/scripts/test-mobile-lab.py
```

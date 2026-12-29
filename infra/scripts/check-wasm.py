#!/usr/bin/env python3
"""Build, audit, typecheck, and run end-to-end WebAssembly + TypeScript tests for `leynet-wasm`."""

import argparse
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
WASM_CRATE = ROOT / "crates/leynet-wasm"
EXPECTED_IMPORTS = [{"module": "env", "name": "leynet_random", "kind": "function"}]
MAX_RAW_WASM_BYTES = 2 * 1024 * 1024  # 2 MiB ceiling

# What the examples of the guide take for granted.
GUIDE_CONTEXT = """\
declare const client: import("@barewordlabs/leynet-wasm").LeyNetWebClient;
declare const peerId: string;
declare const code: string;
declare const file: File;
declare const x: number;
declare const y: number;
declare function show(page: Uint8Array): void;
declare module "node:fs/promises" {
  export function readFile(path: URL): Promise<Uint8Array<ArrayBuffer>>;
}
"""


def run(cmd, *, cwd=ROOT, env=None, capture=False):
    print(f"+ {' '.join(str(c) for c in cmd)}", flush=True)
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=env,
        check=True,
        text=True,
        capture_output=capture,
    )


def find_tool(name):
    found = shutil.which(name)
    if found:
        return found
    for fallback in (f"/opt/homebrew/bin/{name}", f"/usr/local/bin/{name}"):
        if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
            return fallback
    raise SystemExit(f"FAIL: required tool `{name}` not found on PATH")


def check_guide(tsc):
    """Compile the examples of the guide with the types that apps get and those of the browser."""
    guide = (WASM_CRATE / "README.md").read_text(encoding="utf-8")
    examples = list(re.finditer(r"^```ts\n(.*?)^```$", guide, flags=re.M | re.S))
    if not examples:
        raise SystemExit("FAIL: found no examples in the guide")
    options = {
        "target": "ES2022",
        "module": "ESNext",
        "moduleResolution": "Bundler",
        "lib": ["ES2022", "DOM"],
        "types": [],
        "strict": True,
        "noEmit": True,
        "paths": {"@barewordlabs/leynet-wasm": [str(WASM_CRATE / "dist/index.d.ts")]},
    }
    with tempfile.TemporaryDirectory(prefix="leynet-wasm-guide-") as tmp:
        folder = Path(tmp)
        (folder / "tsconfig.json").write_text(json.dumps({"compilerOptions": options}), encoding="utf-8")
        (folder / "context.d.ts").write_text(GUIDE_CONTEXT, encoding="utf-8")
        for number, example in enumerate(examples, 1):
            # The empty lines give an error the line number that it has in the guide.
            above = "\n" * guide.count("\n", 0, example.start(1))
            source = f"{above}{example[1]}export {{}};\n"
            (folder / f"README-example-{number}.ts").write_text(source, encoding="utf-8")
        run([tsc, "-p", folder / "tsconfig.json"])
    print(f"Compiled {len(examples)} examples of the guide")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--skip-meet-build",
        action="store_true",
        help="reuse existing leynet-meet binary without invoking cargo build -p leynet-daemon",
    )
    args = parser.parse_args()

    node = find_tool("node")
    tsc = find_tool("tsc")

    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    wasm_path = target_dir / "wasm32-unknown-unknown/release/leynet_wasm.wasm"

    print("==> 1. Build leynet-wasm for wasm32-unknown-unknown (--release --locked)")
    wasm_env = os.environ.copy()
    existing_flags = wasm_env.get("RUSTFLAGS", "").strip()
    custom_flag = '--cfg getrandom_backend="custom" -C opt-level=z -C strip=symbols'
    wasm_env["RUSTFLAGS"] = f"{existing_flags} {custom_flag}".strip() if existing_flags else custom_flag
    run(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "-p",
            "leynet-wasm",
            "--target",
            "wasm32-unknown-unknown",
        ],
        env=wasm_env,
    )

    if not wasm_path.is_file():
        raise SystemExit(f"FAIL: expected WASM artifact missing at {wasm_path}")

    raw_bytes = wasm_path.read_bytes()
    gzip_bytes = gzip.compress(raw_bytes, compresslevel=9)
    print(
        f"WASM artifact: {wasm_path} — "
        f"{len(raw_bytes):,} bytes raw ({len(raw_bytes) / 1024:.1f} KiB), "
        f"{len(gzip_bytes):,} bytes gzip ({len(gzip_bytes) / 1024:.1f} KiB)"
    )
    if len(raw_bytes) > MAX_RAW_WASM_BYTES:
        raise SystemExit(
            f"FAIL: WASM binary size {len(raw_bytes)} exceeds ceiling {MAX_RAW_WASM_BYTES}"
        )

    print("==> 2. Audit WASM imports & exports (must import ONLY env.leynet_random)")
    audit_script = (
        "const fs = require('node:fs');"
        "const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));"
        "console.log(JSON.stringify({"
        "  imports: WebAssembly.Module.imports(mod),"
        "  exports: WebAssembly.Module.exports(mod).map((e) => e.name)"
        "}));"
    )
    audit = run([node, "-e", audit_script, wasm_path], capture=True)
    metadata = json.loads(audit.stdout)
    imports = metadata["imports"]
    exports = metadata["exports"]
    if imports != EXPECTED_IMPORTS:
        raise SystemExit(
            f"FAIL: unexpected WASM imports: {imports!r} (expected {EXPECTED_IMPORTS!r})"
        )
    for required_export in (
        "memory",
        "wasm_alloc",
        "wasm_dealloc",
        "leynet_wasm_version",
        "leynet_wasm_last_error",
        "leynet_wasm_identity_generate",
        "leynet_wasm_offerer_create",
        "leynet_wasm_joiner_create",
        "leynet_wasm_mesh_create",
        "leynet_wasm_mesh_pin_owner",
        "leynet_wasm_mesh_ingest_datagram",
        "leynet_wasm_mesh_tick",
        "leynet_wasm_mesh_open_channel",
        "leynet_wasm_mesh_open_named_channel",
        "leynet_wasm_mesh_send_message",
        "leynet_wasm_mesh_recv_message",
        "leynet_wasm_mesh_set_channel_unread",
        "leynet_wasm_sha256_new",
        "leynet_wasm_sha256_update",
        "leynet_wasm_sha256_finalize",
        "leynet_wasm_sha256_destroy",
    ):
        if required_export not in exports:
            raise SystemExit(f"FAIL: missing required WASM export `{required_export}`")
    print(f"Verified imports: {imports} ({len(exports)} exports)")

    print("==> 3. Strict TypeScript check & ESM emit (tsc -p crates/leynet-wasm/tsconfig.json)")
    run([tsc, "-p", WASM_CRATE / "tsconfig.json", "--strict"])
    check_guide(tsc)

    meet_bin = target_dir / "debug/leynet-meet"
    if not args.skip_meet_build:
        print("==> 4. Build leynet-meet binary for live /v1/meet WebSocket interop test")
        run(["cargo", "build", "--locked", "-p", "leynet-daemon", "--bin", "leynet-meet"])

    rust_interop_bin = target_dir / "debug/examples/wasm_interop"
    native_app_bin = target_dir / "debug/examples/wasm_application"
    if not args.skip_meet_build:
        print("==> 4b. Build the native programs that the live tests talk to")
        examples = ["--example", "wasm_interop", "--example", "wasm_application"]
        run(["cargo", "build", "--locked", "-p", "leynet-host", *examples])

    print("==> 5. Run live Node.js end-to-end WebAssembly, /v1/meet, native application, and WebRTC tests")
    test_env = os.environ.copy()
    test_env["LEYNET_WASM_PATH"] = str(wasm_path)
    if meet_bin.is_file():
        test_env["LEYNET_MEET_BIN"] = str(meet_bin)
    if rust_interop_bin.is_file():
        test_env["LEYNET_RUST_INTEROP_BIN"] = str(rust_interop_bin)
    if native_app_bin.is_file():
        test_env["LEYNET_NATIVE_APP_BIN"] = str(native_app_bin)
    tests = (
        "test.mjs",
        "pacer.test.mjs",
        "client.test.mjs",
        "adversarial.test.mjs",
        "named.test.mjs",
        "native.test.mjs",
    )
    # A test that hangs fails with its name instead of holding up everything.
    files = (WASM_CRATE / "ts" / name for name in tests)
    run([node, "--test", "--test-timeout=180000", *files], cwd=WASM_CRATE, env=test_env)

    print("OK: leynet-wasm build, import audit, TypeScript check, and live E2E tests passed.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Package a deterministic npm-installable release archive for `@barewordlabs/leynet-wasm`.

Produces `leynet-wasm-<version>.tar.gz` and `.sha256` with an npm-compatible
`package/` root containing the compiled `leynet_wasm.wasm` binary, compiled
strict TypeScript ESM + `.d.ts` files (`dist/`), source (`ts/`), `package.json`,
`LICENSE`, `THIRD_PARTY_NOTICES.txt`, and `sbom.cdx.json`.

Zero external Python or npm dependencies are required.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

import notices

ROOT = Path(__file__).resolve().parents[2]
WASM_CRATE = ROOT / "crates/leynet-wasm"
WASM_TARGET = "wasm32-unknown-unknown"
EXPECTED_IMPORTS = [{"module": "env", "name": "leynet_random", "kind": "function"}]


def workspace_version() -> str:
    return tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"][
        "version"
    ]


def find_tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for fallback in (f"/opt/homebrew/bin/{name}", f"/usr/local/bin/{name}"):
        if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
            return fallback
    raise SystemExit(f"FAIL: required tool `{name}` not found on PATH")


def ensure_wasm_built(wasm_path: Path, rebuild: bool) -> Path:
    if not rebuild and wasm_path.is_file():
        return wasm_path
    env = os.environ.copy()
    existing = env.get("RUSTFLAGS", "").strip()
    flag = '--cfg getrandom_backend="custom" -C opt-level=z -C strip=symbols'
    env["RUSTFLAGS"] = f"{existing} {flag}".strip() if existing else flag
    subprocess.run(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "-p",
            "leynet-wasm",
            "--target",
            WASM_TARGET,
        ],
        cwd=ROOT,
        env=env,
        check=True,
    )
    if not wasm_path.is_file():
        raise SystemExit(f"FAIL: compiled wasm missing at {wasm_path}")
    return wasm_path


def audit_wasm(node: str, wasm_path: Path) -> None:
    script = (
        "const fs = require('node:fs');"
        "const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));"
        "console.log(JSON.stringify(WebAssembly.Module.imports(mod)));"
    )
    out = subprocess.check_output([node, "-e", script, str(wasm_path)], text=True)
    imports = json.loads(out)
    if imports != EXPECTED_IMPORTS:
        raise SystemExit(f"FAIL: unexpected WASM imports {imports!r}")


def write_deterministic_tgz(files: dict[str, tuple[bytes, bool]]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, (data, executable) in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if executable else 0o644
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def verify_archive(node: str, archive_path: Path, expected_version: str) -> None:
    with tempfile.TemporaryDirectory(prefix="leynet-wasm-verify-") as tmp:
        tmp_path = Path(tmp)
        with tarfile.open(archive_path, "r:gz") as tar:
            tar.extractall(tmp_path, filter="data")
        # Where npm puts it, so that the script below finds it like an app does.
        pkg = tmp_path / "node_modules/@barewordlabs/leynet-wasm"
        pkg.parent.mkdir(parents=True)
        (tmp_path / "package").rename(pkg)
        assert (pkg / "THIRD_PARTY_NOTICES.txt").is_file()
        assert (pkg / "sbom.cdx.json").is_file()
        for path in (pkg / "dist").glob("*.map"):
            for source in json.loads(path.read_text(encoding="utf-8"))["sources"]:
                assert (path.parent / source).resolve().parent == (pkg / "ts").resolve(), (
                    f"{path.name} points outside the package: {source}")
        script = f"""
import assert from "node:assert/strict";
import {{ readFile }} from "node:fs/promises";
import {{ loadLeyNetWasm, generateIdentity, LeyNetMesh }} from "@barewordlabs/leynet-wasm";
const file = new URL(import.meta.resolve("@barewordlabs/leynet-wasm/leynet_wasm.wasm"));
const wasm = await loadLeyNetWasm(await readFile(file));
assert.equal(wasm.version(), {json.dumps(expected_version)});
const id = generateIdentity(wasm);
const mesh = LeyNetMesh.create(wasm, {{ secretHex: id.secret_hex, appNamespace: "example.org/pkg-check" }});
assert.equal(mesh.id, id.id);
mesh.destroy();
console.log("VERIFIED_WASM_PACKAGE:" + id.id);
"""
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("LEYNET_WASM_PATH", "CARGO_TARGET_DIR")
        }
        out = subprocess.check_output(
            [node, "--input-type=module", "-e", script],
            cwd=tmp_path,
            env=env,
            text=True,
        )
        assert "VERIFIED_WASM_PACKAGE:" in out, out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--wasm", type=Path, default=None, help="Path to prebuilt leynet_wasm.wasm")
    parser.add_argument("--rebuild", action="store_true", help="Force cargo build of leynet-wasm")
    parser.add_argument("--verify", action="store_true", help="Extract and smoke-test the archive")
    args = parser.parse_args()

    node = find_tool("node")
    tsc = find_tool("tsc")
    ver = workspace_version()

    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    wasm_path = (
        args.wasm.resolve()
        if args.wasm
        else target_dir / WASM_TARGET / "release" / "leynet_wasm.wasm"
    )
    wasm_path = ensure_wasm_built(wasm_path, args.rebuild)
    audit_wasm(node, wasm_path)

    with tempfile.TemporaryDirectory(prefix="leynet-wasm-tsc-") as tsc_tmp:
        # Compile a copy, so source maps point at the packaged ts/ folder and
        # not at a path on this machine.
        stage = Path(tsc_tmp)
        dist_dir = stage / "dist"
        shutil.copytree(WASM_CRATE / "ts", stage / "ts")
        for item in ("package.json", "tsconfig.json"):
            shutil.copy2(WASM_CRATE / item, stage / item)
        subprocess.run(
            [
                tsc,
                "-p",
                str(stage / "tsconfig.json"),
                "--strict",
                "--outDir",
                str(dist_dir),
            ],
            cwd=ROOT,
            check=True,
        )

        pkg_json = json.loads((WASM_CRATE / "package.json").read_text(encoding="utf-8"))
        pkg_json["version"] = ver
        files_field = list(pkg_json.get("files", []))
        for item in ("wasm", "THIRD_PARTY_NOTICES.txt", "sbom.cdx.json"):
            if item not in files_field:
                files_field.append(item)
        pkg_json["files"] = files_field

        files: dict[str, tuple[bytes, bool]] = {
            "package/package.json": ((json.dumps(pkg_json, indent=2) + "\n").encode("utf-8"), False),
            "package/README.md": ((WASM_CRATE / "README.md").read_bytes(), False),
            "package/LICENSE": ((ROOT / "LICENSE").read_bytes(), False),
            "package/wasm/leynet_wasm.wasm": (wasm_path.read_bytes(), False),
        }

        for path in sorted(dist_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(dist_dir).as_posix()
                files[f"package/dist/{rel}"] = (path.read_bytes(), False)

        for path in sorted((WASM_CRATE / "ts").glob("*.ts")):
            files[f"package/ts/{path.name}"] = (path.read_bytes(), False)

        deps = notices.dependencies(WASM_TARGET, "leynet-wasm")
        files[f"package/{notices.NAME}"] = (notices.collect(deps), False)
        files[f"package/{notices.BILL}"] = (notices.bill(deps, "leynet-wasm", ver), False)

        archive_bytes = write_deterministic_tgz(files)

    args.out.mkdir(parents=True, exist_ok=True)
    name = f"leynet-wasm-{ver}.tar.gz"
    archive_path = args.out / name
    with archive_path.open("xb") as f:
        f.write(archive_bytes)
    digest = hashlib.sha256(archive_bytes).hexdigest()
    with (args.out / f"{name}.sha256").open("x", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {name}\n")

    if args.verify:
        verify_archive(node, archive_path, ver)

    print(archive_path)


if __name__ == "__main__":
    main()

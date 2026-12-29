#!/usr/bin/env python3
"""Build and verify Python ctypes + Node.js/TypeScript native bindings and live cross-language interop.

Steps:
1. Build `leynet-ffi` (`cargo build --locked -p leynet-ffi`).
2. Compile `crates/leynet-ffi/node/src/addon.c` into a temporary directory (zero stray repo artifacts).
3. Typecheck and emit `crates/leynet-ffi/node/tsconfig.json` with `--strict` into the temporary directory.
4. Run the Python `unittest` suite against `libleynet_ffi`.
5. Run the Node.js `node --test` suite against the compiled addon and TypeScript ESM output.
6. Run a LIVE Python <-> Node.js interop test across OS processes:
   - Python owner invites Node.js guest over a private stdin/stdout JSON-lines pipe (no secrets logged).
   - Bidirectional encrypted 64 KiB `LNC1` channel exchange with SHA-256 verification.
   - Bidirectional verified file transfer (Python -> Node.js and Node.js -> Python) with SHA-256 verification.
   - Cross-language streaming RPC (Node.js client -> Python server).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

from process_line import exchange

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
FFI_DIR = ROOT / "crates" / "leynet-ffi"
SOCKETS = ROOT / "infra" / "scripts" / "fixtures" / "sockets.c"

NODE_INTEROP_SCRIPT = r"""
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";

const { Access, Network } = await import(pathToFileURL(process.env.LEYNET_NODE_MODULE).href);

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
let guest = null;
let ownerId = null;

function reply(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

for await (const line of rl) {
  if (!line.trim()) continue;
  const msg = JSON.parse(line);
  try {
    if (msg.cmd === "pair") {
      guest = new Network({
        secret32: randomBytes(32),
        namespace: msg.namespace,
      });
      ownerId = await guest.pair(msg.link);
      const ownerPeer = guest.owner();
      assert.ok(ownerPeer !== null, "guest.owner() must return owner Peer after pairing");
      assert.equal(ownerPeer.id, ownerId);
      reply({
        ok: true,
        event: "paired",
        ownerId,
        guestId: guest.snapshot().id,
      });
    } else if (msg.cmd === "channel") {
      const payload = Buffer.from(msg.payloadB64, "base64");
      const ch = await guest.peer(ownerId).channel(msg.name, { timeoutMs: 20000 });
      try {
        await ch.send(payload, { stream: 1, timeoutMs: 20000 });
        const received = await ch.receive(20000);
        const recvSha = createHash("sha256").update(received.data).digest("hex");
        assert.equal(received.data.byteLength, msg.expectedReplyBytes);
        assert.equal(recvSha, msg.expectedReplySha);
        reply({
          ok: true,
          event: "channel",
          sentBytes: payload.byteLength,
          recvBytes: received.data.byteLength,
          recvStream: received.stream,
          recvSha256: recvSha,
        });
      } finally {
        ch.close();
      }
    } else if (msg.cmd === "recv_file") {
      const receipt = await guest.peer(ownerId).receiveFile(msg.name, msg.path, msg.limit);
      const diskSha = createHash("sha256").update(readFileSync(msg.path)).digest("hex");
      assert.equal(diskSha, receipt.sha256Hex);
      reply({
        ok: true,
        event: "recv_file",
        bytes: receipt.bytes,
        sha256Hex: receipt.sha256Hex,
      });
    } else if (msg.cmd === "send_file") {
      const receipt = await guest.peer(ownerId).sendFile(msg.name, msg.path);
      reply({
        ok: true,
        event: "send_file",
        bytes: receipt.bytes,
        sha256Hex: receipt.sha256Hex,
      });
    } else if (msg.cmd === "rpc") {
      const client = await guest.peer(ownerId).rpc(msg.name, { timeoutMs: 20000 });
      try {
        const call = await client.call(new TextEncoder().encode(msg.request), 20000);
        try {
          const chunks = [];
          for await (const chunk of call) {
            chunks.push(new TextDecoder().decode(chunk));
          }
          reply({
            ok: true,
            event: "rpc",
            chunks,
          });
        } finally {
          call.close();
        }
      } finally {
        client.close();
      }
    } else if (msg.cmd === "shutdown") {
      if (guest !== null) {
        await guest.shutdown();
        guest.close();
        guest = null;
      }
      reply({ ok: true, event: "shutdown" });
      break;
    } else {
      throw new Error(`Unknown command: ${msg.cmd}`);
    }
  } catch (err) {
    reply({
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      status: err && typeof err.status === "number" ? err.status : undefined,
      statusName: err && typeof err.statusName === "string" ? err.statusName : undefined,
    });
    if (guest !== null) {
      try {
        await guest.shutdown();
      } catch {
        // ignore cleanup errors
      }
      guest.close();
      guest = null;
    }
    process.exitCode = 1;
    break;
  }
}
"""


def run(cmd: list[str | Path], *, cwd: Path = ROOT, env: dict[str, str] | None = None) -> None:
    print(f"+ {' '.join(str(c) for c in cmd)}", flush=True)
    subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, check=True)


def find_tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for fallback in (f"/opt/homebrew/bin/{name}", f"/usr/local/bin/{name}"):
        if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
            return fallback
    raise SystemExit(f"FAIL: required tool `{name}` not found on PATH")


def shared_lib_name() -> str:
    if sys.platform == "darwin":
        return "libleynet_ffi.dylib"
    if sys.platform == "win32":
        return "leynet_ffi.dll"
    return "libleynet_ffi.so"


def build_sockets(node_bin: str, out: Path, node_dir: Path) -> None:
    """The native code that an application needs for `networkIo` in Node.js."""
    sys.path.insert(0, str(node_dir))
    import build  # noqa: PLC0415

    kind = ["-bundle", "-undefined", "dynamic_lookup"] if sys.platform == "darwin" else ["-shared", "-fPIC"]
    include = build.find_node_include_dir(Path(node_bin).resolve())
    run([build.find_cc(None), "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{include}", *kind, SOCKETS, "-o", out])


def run_live_py_node_interop(
    *,
    node_bin: str,
    lib_path: Path,
    addon_path: Path,
    dist_entry: Path,
    work_dir: Path,
    py_dir: Path,
) -> None:
    """Exercise live Python owner <-> Node.js guest interop across processes."""
    os.environ["LEYNET_LIB_PATH"] = str(lib_path)
    if str(py_dir) not in sys.path:
        sys.path.insert(0, str(py_dir))

    from leynet import Access, Network, TransferReceipt  # noqa: PLC0415

    child_env = os.environ.copy()
    child_env["LEYNET_NODE_ADDON"] = str(addon_path)
    child_env["LEYNET_NODE_MODULE"] = str(dist_entry)

    proc = subprocess.Popen(
        [node_bin, "--input-type=module", "-e", NODE_INTEROP_SCRIPT],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=child_env,
        cwd=ROOT,
    )
    def send_cmd(payload: dict[str, object]) -> dict[str, object]:
        line = exchange(proc, json.dumps(payload))
        try:
            resp = json.loads(line)
        except ValueError:
            raise RuntimeError("Invalid Node interop reply") from None
        if not isinstance(resp, dict) or resp.get("ok") is not True:
            raise RuntimeError(f"Node interop worker failed during {payload['cmd']}")
        return resp

    namespace = "com.example.leynet.interop.scripting"
    try:
        with Network(os.urandom(32), namespace) as owner:
            # 1. Cross-language SPAKE2 pairing via private pipe (deep link never logged).
            code = owner.invite(Access.FULL)
            link = Network.invitation(code)

            accepted: list[str] = []
            accept_errors: list[BaseException] = []

            def accept_worker() -> None:
                try:
                    accepted.append(owner.accept())
                except BaseException as exc:  # pragma: no cover
                    accept_errors.append(exc)

            accept_thread = threading.Thread(target=accept_worker, daemon=True)
            accept_thread.start()

            paired = send_cmd({"cmd": "pair", "namespace": namespace, "link": link})
            accept_thread.join(timeout=20.0)
            if accept_thread.is_alive():
                raise TimeoutError("Python owner.accept() timed out during Node interop")
            if accept_errors:
                raise accept_errors[0]

            owner_id = owner.snapshot()["id"]
            guest_id = accepted[0]
            assert paired["ownerId"] == owner_id, (paired["ownerId"], owner_id)
            assert paired["guestId"] == guest_id, (paired["guestId"], guest_id)
            print(f"  [interop] paired Python owner ({owner_id}) <-> Node.js guest ({guest_id})", flush=True)

            # 2. Encrypted 64 KiB bidirectional LNC1 channel exchange.
            node_to_py_bytes = os.urandom(64 * 1024)
            py_to_node_bytes = os.urandom(64 * 1024)
            py_to_node_sha = hashlib.sha256(py_to_node_bytes).hexdigest()

            chan_received: list[tuple[int, bytes]] = []
            chan_errors: list[BaseException] = []

            with owner.listen("interop-lnc1", allow=[guest_id]) as listener:
                def chan_worker() -> None:
                    try:
                        with listener.accept(wait=True, timeout_ms=20000) as ch:
                            assert ch.peer_id == guest_id
                            chan_received.append(ch.receive(timeout_ms=20000))
                            ch.queue(py_to_node_bytes, stream=2)
                            ch.flush(timeout_ms=20000)
                    except BaseException as exc:  # pragma: no cover
                        chan_errors.append(exc)

                chan_thread = threading.Thread(target=chan_worker, daemon=True)
                chan_thread.start()

                chan_resp = send_cmd(
                    {
                        "cmd": "channel",
                        "name": "interop-lnc1",
                        "payloadB64": base64.b64encode(node_to_py_bytes).decode("ascii"),
                        "expectedReplyBytes": len(py_to_node_bytes),
                        "expectedReplySha": py_to_node_sha,
                    }
                )
                chan_thread.join(timeout=20.0)
                if chan_thread.is_alive():
                    raise TimeoutError("Python channel listener timed out during Node interop")
                if chan_errors:
                    raise chan_errors[0]

            assert chan_received[0] == (1, node_to_py_bytes)
            assert chan_resp["recvStream"] == 2
            assert chan_resp["recvSha256"] == py_to_node_sha
            print("  [interop] verified bidirectional 64 KiB encrypted LNC1 channel exchange", flush=True)

            # 3a. Verified file transfer: Python -> Node.js (256 KiB).
            py_src = work_dir / "py-to-node.bin"
            node_recv_dir = work_dir / "node-recv"
            node_recv_dir.mkdir()
            node_dst = node_recv_dir / "py-to-node.bin"
            py_file_bytes = os.urandom(256 * 1024)
            py_file_sha = hashlib.sha256(py_file_bytes).hexdigest()
            py_src.write_bytes(py_file_bytes)

            py_send_receipts: list[TransferReceipt] = []
            xfer1_errors: list[BaseException] = []

            def py_send_worker() -> None:
                try:
                    py_send_receipts.append(owner.peer(guest_id).send_file("interop-file-1", py_src))
                except BaseException as exc:  # pragma: no cover
                    xfer1_errors.append(exc)

            t1 = threading.Thread(target=py_send_worker, daemon=True)
            t1.start()
            node_recv_resp = send_cmd(
                {
                    "cmd": "recv_file",
                    "name": "interop-file-1",
                    "path": str(node_dst),
                    "limit": len(py_file_bytes) + 1024,
                }
            )
            t1.join(timeout=20.0)
            if t1.is_alive():
                raise TimeoutError("Python send_file timed out during Node interop")
            if xfer1_errors:
                raise xfer1_errors[0]

            assert py_send_receipts[0].bytes == len(py_file_bytes)
            assert py_send_receipts[0].sha256_hex == py_file_sha
            assert node_recv_resp["bytes"] == len(py_file_bytes)
            assert node_recv_resp["sha256Hex"] == py_file_sha
            assert node_dst.read_bytes() == py_file_bytes
            print(f"  [interop] verified 256 KiB file transfer Python -> Node.js (sha256={py_file_sha[:16]}...)", flush=True)

            # 3b. Verified file transfer: Node.js -> Python (192 KiB).
            node_src = work_dir / "node-to-py.bin"
            py_recv_dir = work_dir / "py-recv"
            py_recv_dir.mkdir()
            py_dst = py_recv_dir / "node-to-py.bin"
            node_file_bytes = os.urandom(192 * 1024)
            node_file_sha = hashlib.sha256(node_file_bytes).hexdigest()
            node_src.write_bytes(node_file_bytes)

            py_recv_receipts: list[TransferReceipt] = []
            xfer2_errors: list[BaseException] = []

            def py_recv_worker() -> None:
                try:
                    py_recv_receipts.append(
                        owner.peer(guest_id).receive_file(
                            "interop-file-2",
                            py_dst,
                            limit=len(node_file_bytes) + 1024,
                        )
                    )
                except BaseException as exc:  # pragma: no cover
                    xfer2_errors.append(exc)

            t2 = threading.Thread(target=py_recv_worker, daemon=True)
            t2.start()
            node_send_resp = send_cmd(
                {
                    "cmd": "send_file",
                    "name": "interop-file-2",
                    "path": str(node_src),
                }
            )
            t2.join(timeout=20.0)
            if t2.is_alive():
                raise TimeoutError("Python receive_file timed out during Node interop")
            if xfer2_errors:
                raise xfer2_errors[0]

            assert py_recv_receipts[0].bytes == len(node_file_bytes)
            assert py_recv_receipts[0].sha256_hex == node_file_sha
            assert node_send_resp["bytes"] == len(node_file_bytes)
            assert node_send_resp["sha256Hex"] == node_file_sha
            assert py_dst.read_bytes() == node_file_bytes
            print(f"  [interop] verified 192 KiB file transfer Node.js -> Python (sha256={node_file_sha[:16]}...)", flush=True)

            # 4. Cross-language streaming RPC: Node.js client -> Python server.
            rpc_errors: list[BaseException] = []
            with owner.serve("interop-rpc", allow=[guest_id]) as svc:
                def rpc_worker() -> None:
                    try:
                        with svc.accept(timeout_ms=20000) as incoming:
                            assert incoming.caller() == guest_id
                            req = incoming.next()
                            assert req == b"py-node-rpc"
                            incoming.reply(b"py-chunk-1:" + req)
                            incoming.reply(b"py-chunk-2:done")
                            incoming.finish()
                    except BaseException as exc:  # pragma: no cover
                        rpc_errors.append(exc)

                t_rpc = threading.Thread(target=rpc_worker, daemon=True)
                t_rpc.start()
                rpc_resp = send_cmd(
                    {
                        "cmd": "rpc",
                        "name": "interop-rpc",
                        "request": "py-node-rpc",
                    }
                )
                t_rpc.join(timeout=20.0)
                if t_rpc.is_alive():
                    raise TimeoutError("Python RPC server timed out during Node interop")
                if rpc_errors:
                    raise rpc_errors[0]

            assert rpc_resp["chunks"] == ["py-chunk-1:py-node-rpc", "py-chunk-2:done"]
            print("  [interop] verified cross-language streaming RPC (Node.js -> Python)", flush=True)

            # 5. Clean shutdown on both sides.
            send_cmd({"cmd": "shutdown"})
            owner.shutdown()
        if proc.stdin:
            proc.stdin.close()
        if proc.wait(timeout=15.0) != 0:
            raise RuntimeError("Node interop worker exited unsuccessfully")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        if proc.stdin:
            proc.stdin.close()
        if proc.stdout:
            proc.stdout.close()


def main() -> None:
    node_bin = find_tool("node")
    tsc_bin = find_tool("tsc")

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, help="test bindings and library from this unpacked SDK")
    args = parser.parse_args()
    sdk = args.sdk.resolve() if args.sdk else FFI_DIR
    py_dir, node_dir = sdk / "python", sdk / "node"
    if args.sdk:
        lib_dir = sdk / "lib"
        print(f"==> 1. Use unpacked SDK {sdk}", flush=True)
    else:
        lib_dir = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve() / "debug"
        run(["cargo", "build", "--locked", "-p", "leynet-ffi", "--lib"])
    lib_path = lib_dir / shared_lib_name()
    if not lib_path.is_file():
        raise SystemExit(f"FAIL: expected native library missing at {lib_path}")

    with tempfile.TemporaryDirectory(prefix="leynet-scripting-") as tmp:
        tmp_dir = Path(tmp)
        addon_path = tmp_dir / "leynet_node.node"
        dist_dir = tmp_dir / "dist"
        interop_dir = tmp_dir / "interop"
        interop_dir.mkdir()

        print("==> 2. Build Node-API native addon into temporary directory", flush=True)
        run(
            [
                sys.executable,
                "-B",
                node_dir / "build.py",
                "--out",
                addon_path,
                "--lib-dir",
                lib_dir,
                "--node",
                node_bin,
            ]
        )

        print("==> 3. Strict TypeScript check & ESM emit into temporary directory", flush=True)
        run(
            [
                tsc_bin,
                "-p",
                node_dir / "tsconfig.json",
                "--strict",
                "--outDir",
                dist_dir,
            ]
        )
        # Ensure Node.js treats emitted temp JS as ESM regardless of Node version.
        (dist_dir / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")

        dist_entry = dist_dir / "index.js"
        if not dist_entry.is_file():
            raise SystemExit(f"FAIL: expected compiled TypeScript entry missing at {dist_entry}")

        print("==> 4. Run Python ctypes unittest suite", flush=True)
        py_env = os.environ.copy()
        py_env["PYTHONPATH"] = str(py_dir)
        py_env["LEYNET_LIB_PATH"] = str(lib_path)
        run(
            [sys.executable, "-B", "-m", "unittest", "discover", "-s", py_dir / "tests", "-v"],
            env=py_env,
        )

        print("==> 5. Run Node.js / TypeScript test suite (unit + adversarial)", flush=True)
        node_env = os.environ.copy()
        node_env["LEYNET_NODE_ADDON"] = str(addon_path)
        node_env["LEYNET_NODE_MODULE"] = str(dist_entry)
        node_env["LEYNET_TEST_SOCKETS"] = str(tmp_dir / "sockets.node")
        build_sockets(node_bin, tmp_dir / "sockets.node", node_dir)
        run(
            [node_bin, "--test", node_dir / "test.mjs", node_dir / "adversarial.test.mjs"],
            env=node_env,
        )

        print("==> 6. Run live Python <-> Node.js cross-process interop verification", flush=True)
        run_live_py_node_interop(
            node_bin=node_bin,
            lib_path=lib_path,
            addon_path=addon_path,
            dist_entry=dist_entry,
            work_dir=interop_dir,
            py_dir=py_dir,
        )

    print(
        "OK: Python ctypes, Node.js/TypeScript native bindings, and live Python <-> Node.js interop passed.",
        flush=True,
    )


if __name__ == "__main__":
    main()

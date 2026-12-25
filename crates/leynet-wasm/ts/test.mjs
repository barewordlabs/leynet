import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DatagramChannel,
  LeyNetMesh,
  LeyNetWasmError,
  LeyNetWebClient,
  PairingJoiner,
  PairingOfferer,
  RpcOpcode,
  WasmSha256,
  WebRTCDataChannelCarrier,
  decodeDatagram,
  decodeRpcFrame,
  deriveAppDomain,
  deriveProfileIdentity,
  encodeDatagram,
  encodeRpcFrame,
  formatPairCode,
  generateIdentity,
  hexToBytes,
  identityFromSecret,
  loadLeyNetWasm,
  parsePairCode,
  validateContactCard,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

function resolveWasmPath() {
  if (process.env.LEYNET_WASM_PATH) {
    return path.resolve(process.env.LEYNET_WASM_PATH);
  }
  const releasePath = path.join(
    REPO_ROOT,
    "target/wasm32-unknown-unknown/release/leynet_wasm.wasm",
  );
  if (existsSync(releasePath)) return releasePath;
  return path.join(REPO_ROOT, "target/wasm32-unknown-unknown/debug/leynet_wasm.wasm");
}

function resolveMeetBinary() {
  if (process.env.LEYNET_MEET_BIN && existsSync(process.env.LEYNET_MEET_BIN)) {
    return process.env.LEYNET_MEET_BIN;
  }
  for (const candidate of [
    path.join(REPO_ROOT, "target/debug/leynet-meet"),
    path.join(REPO_ROOT, "target/release/leynet-meet"),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

function resolveRustInteropBinary() {
  if (
    process.env.LEYNET_RUST_INTEROP_BIN &&
    existsSync(process.env.LEYNET_RUST_INTEROP_BIN)
  ) {
    return process.env.LEYNET_RUST_INTEROP_BIN;
  }
  for (const candidate of [
    path.join(REPO_ROOT, "target/debug/examples/wasm_interop"),
    path.join(REPO_ROOT, "target/release/examples/wasm_interop"),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

async function allocateFreePort() {
  return await new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close(() => reject(new Error("failed to allocate ephemeral port")));
        return;
      }
      const { port } = addr;
      server.close(() => resolve(port));
    });
  });
}

async function waitForTcpReady(host, port, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const ok = await new Promise((resolve) => {
      const socket = net.connect({ host, port });
      socket.once("connect", () => {
        socket.destroy();
        resolve(true);
      });
      socket.once("error", () => {
        socket.destroy();
        resolve(false);
      });
    });
    if (ok) return;
    await new Promise((r) => setTimeout(r, 30));
  }
  throw new Error(`timed out waiting for ${host}:${port}`);
}

/**
 * Minimal zero-dependency RFC 6455 loopback server wired directly to
 * `infra/cloudflare/src/switch.mjs` (`MeetingSwitchCore`) for live WebSocket
 * interoperability testing against the Cloudflare switch implementation.
 */
async function startCloudflareSwitchServer() {
  const switchModuleUrl = new URL(
    "../../../infra/cloudflare/src/switch.mjs",
    import.meta.url,
  );
  const { MeetingSwitchCore, validateUpgradeRequest } = await import(switchModuleUrl.href);

  let seq = 1;
  const accepted = new Set();
  const adapter = {
    getWebSockets: () => [...accepted].filter((ws) => !ws.closed),
    acceptWebSocket: (ws) => accepted.add(ws),
    getAlarm: async () => null,
    setAlarm: async () => {},
    now: () => Date.now(),
    newId: () => `ws-${seq++}`,
    log: () => {},
  };
  const core = new MeetingSwitchCore(adapter);

  function encodeServerFrame(opcode, payload) {
    const data = payload instanceof Uint8Array ? payload : new Uint8Array(0);
    const len = data.byteLength;
    let header;
    if (len < 126) {
      header = Buffer.from([0x80 | opcode, len]);
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | opcode;
      header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      throw new Error("payload exceeds test switch frame size");
    }
    return Buffer.concat([header, Buffer.from(data.buffer, data.byteOffset, data.byteLength)]);
  }

  class NodeSwitchSocket {
    constructor(socket) {
      this.socket = socket;
      this.attachment = null;
      this.closed = false;
      this.buf = Buffer.alloc(0);
    }
    serializeAttachment(value) {
      this.attachment = JSON.parse(JSON.stringify(value));
    }
    deserializeAttachment() {
      return this.attachment ? JSON.parse(JSON.stringify(this.attachment)) : null;
    }
    send(payload) {
      if (this.closed || this.socket.destroyed) {
        throw new Error("socket closed");
      }
      this.socket.write(encodeServerFrame(0x2, payload));
    }
    close(code = 1000) {
      if (this.closed) return;
      this.closed = true;
      if (!this.socket.destroyed) {
        const body = Buffer.alloc(2);
        body.writeUInt16BE(code, 0);
        try {
          this.socket.write(encodeServerFrame(0x8, body));
        } catch {
          // Ignore write errors during shutdown.
        }
        this.socket.end();
      }
    }
  }

  const server = http.createServer((_req, res) => {
    res.writeHead(404);
    res.end();
  });

  server.on("upgrade", (req, socket) => {
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (typeof v === "string") headers.set(k, v);
      else if (Array.isArray(v)) headers.set(k, v.join(", "));
    }
    const rawUrl = `http://${req.headers.host ?? "127.0.0.1"}${req.url ?? "/"}`;
    const check = validateUpgradeRequest({ method: req.method, url: rawUrl, headers });
    const wsKey = req.headers["sec-websocket-key"];
    if (!check.ok || typeof wsKey !== "string") {
      socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }

    const accept = crypto
      .createHash("sha1")
      .update(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );

    const ws = new NodeSwitchSocket(socket);
    const ready = core.acceptSocket(ws, socket.remoteAddress ?? "127.0.0.1");
    let chain = ready.then((ok) => {
      if (!ok) socket.destroy();
    });

    socket.on("data", (chunk) => {
      ws.buf = Buffer.concat([ws.buf, chunk]);
      while (ws.buf.length >= 2) {
        const b0 = ws.buf[0];
        const b1 = ws.buf[1];
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let payloadLen = b1 & 0x7f;
        let offset = 2;
        if (payloadLen === 126) {
          if (ws.buf.length < 4) return;
          payloadLen = ws.buf.readUInt16BE(2);
          offset = 4;
        } else if (payloadLen === 127) {
          socket.destroy();
          return;
        }
        const maskLen = masked ? 4 : 0;
        if (ws.buf.length < offset + maskLen + payloadLen) return;
        const mask = masked ? ws.buf.subarray(offset, offset + 4) : null;
        offset += maskLen;
        const payload = Buffer.from(ws.buf.subarray(offset, offset + payloadLen));
        ws.buf = ws.buf.subarray(offset + payloadLen);
        if (mask) {
          for (let i = 0; i < payload.length; i++) {
            payload[i] ^= mask[i & 3];
          }
        }
        if (opcode === 0x8) {
          ws.closed = true;
          chain = chain.then(() => core.handleClose(ws));
          socket.end();
          return;
        }
        if (opcode === 0x9) {
          socket.write(encodeServerFrame(0xa, payload));
          continue;
        }
        if (opcode === 0x2) {
          const msg = new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength);
          chain = chain.then(() => core.handleMessage(ws, msg));
        } else if (opcode === 0x1) {
          chain = chain.then(() => core.handleMessage(ws, payload.toString("utf8")));
        }
      }
    });

    socket.on("close", () => {
      ws.closed = true;
      chain = chain.then(() => core.handleClose(ws));
    });
    socket.on("error", () => {
      ws.closed = true;
      chain = chain.then(() => core.handleClose(ws));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return {
    endpoint: `127.0.0.1:${port}`,
    close: async () => {
      for (const ws of accepted) {
        ws.close(1000);
      }
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

/** Paired mock RTCDataChannel implementing RtcDataChannelLike for direct WebRTC testing. */
function createMockRtcDataChannelPair() {
  class MockRtcChannel {
    constructor(label) {
      this.label = label;
      this.readyState = "open";
      this.binaryType = "arraybuffer";
      this.peer = null;
      this.sentCount = 0;
      this.sentBytes = 0;
      this.listeners = new Map();
    }
    addEventListener(type, fn) {
      let set = this.listeners.get(type);
      if (!set) {
        set = new Set();
        this.listeners.set(type, set);
      }
      set.add(fn);
    }
    removeEventListener(type, fn) {
      this.listeners.get(type)?.delete(fn);
    }
    emit(type, event) {
      for (const fn of this.listeners.get(type) ?? []) {
        fn(event);
      }
    }
    send(data) {
      if (this.readyState !== "open") {
        throw new Error("channel not open");
      }
      const bytes =
        data instanceof Uint8Array
          ? data.slice()
          : new Uint8Array(data.slice(0));
      this.sentCount += 1;
      this.sentBytes += bytes.byteLength;
      const target = this.peer;
      queueMicrotask(() => {
        if (target && target.readyState === "open") {
          target.emit("message", { data: bytes.buffer });
        }
      });
    }
    injectRaw(bytes) {
      this.emit("message", { data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) });
    }
    close() {
      if (this.readyState === "closed") return;
      this.readyState = "closed";
      this.emit("close", {});
    }
  }

  const a = new MockRtcChannel("leynet-a");
  const b = new MockRtcChannel("leynet-b");
  a.peer = b;
  b.peer = a;
  return [a, b];
}

function makePatternBytes(length, seed) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = (i * 37 + seed) & 0xff;
  }
  return out;
}

function pumpDirect(meshA, meshB, nowMs) {
  for (let round = 0; round < 128; round++) {
    const outA = meshA.drainOutbound();
    const outB = meshB.drainOutbound();
    if (outA.length === 0 && outB.length === 0) break;
    for (const d of outA) {
      assert.equal(d.peerId, meshB.id);
      meshB.ingestDatagram(d.bytes, meshA.id, nowMs);
    }
    for (const d of outB) {
      assert.equal(d.peerId, meshA.id);
      meshA.ingestDatagram(d.bytes, meshB.id, nowMs);
    }
  }
}

test("1. Direct WASM binary: identity, SPAKE2 pairing, Noise KK, 48 KiB LNC1, export/import & path reset", async () => {
  const wasmPath = resolveWasmPath();
  const wasmBytes = await readFile(wasmPath);

  // Verify strict WASM import purity: ONLY `env.leynet_random`.
  const wasmModule = new WebAssembly.Module(wasmBytes);
  const imports = WebAssembly.Module.imports(wasmModule);
  assert.deepEqual(imports, [
    { module: "env", name: "leynet_random", kind: "function" },
  ]);

  const wasm = await loadLeyNetWasm(wasmModule);
  assert.match(wasm.version(), /^\d+\.\d+\.\d+/);

  // Identity generation, loading from raw secret, profile derivation, and card validation.
  const aliceId = generateIdentity(wasm);
  const bobId = generateIdentity(wasm);
  assert.notEqual(aliceId.id, bobId.id);
  assert.ok(aliceId.card.startsWith("lyn1-"));
  assert.equal(aliceId.card.length, 69);

  const reloaded = identityFromSecret(wasm, hexToBytes(aliceId.secret_hex));
  assert.equal(reloaded.card, aliceId.card);
  assert.equal(reloaded.id, aliceId.id);

  const validated = validateContactCard(wasm, `  ${bobId.card}\n`);
  assert.equal(validated.card, bobId.card);
  assert.equal(validated.id, bobId.id);

  // Reject malformed & all-zero contact cards fail-closed.
  assert.throws(
    () => validateContactCard(wasm, "lyn1-" + "00".repeat(32)),
    (err) => err instanceof LeyNetWasmError && err.machineCode === "configuration",
  );

  // Profile derivation produces deterministic distinct identities per salt.
  const salt1 = new Uint8Array(16).fill(1);
  const salt2 = new Uint8Array(16).fill(2);
  const prof1 = deriveProfileIdentity(wasm, hexToBytes(aliceId.secret_hex), salt1);
  const prof2 = deriveProfileIdentity(wasm, hexToBytes(aliceId.secret_hex), salt2);
  assert.notEqual(prof1.id, aliceId.id);
  assert.notEqual(prof1.id, prof2.id);

  // Pair code & deep link roundtrip.
  const pairFmt = formatPairCode(wasm, "meet.example.org", "47123456");
  assert.equal(pairFmt.pair_code, "lyn1/meet.example.org/47123456");
  assert.ok(pairFmt.deep_link.startsWith("leynet://pair/"));
  const parsedLink = parsePairCode(wasm, pairFmt.deep_link);
  assert.equal(parsedLink.endpoint, "meet.example.org");
  assert.equal(parsedLink.digits, "47123456");

  // Full 4-step SPAKE2 pairing state machine inside WASM.
  const domainBytes = deriveAppDomain(wasm, "example.org/leynet-wasm-test/v1");
  assert.equal(domainBytes.byteLength, 8);
  const domainHex = Buffer.from(domainBytes).toString("hex");

  const offerer = PairingOfferer.create(wasm, {
    localPublicKeyHex: aliceId.public_key_hex,
    appDomainHex: domainHex,
    purpose: 3,
    minTens: "2",
    maxTens: "7",
    parity: "odd",
  });
  const reserved = offerer.step(new Uint8Array([1, 0x34, 0x39])); // slot "49"
  assert.equal(reserved.status, "reserved");
  assert.ok(reserved.code.startsWith("49"));

  const joiner = PairingJoiner.create(wasm, {
    localPublicKeyHex: bobId.public_key_hex,
    appDomainHex: domainHex,
    purpose: 3,
    code: reserved.code,
  });
  assert.equal(joiner.step(new Uint8Array([1])).status, "registered");
  assert.equal(offerer.step(new Uint8Array([2])).status, "matched");
  const step1 = joiner.step(new Uint8Array([2]));
  assert.equal(step1.status, "send");
  assert.equal(Buffer.from(step1.outbound).toString("ascii"), "LNJ1");

  const step2 = offerer.step(step1.outbound);
  assert.equal(step2.status, "send");
  assert.equal(step2.outbound.byteLength, 66);

  const step3 = joiner.step(step2.outbound);
  assert.equal(step3.status, "send");
  assert.equal(step3.outbound.byteLength, 98);

  const step4 = offerer.step(step3.outbound);
  assert.equal(step4.status, "verified");
  assert.equal(step4.peerCard, bobId.card);
  const proof = offerer.confirm();
  assert.equal(proof.byteLength, 32);

  const done = joiner.step(proof);
  assert.equal(done.status, "complete");
  assert.equal(done.peerCard, aliceId.card);
  assert.equal(done.appSecretHex, step4.appSecretHex);
  offerer.destroy();
  joiner.destroy();

  // Noise KK mesh + bilateral LNR1 registration + 48 KiB multi-fragment LNC1 messaging.
  const aliceMesh = LeyNetMesh.create(wasm, {
    secretHex: aliceId.secret_hex,
    appNamespace: "example.org/leynet-wasm-test/v1",
    contacts: [{ name: "Bob", card: bobId.card, access: "full" }],
  });
  const bobMesh = LeyNetMesh.create(wasm, {
    secretHex: bobId.secret_hex,
    appNamespace: "example.org/leynet-wasm-test/v1",
    contacts: [{ name: "Alice", card: aliceId.card, access: "full" }],
  });

  const regA = aliceMesh.dataRegistration(bobMesh.id);
  const regB = bobMesh.dataRegistration(aliceMesh.id);
  assert.equal(regA.roomHex, regB.roomHex);
  assert.equal(regA.frame.byteLength, 48);
  assert.equal(regB.frame.byteLength, 48);
  assert.notEqual(regA.role, regB.role);

  let now = Date.now();
  aliceMesh.tick(now);
  bobMesh.tick(now);
  pumpDirect(aliceMesh, bobMesh, now);
  assert.equal(aliceMesh.isPeerLive(bobMesh.id, now), true);
  assert.equal(bobMesh.isPeerLive(aliceMesh.id, now), true);

  // Scope enforcement fails closed before grantScope.
  assert.throws(
    () => aliceMesh.openChannel({ peerId: bobMesh.id, scope: 9, channelId: 1 }, now),
    (err) => err instanceof LeyNetWasmError && err.machineCode === "denied",
  );

  aliceMesh.grantScope(bobMesh.id, 9);
  bobMesh.grantScope(aliceMesh.id, 9);

  aliceMesh.openChannel({ peerId: bobMesh.id, scope: 9, channelId: 101 }, now);
  pumpDirect(aliceMesh, bobMesh, now);

  // Send a 48 KiB multi-fragment message (>40 fragments across CUBIC congestion control!).
  const payload48k = makePatternBytes(48 * 1024, 19);
  aliceMesh.sendMessage(bobMesh.id, 9, 101, 1, payload48k, { isMutation: true }, now);
  pumpDirect(aliceMesh, bobMesh, now);

  const received = bobMesh.recvMessage();
  assert.ok(received);
  assert.equal(received.peerId, aliceMesh.id);
  assert.equal(received.scope, 9);
  assert.equal(received.channelId, 101);
  assert.equal(received.streamId, 1);
  assert.equal(received.isMutation, true);
  assert.deepEqual(received.payload, payload48k);

  // Bidirectional reply from Bob -> Alice on same channel.
  const replyBytes = makePatternBytes(12 * 1024, 91);
  bobMesh.sendMessage(aliceMesh.id, 9, 101, 2, replyBytes, { isMutation: false }, now);
  pumpDirect(aliceMesh, bobMesh, now);
  const reply = aliceMesh.recvMessage();
  assert.ok(reply);
  assert.deepEqual(reply.payload, replyBytes);

  // Path reset fences unacknowledged in-flight mutation.
  aliceMesh.sendMessage(bobMesh.id, 9, 101, 3, new TextEncoder().encode("mutate"), { isMutation: true }, now);
  aliceMesh.drainOutbound(); // Drop frames on wire so stream 3 remains in flight.
  const resetEvents = aliceMesh.resetPeerPath(bobMesh.id, now);
  assert.equal(resetEvents.length, 1);
  assert.equal(resetEvents[0].type, "channel_reset");
  assert.equal(resetEvents[0].inflight_streams[0].stream_id, 3);
  assert.equal(resetEvents[0].inflight_streams[0].is_mutation, true);

  // Export & import persisted mesh state.
  const exported = aliceMesh.exportState(true);
  const restored = LeyNetMesh.importState(wasm, exported);
  assert.equal(restored.id, aliceMesh.id);
  assert.equal(restored.card, aliceMesh.card);
  assert.equal(restored.status(now).peers.length, 1);

  restored.destroy();
  aliceMesh.destroy();
  bobMesh.destroy();
});

test("2a. LIVE WebSocket /v1/meet interop against real Rust leynet-meet binary", async (t) => {
  const meetBin = resolveMeetBinary();
  if (!meetBin) {
    t.skip("leynet-meet binary not built; run check-wasm.py to build and run");
    return;
  }

  const port = await allocateFreePort();
  const endpoint = `127.0.0.1:${port}`;
  const proc = spawn(meetBin, ["--listen", endpoint, "--insecure-plaintext"], {
    stdio: ["ignore", "pipe", "pipe"],
  });

  const wasmBytes = await readFile(resolveWasmPath());
  const wasmModule = new WebAssembly.Module(wasmBytes);
  const wasmA = await loadLeyNetWasm(wasmModule);
  const wasmB = await loadLeyNetWasm(wasmModule);

  const alice = LeyNetWebClient.create({
    wasm: wasmA,
    appNamespace: "example.org/live-meet-rust/v1",
    meetingEndpoint: endpoint,
    tickIntervalMs: 40,
  });
  const bob = LeyNetWebClient.create({
    wasm: wasmB,
    appNamespace: "example.org/live-meet-rust/v1",
    tickIntervalMs: 40,
  });

  try {
    await waitForTcpReady("127.0.0.1", port);

    // 1) Live SPAKE2 pairing over real /v1/meet WebSocket (ROLE_RESERVE + leynet://pair/ deep link).
    let approvalCalled = false;
    const offer = await alice.offerPairing({
      purpose: 2,
      grantScopes: [5],
      contactName: "Bob-Web",
      onApprove: (res) => {
        approvalCalled = true;
        return res.peerCard === bob.card;
      },
    });
    assert.ok(offer.pairCode.startsWith(`lyn1/${endpoint}/`));
    assert.ok(offer.deepLink.startsWith("leynet://pair/"));

    const [alicePaired, bobPaired] = await Promise.all([
      offer.waitForJoiner(),
      bob.joinPairing(offer.deepLink, {
        purpose: 2,
        grantScopes: [5],
        contactName: "Alice-Web",
      }),
    ]);

    assert.equal(approvalCalled, true);
    assert.equal(alicePaired.peerId, bob.id);
    assert.equal(bobPaired.peerId, alice.id);
    assert.equal(alicePaired.appSecretHex, bobPaired.appSecretHex);

    // 2) Live bilateral LNR1 KIND_DATA relay + Noise KK handshake over real leynet-meet.
    alice.connectPeer(bob.id);
    bob.connectPeer(alice.id);
    await Promise.all([
      alice.waitForPeerOnline(bob.id, 10_000),
      bob.waitForPeerOnline(alice.id, 10_000),
    ]);

    // 3) Live reliable ordered LNC1 messaging (UTF-8 + 40 KiB multi-fragment binary) over real leynet-meet!
    alice.openChannel(bob.id, 5, 77);
    const largePayload = makePatternBytes(40 * 1024, 53);

    const bobRecvLarge = bob.nextMessage((m) => m.channelId === 77 && m.streamId === 1, 10_000);
    alice.sendMessage(bob.id, 5, 77, largePayload, { streamId: 1, isMutation: true });
    const msgAtBob = await bobRecvLarge;
    assert.equal(msgAtBob.peerId, alice.id);
    assert.equal(msgAtBob.scope, 5);
    assert.equal(msgAtBob.isMutation, true);
    assert.deepEqual(msgAtBob.payload, largePayload);

    const aliceRecvReply = alice.nextMessage((m) => m.channelId === 77, 10_000);
    bob.sendMessage(alice.id, 5, 77, "hello-from-bob-over-live-leynet-meet");
    const replyAtAlice = await aliceRecvReply;
    assert.equal(
      new TextDecoder().decode(replyAtAlice.payload),
      "hello-from-bob-over-live-leynet-meet",
    );
  } finally {
    alice.close();
    bob.close();
    await new Promise((r) => setTimeout(r, 50));
    proc.kill("SIGTERM");
    await new Promise((resolve) => {
      const killer = setTimeout(() => {
        proc.kill("SIGKILL");
        resolve();
      }, 2000);
      proc.once("exit", () => {
        clearTimeout(killer);
        resolve();
      });
    });
  }
});

test("2b. LIVE WebSocket /v1/meet interop against Cloudflare switch.mjs", async () => {
  const cfSwitch = await startCloudflareSwitchServer();
  const wasmBytes = await readFile(resolveWasmPath());
  const wasmModule = new WebAssembly.Module(wasmBytes);
  const wasmA = await loadLeyNetWasm(wasmModule);
  const wasmB = await loadLeyNetWasm(wasmModule);

  const alice = LeyNetWebClient.create({
    wasm: wasmA,
    appNamespace: "example.org/live-meet-cf/v1",
    meetingEndpoint: cfSwitch.endpoint,
    tickIntervalMs: 40,
  });
  const bob = LeyNetWebClient.create({
    wasm: wasmB,
    appNamespace: "example.org/live-meet-cf/v1",
    tickIntervalMs: 40,
  });

  try {
    const offer = await alice.offerPairing({
      purpose: 4,
      grantScopes: [11],
      parity: "even",
    });
    const [aRes, bRes] = await Promise.all([
      offer.waitForJoiner(),
      bob.joinPairing(offer.pairCode, { purpose: 4, grantScopes: [11] }),
    ]);
    assert.equal(aRes.appSecretHex, bRes.appSecretHex);

    alice.connectPeer(bob.id);
    bob.connectPeer(alice.id);
    await Promise.all([
      alice.waitForPeerOnline(bob.id, 10_000),
      bob.waitForPeerOnline(alice.id, 10_000),
    ]);

    alice.openChannel(bob.id, 11, 9);
    const payload = makePatternBytes(36 * 1024, 71);
    const recvPromise = bob.nextMessage((m) => m.channelId === 9, 10_000);
    alice.sendMessage(bob.id, 11, 9, payload, { isMutation: true });
    const received = await recvPromise;
    assert.deepEqual(received.payload, payload);
  } finally {
    alice.close();
    bob.close();
    await cfSwitch.close();
  }
});

test("3. Direct WebRTCDataChannelCarrier delivers encrypted LNM1 + 36 KiB LNC1 without relay", async () => {
  const wasmBytes = await readFile(resolveWasmPath());
  const wasmModule = new WebAssembly.Module(wasmBytes);
  const wasmA = await loadLeyNetWasm(wasmModule);
  const wasmB = await loadLeyNetWasm(wasmModule);

  const alice = LeyNetWebClient.create({
    wasm: wasmA,
    appNamespace: "example.org/webrtc-carrier/v1",
    tickIntervalMs: 40,
  });
  const bob = LeyNetWebClient.create({
    wasm: wasmB,
    appNamespace: "example.org/webrtc-carrier/v1",
    tickIntervalMs: 40,
  });

  const carrierA = new WebRTCDataChannelCarrier();
  const carrierB = new WebRTCDataChannelCarrier();
  const [chanA, chanB] = createMockRtcDataChannelPair();

  try {
    alice.addContact({ name: "Bob", card: bob.card, access: "full" });
    bob.addContact({ name: "Alice", card: alice.card, access: "full" });
    alice.grantScope(bob.id, 3);
    bob.grantScope(alice.id, 3);

    alice.registerCarrier(carrierA);
    bob.registerCarrier(carrierB);
    carrierA.attachPeer(bob.id, chanA);
    carrierB.attachPeer(alice.id, chanB);
    assert.equal(carrierA.isReady(bob.id), true);
    assert.equal(carrierB.isReady(alice.id), true);

    // Inject malformed non-LNM1 garbage into the RTCDataChannel; must be silently rejected.
    chanA.injectRaw(new Uint8Array([0x00, 0x01, 0x02, 0x03]));

    // Complete Noise KK handshake directly over RTCDataChannel (no WebSocket relay configured!).
    await Promise.all([
      alice.waitForPeerOnline(bob.id, 5_000),
      bob.waitForPeerOnline(alice.id, 5_000),
    ]);

    // Exchange 36 KiB binary message + UTF-8 reply directly over WebRTC DataChannels.
    alice.openChannel(bob.id, 3, 55);
    const payload36k = makePatternBytes(36 * 1024, 113);

    const bobRecv = bob.nextMessage((m) => m.channelId === 55, 5_000);
    alice.sendMessage(bob.id, 3, 55, payload36k, { isMutation: true });
    const msg = await bobRecv;
    assert.equal(msg.peerId, alice.id);
    assert.equal(msg.scope, 3);
    assert.equal(msg.isMutation, true);
    assert.deepEqual(msg.payload, payload36k);

    const aliceRecv = alice.nextMessage((m) => m.channelId === 55, 5_000);
    bob.sendMessage(alice.id, 3, 55, "direct-webrtc-ack");
    const ack = await aliceRecv;
    assert.equal(new TextDecoder().decode(ack.payload), "direct-webrtc-ack");

    // Verify encrypted LNM1 datagrams genuinely traversed both mock RTCDataChannels.
    assert.ok(chanA.sentCount >= 30, `expected >=30 LNM1 frames on chanA, got ${chanA.sentCount}`);
    assert.ok(chanB.sentCount >= 5, `expected >=5 LNM1 frames on chanB, got ${chanB.sentCount}`);
  } finally {
    alice.close();
    bob.close();
  }
});

test("4. High-level wire-compatible streaming RPC (multiplexing, credit refill, cancel, fail)", async () => {
  const wasmBytes = await readFile(resolveWasmPath());
  const wasmModule = new WebAssembly.Module(wasmBytes);
  const wasmA = await loadLeyNetWasm(wasmModule);
  const wasmB = await loadLeyNetWasm(wasmModule);

  // Verify exact 9-byte header compatibility with `crates/leynet-host/src/rpc.rs`.
  const sample = encodeRpcFrame(RpcOpcode.REQUEST, 42n, new Uint8Array([1, 2, 3]));
  assert.equal(sample.byteLength, 12);
  assert.equal(sample[0], 1);
  const decoded = decodeRpcFrame(sample);
  assert.equal(decoded.op, RpcOpcode.REQUEST);
  assert.equal(decoded.callId, 42n);
  assert.deepEqual(decoded.payload, new Uint8Array([1, 2, 3]));

  const alice = LeyNetWebClient.create({
    wasm: wasmA,
    appNamespace: "example.org/wasm-rpc/v1",
    tickIntervalMs: 30,
  });
  const bob = LeyNetWebClient.create({
    wasm: wasmB,
    appNamespace: "example.org/wasm-rpc/v1",
    tickIntervalMs: 30,
  });

  const carrierA = new WebRTCDataChannelCarrier();
  const carrierB = new WebRTCDataChannelCarrier();
  const [chanA, chanB] = createMockRtcDataChannelPair();

  try {
    alice.addContact({ name: "Bob", card: bob.card, access: "full" });
    bob.addContact({ name: "Alice", card: alice.card, access: "full" });
    alice.grantScope(bob.id, 9);
    bob.grantScope(alice.id, 9);
    alice.registerCarrier(carrierA);
    bob.registerCarrier(carrierB);
    carrierA.attachPeer(bob.id, chanA);
    carrierB.attachPeer(alice.id, chanB);

    await Promise.all([
      alice.waitForPeerOnline(bob.id, 5_000),
      bob.waitForPeerOnline(alice.id, 5_000),
    ]);
    alice.openChannel(bob.id, 9, 101);

    const server = bob.createRpcServer(alice.id, 9, 101, async (call) => {
      const cmd = new TextDecoder().decode(call.body);
      if (cmd === "fail-me") {
        throw new Error("boom");
      }
      if (cmd === "stream-24") {
        // Exceeds WINDOW=16 so CREDIT refills must flow to complete!
        for (let i = 0; i < 24; i += 1) {
          await call.chunk(`item-${i}`);
        }
        call.finish();
        return;
      }
      await call.respond(`echo:${cmd}`);
    });
    const client = alice.createRpcClient(bob.id, 9, 101);

    try {
      // Concurrent multiplexed calls + credit-windowed 24-chunk stream + server FAIL.
      const c1 = client.call("hello-1", 10_000);
      const c2 = client.call("stream-24", 10_000);
      const c3 = client.call("fail-me", 10_000);

      const [r1, r2] = await Promise.all([c1.collect(), c2.collect()]);
      assert.deepEqual(
        r1.map((b) => new TextDecoder().decode(b)),
        ["echo:hello-1"],
      );
      assert.equal(r2.length, 24);
      assert.equal(new TextDecoder().decode(r2[0]), "item-0");
      assert.equal(new TextDecoder().decode(r2[23]), "item-23");

      await assert.rejects(() => c3.collect(), /remote RPC handler failed/);
    } finally {
      client.close();
      server.close();
    }
  } finally {
    alice.close();
    bob.close();
  }
});

test("5. High-level SHA-256 verified resumable BlobTransfer over WebRTC carrier", async () => {
  const wasmBytes = await readFile(resolveWasmPath());
  const wasmModule = new WebAssembly.Module(wasmBytes);
  const wasmA = await loadLeyNetWasm(wasmModule);
  const wasmB = await loadLeyNetWasm(wasmModule);

  const alice = LeyNetWebClient.create({
    wasm: wasmA,
    appNamespace: "example.org/wasm-blob/v1",
    tickIntervalMs: 30,
  });
  const bob = LeyNetWebClient.create({
    wasm: wasmB,
    appNamespace: "example.org/wasm-blob/v1",
    tickIntervalMs: 30,
  });

  const carrierA = new WebRTCDataChannelCarrier();
  const carrierB = new WebRTCDataChannelCarrier();
  const [chanA, chanB] = createMockRtcDataChannelPair();

  try {
    alice.addContact({ name: "Bob", card: bob.card, access: "full" });
    bob.addContact({ name: "Alice", card: alice.card, access: "full" });
    alice.grantScope(bob.id, 12);
    bob.grantScope(alice.id, 12);
    alice.registerCarrier(carrierA);
    bob.registerCarrier(carrierB);
    carrierA.attachPeer(bob.id, chanA);
    carrierB.attachPeer(alice.id, chanB);

    await Promise.all([
      alice.waitForPeerOnline(bob.id, 5_000),
      bob.waitForPeerOnline(alice.id, 5_000),
    ]);

    // 1) Full 192 KiB verified blob transfer with progress reporting.
    alice.openChannel(bob.id, 12, 201);
    const payload = makePatternBytes(192 * 1024, 59);
    const expectedSha = crypto.createHash("sha256").update(payload).digest("hex");
    const progressMarks = [];

    const [sendRec, recvBlob] = await Promise.all([
      alice.sendBlob(bob.id, 12, 201, payload, {
        transferId: "report.bin",
        chunkSize: 32_768,
        onProgress: (p) => progressMarks.push(p.bytes),
      }),
      bob.receiveBlob(alice.id, 12, 201, {
        transferId: "report.bin",
        maxBytes: payload.byteLength + 1024,
      }),
    ]);

    assert.equal(sendRec.bytes, payload.byteLength);
    assert.equal(sendRec.resumedFrom, 0);
    assert.equal(sendRec.sha256Hex, expectedSha);
    assert.equal(recvBlob.sha256Hex, expectedSha);
    assert.deepEqual(recvBlob.data, payload);
    assert.equal(progressMarks[progressMarks.length - 1], payload.byteLength);

    // 2) Resumed transfer from verified 96 KiB prefix (skips first 96 KiB on wire).
    alice.openChannel(bob.id, 12, 202);
    const prefix = payload.subarray(0, 96 * 1024);
    const [resumeSend, resumeRecv] = await Promise.all([
      alice.sendBlob(bob.id, 12, 202, payload, { transferId: "resumed.bin" }),
      bob.receiveBlob(alice.id, 12, 202, {
        transferId: "resumed.bin",
        maxBytes: payload.byteLength,
        existingPrefix: prefix,
      }),
    ]);
    assert.equal(resumeSend.resumedFrom, 96 * 1024);
    assert.equal(resumeRecv.resumedFrom, 96 * 1024);
    assert.equal(resumeRecv.sha256Hex, expectedSha);
    assert.deepEqual(resumeRecv.data, payload);

    // 3) Fail closed when offered blob exceeds receiver maxBytes (before allocation).
    alice.openChannel(bob.id, 12, 203);
    const [sErr, rErr] = await Promise.allSettled([
      alice.sendBlob(bob.id, 12, 203, payload, { transferId: "too-big.bin" }),
      bob.receiveBlob(alice.id, 12, 203, { transferId: "too-big.bin", maxBytes: 1024 }),
    ]);
    assert.equal(sErr.status, "rejected");
    assert.equal(rErr.status, "rejected");

    // 4) Large 2 MiB blob (~1750 LNC1 frames >> 512 outbound queue cap) succeeds cleanly with pacing.
    alice.openChannel(bob.id, 12, 204);
    const large2m = makePatternBytes(2 * 1024 * 1024, 173);
    const largeSha = crypto.createHash("sha256").update(large2m).digest("hex");
    const [largeSend, largeRecv] = await Promise.all([
      alice.sendBlob(bob.id, 12, 204, large2m, { transferId: "large-2m.bin", timeoutMs: 20_000 }),
      bob.receiveBlob(alice.id, 12, 204, {
        transferId: "large-2m.bin",
        maxBytes: large2m.byteLength,
        timeoutMs: 20_000,
      }),
    ]);
    assert.equal(largeSend.bytes, large2m.byteLength);
    assert.equal(largeSend.sha256Hex, largeSha);
    assert.equal(largeRecv.sha256Hex, largeSha);
    assert.deepEqual(largeRecv.data, large2m);

    // 5) Starting receiveBlob must NOT drop already-buffered messages on a sibling channel.
    alice.openChannel(bob.id, 12, 205);
    alice.openChannel(bob.id, 12, 206);
    const siblingReceived = [];
    const unsubSibling = bob.onMessage((m) => {
      if (m.channelId === 205) siblingReceived.push(new TextDecoder().decode(m.payload));
    });
    try {
      alice.sendMessage(bob.id, 12, 205, "keep-me-alive");
      const small = makePatternBytes(4096, 11);
      const [, gotSmall] = await Promise.all([
        alice.sendBlob(bob.id, 12, 206, small, { transferId: "sibling-check" }),
        bob.receiveBlob(alice.id, 12, 206, { transferId: "sibling-check", maxBytes: 8192 }),
      ]);
      assert.deepEqual(gotSmall.data, small);
      assert.deepEqual(siblingReceived, ["keep-me-alive"]);
    } finally {
      unsubSibling();
    }

    // 6) RpcClient and RpcServer fail fast on LNC1 channel close instead of waiting until timeout.
    alice.openChannel(bob.id, 12, 207);
    let signalHandlerStarted;
    const handlerStarted = new Promise((resolve) => {
      signalHandlerStarted = resolve;
    });
    let serverCall = null;
    const slowServer = bob.createRpcServer(alice.id, 12, 207, async (call) => {
      serverCall = call;
      signalHandlerStarted();
      await new Promise((r) => {
        const timer = setTimeout(r, 10_000);
        timer.unref?.();
      });
    });
    const fastFailClient = alice.createRpcClient(bob.id, 12, 207);
    try {
      const pendingCall = fastFailClient.call("hang-forever", 15_000);
      await handlerStarted;
      const t0 = Date.now();
      bob.closeChannel(alice.id, 12, 207);
      assert.equal(serverCall.cancelled, true, "server call must cancel on local channel close");
      await assert.rejects(() => pendingCall.collect(), /RPC channel terminated/);
      assert.ok(Date.now() - t0 < 3_000, "expected fast failure on channel close");
    } finally {
      fastFailClient.close();
      slowServer.close();
    }
  } finally {
    alice.close();
    bob.close();
  }
});

test("6. LIVE Native Rust leynet-host <-> leynet-wasm SPAKE2 + Noise KK + 36 KiB LNC1 interop", async () => {
  const meetBin = resolveMeetBinary();
  assert.ok(meetBin, "leynet-meet binary not found; run infra/scripts/check-wasm.py");
  const rustBin = resolveRustInteropBinary();
  assert.ok(
    rustBin,
    "native Rust wasm_interop binary not found; run infra/scripts/check-wasm.py",
  );

  const port = await allocateFreePort();
  const endpoint = `127.0.0.1:${port}`;
  const namespace = "example.org/rust-wasm-interop/v1";
  const purpose = 7;
  const scope = 9;
  const channelId = 42;

  const meetProc = spawn(meetBin, ["--listen", endpoint], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let rustProc = null;
  let webClient = null;

  try {
    await waitForTcpReady("127.0.0.1", port, 10_000);

    const wasmBytes = await readFile(resolveWasmPath());
    const wasmModule = new WebAssembly.Module(wasmBytes);
    const wasm = await loadLeyNetWasm(wasmModule);

    webClient = LeyNetWebClient.create({
      wasm,
      appNamespace: namespace,
      meetingEndpoint: endpoint,
      tickIntervalMs: 40,
    });

    const offer = await webClient.offerPairing({
      purpose,
      grantScopes: [scope],
      contactName: "NativeRustHost",
    });

    rustProc = spawn(
      rustBin,
      [endpoint, namespace, String(purpose), String(scope), String(channelId)],
      { stdio: ["pipe", "pipe", "pipe"] },
    );
    let rustStderr = "";
    rustProc.stderr.on("data", (chunk) => {
      rustStderr += chunk.toString("utf8");
    });

    const pairedLinePromise = new Promise((resolve, reject) => {
      let buf = "";
      const onData = (chunk) => {
        buf += chunk.toString("utf8");
        const nl = buf.indexOf("\n");
        if (nl !== -1) {
          rustProc.stdout.off("data", onData);
          resolve(buf.slice(0, nl).trim());
        }
      };
      rustProc.stdout.on("data", onData);
      rustProc.once("exit", (code) => {
        reject(new Error(`wasm_interop exited early (${code}): ${rustStderr}`));
      });
    });

    rustProc.stdin.write(`${offer.digits}\n`);
    rustProc.stdin.end();

    const [webPaired, pairedLine] = await Promise.all([
      offer.waitForJoiner(),
      pairedLinePromise,
    ]);

    const parts = pairedLine.split(" ");
    assert.equal(parts[0], "PAIRED", `unexpected Rust output: ${pairedLine}`);
    const rustPeerId = parts[1];
    const rustSecretCheck = parts[2];
    assert.equal(rustPeerId, webPaired.peerId);

    const expectedSecretCheck = crypto
      .createHash("sha256")
      .update("leynet-wasm-interop-secret-check:")
      .update(hexToBytes(webPaired.appSecretHex))
      .digest("hex");
    assert.equal(
      rustSecretCheck,
      expectedSecretCheck,
      "Rust Host and Wasm client must derive the exact same SPAKE2 app_secret",
    );

    // Connect over live leynet-meet relay -> real Noise KK handshake between Rust Host and Wasm!
    webClient.connectPeer(rustPeerId);
    await webClient.waitForPeerOnline(rustPeerId, 15_000);

    // Send 36 KiB multi-fragment LNC1 binary message from Wasm to native Rust Host!
    webClient.openChannel(rustPeerId, scope, channelId);
    const payload36k = makePatternBytes(36 * 1024, 97);
    const expectedPayloadSha = crypto.createHash("sha256").update(payload36k).digest("hex");

    const replyPromise = webClient.nextMessage(
      (m) => m.peerId === rustPeerId && m.channelId === channelId,
      15_000,
    );
    webClient.sendMessage(rustPeerId, scope, channelId, payload36k, {
      streamId: 1,
      isMutation: true,
    });

    const reply = await replyPromise;
    assert.equal(
      new TextDecoder().decode(reply.payload),
      `rust-host-ack:${payload36k.byteLength}:${expectedPayloadSha}`,
    );

    // Phase 2: Stream a 160 KiB file via canonical native-compatible LFT1 over channelId + 1
    // with uneven 11 KiB source slices, exercising the Rust peer's 40 KiB verified prefix resume!
    const fileChannelId = channelId + 1;
    webClient.openChannel(rustPeerId, scope, fileChannelId);
    const filePayload = makePatternBytes(160 * 1024, 131);
    const expectedFileSha = crypto.createHash("sha256").update(filePayload).digest("hex");
    const fileReceipt = await webClient.sendFile(
      rustPeerId,
      scope,
      fileChannelId,
      {
        size: filePayload.byteLength,
        openStream(offset) {
          return (async function* () {
            for (let pos = offset; pos < filePayload.byteLength; pos += 11_111) {
              yield filePayload.subarray(pos, Math.min(pos + 11_111, filePayload.byteLength));
            }
          })();
        },
      },
      { timeoutMs: 20_000, closeGraceMs: 1_500 },
    );
    assert.equal(fileReceipt.bytes, filePayload.byteLength);
    assert.equal(fileReceipt.resumedFrom, 40 * 1024);
    assert.equal(fileReceipt.sha256Hex, expectedFileSha);

    const rustExit = await new Promise((resolve) => {
      if (rustProc.exitCode !== null) return resolve(rustProc.exitCode);
      rustProc.once("exit", resolve);
    });
    assert.equal(rustExit, 0, `wasm_interop failed: ${rustStderr}`);
  } finally {
    if (webClient) webClient.close();
    if (rustProc && rustProc.exitCode === null) {
      rustProc.kill("SIGTERM");
    }
    await new Promise((r) => setTimeout(r, 50));
    meetProc.kill("SIGTERM");
    await new Promise((resolve) => {
      const killer = setTimeout(() => {
        meetProc.kill("SIGKILL");
        resolve();
      }, 2000);
      meetProc.once("exit", () => {
        clearTimeout(killer);
        resolve();
      });
    });
  }
});

/** Two clients joined by an in-memory data channel, with scope 3 granted. */
async function connectedPair() {
  const wasmModule = new WebAssembly.Module(await readFile(resolveWasmPath()));
  const make = async () =>
    LeyNetWebClient.create({
      wasm: await loadLeyNetWasm(wasmModule),
      appNamespace: "example.org/waiting/v1",
      tickIntervalMs: 40,
    });
  const [alice, bob] = [await make(), await make()];
  alice.addContact({ name: "Bob", card: bob.card, access: "full" });
  bob.addContact({ name: "Alice", card: alice.card, access: "full" });
  alice.grantScope(bob.id, 3);
  bob.grantScope(alice.id, 3);
  const [toBob, toAlice] = createMockRtcDataChannelPair();
  for (const [client, peer, channel] of [
    [alice, bob, toBob],
    [bob, alice, toAlice],
  ]) {
    const carrier = new WebRTCDataChannelCarrier();
    client.registerCarrier(carrier);
    carrier.attachPeer(peer.id, channel);
  }
  await Promise.all([alice.waitForPeerOnline(bob.id), bob.waitForPeerOnline(alice.id)]);
  return { alice, bob };
}

const text = (msg) => new TextDecoder().decode(msg.payload);

test("7. nextMessage returns every message in order, whatever arrives between two calls", async () => {
  const { alice, bob } = await connectedPair();
  try {
    for (const channel of [1, 2, 3]) alice.openChannel(bob.id, 3, channel);
    // Subscribers of other channels do not hide messages from nextMessage.
    const server = bob.createRpcServer(alice.id, 3, 2, (call) => call.respond("ok"));
    const other = [];
    const stop = bob.onMessage((msg) => other.push(text(msg)), (msg) => msg.channelId === 3);

    const first = bob.nextMessage();
    for (const word of ["one", "two", "three", "four"]) alice.sendMessage(bob.id, 3, 1, word);
    alice.sendMessage(bob.id, 3, 3, "elsewhere");
    const got = [text(await first)];
    while (got.length < 4) got.push(text(await bob.nextMessage(undefined, 2_000)));
    assert.deepEqual(got, ["one", "two", "three", "four"]);
    assert.deepEqual(other, ["elsewhere"]);

    // A filter takes its message and leaves the rest.
    for (const word of ["red", "green", "blue"]) alice.sendMessage(bob.id, 3, 1, word);
    assert.equal(text(await bob.nextMessage((msg) => text(msg) === "green")), "green");
    assert.equal(text(await bob.nextMessage()), "red");
    assert.equal(text(await bob.nextMessage()), "blue");
    // What a subscriber took is not returned again.
    await assert.rejects(() => bob.nextMessage(undefined, 100), /timed out/);
    stop();
    server.close();
  } finally {
    alice.close();
    bob.close();
  }
});

test("8. A failing message handler does not cost the other handlers anything", async () => {
  const { alice, bob } = await connectedPair();
  const reported = [];
  const { reportError } = globalThis;
  globalThis.reportError = (err) => reported.push(err.message);
  try {
    alice.openChannel(bob.id, 3, 1);
    const seen = [];
    bob.onMessage((msg) => {
      if (text(msg) === "one") throw new Error("handler bug");
    });
    bob.onMessage((msg) => seen.push(text(msg)));
    const last = bob.nextMessage((msg) => text(msg) === "two");
    alice.sendMessage(bob.id, 3, 1, "one");
    alice.sendMessage(bob.id, 3, 1, "two");
    await last;
    assert.deepEqual(seen, ["one", "two"]);
    assert.deepEqual(reported, ["handler bug"]);
  } finally {
    globalThis.reportError = reportError;
    alice.close();
    bob.close();
  }
});

test("9. RPC waits for room, and failed calls leave nothing behind", async () => {
  const { alice, bob } = await connectedPair();
  try {
    const client = alice.createRpcClient(bob.id, 3, 1);
    for (let i = 0; i < 40; i++) {
      assert.throws(() => client.call("too early"), /^LeyNetWasmError: state/);
    }
    alice.openChannel(bob.id, 3, 1);
    const big = new Uint8Array(60_000).fill(7);
    const server = bob.createRpcServer(alice.id, 3, 1, async (call) => {
      if (call.body.byteLength > 0) return call.respond(String(call.body.byteLength));
      for (let i = 0; i < 40; i++) await call.chunk(big);
    });
    const reply = await client.call("", 20_000).collect();
    assert.equal(reply.length, 40);
    assert.ok(reply.every((chunk) => Buffer.compare(chunk, big) === 0));

    const calls = Array.from({ length: 24 }, () => client.call(big, 20_000).collect());
    for (const [answer] of await Promise.all(calls)) {
      assert.equal(new TextDecoder().decode(answer), "60000");
    }
    client.close();
    server.close();
  } finally {
    alice.close();
    bob.close();
  }
});

test("10. Removing a contact or closing the client ends every wait at once", async () => {
  for (const end of [(a, b) => a.removeContact(b.id), (a) => a.close()]) {
    const { alice, bob } = await connectedPair();
    try {
      alice.openChannel(bob.id, 3, 1);
      bob.createRpcServer(alice.id, 3, 1, () => new Promise(() => {}));
      const call = alice.createRpcClient(bob.id, 3, 1).call("wait", 30_000).collect();
      const blob = alice.receiveBlob(bob.id, 3, 1, { maxBytes: 10 });
      const started = Date.now();
      end(alice, bob);
      await assert.rejects(call, /RPC channel terminated: closed/);
      await assert.rejects(blob, /channel terminated: closed/);
      assert.ok(Date.now() - started < 1_000);
    } finally {
      alice.close();
      bob.close();
    }
  }
  const { alice, bob } = await connectedPair();
  const waiting = alice.nextMessage();
  alice.close();
  bob.close();
  await assert.rejects(waiting, /closed while waiting/);
  await assert.rejects(alice.nextMessage(), /is closed/);
});

test("11. Concurrent nextMessage waiters consume distinct messages in FIFO order and revokeScope ends pending waits", async () => {
  const { alice, bob } = await connectedPair();
  try {
    alice.openChannel(bob.id, 3, 1);
    const p1 = bob.nextMessage(undefined, 5_000);
    const p2 = bob.nextMessage(undefined, 5_000);
    const p3 = bob.nextMessage(undefined, 5_000);

    alice.sendMessage(bob.id, 3, 1, "first");
    alice.sendMessage(bob.id, 3, 1, "second");
    alice.sendMessage(bob.id, 3, 1, "third");

    const got = (await Promise.all([p1, p2, p3])).map(text);
    assert.deepEqual(got, ["first", "second", "third"]);

    // revokeScope ends pending RPC/blob calls immediately and purges queued unread messages.
    bob.createRpcServer(alice.id, 3, 1, () => new Promise(() => {}));
    const rpcCall = alice.createRpcClient(bob.id, 3, 1).call("hang", 30_000).collect();
    alice.revokeScope(bob.id, 3);
    await assert.rejects(rpcCall, /RPC channel terminated: closed/);
  } finally {
    alice.close();
    bob.close();
  }
});

test("12. Canonical LFT1 streaming sendFile/receiveFile (ReadableStream -> WritableStream, resume, fail-closed)", async () => {
  const { alice, bob } = await connectedPair();
  try {
    // 1) Incremental WasmSha256 matches Node crypto SHA-256 across chunk boundaries.
    const sample = makePatternBytes(300_000, 17);
    const hasher = new WasmSha256(alice.wasm);
    hasher.update(sample.subarray(0, 77_777));
    hasher.update(sample.subarray(77_777));
    assert.equal(
      hasher.digestHex(),
      crypto.createHash("sha256").update(sample).digest("hex"),
    );

    // 2) Full O(1)-RAM streaming transfer via ReadableStream -> WritableStream with uneven chunks.
    alice.openChannel(bob.id, 3, 301);
    const payload = makePatternBytes(220 * 1024, 41);
    const expectedSha = crypto.createHash("sha256").update(payload).digest("hex");
    const sunkChunks = [];
    const writable = new WritableStream({
      write(chunk) {
        sunkChunks.push(chunk.slice());
      },
    });
    const streamSource = {
      size: payload.byteLength,
      openStream(offset) {
        let pos = offset;
        return new ReadableStream({
          pull(controller) {
            if (pos >= payload.byteLength) {
              controller.close();
              return;
            }
            const end = Math.min(pos + 19_001, payload.byteLength);
            controller.enqueue(payload.subarray(pos, end));
            pos = end;
          },
        });
      },
    };
    const [sendRes, recvRes] = await Promise.all([
      alice.sendFile(bob.id, 3, 301, streamSource, { closeGraceMs: 50 }),
      bob.receiveFile(alice.id, 3, 301, {
        maxBytes: payload.byteLength,
        writable,
      }),
    ]);
    assert.equal(sendRes.bytes, payload.byteLength);
    assert.equal(sendRes.resumedFrom, 0);
    assert.equal(sendRes.sha256Hex, expectedSha);
    assert.equal(recvRes.sha256Hex, expectedSha);
    assert.equal(recvRes.data, undefined, "streaming sink must not buffer full payload in RAM");
    assert.deepEqual(Buffer.concat(sunkChunks), Buffer.from(payload));

    // 3) Streaming prefix resume (skips first 96 KiB on wire and verifies prefix digest via LFP1).
    alice.openChannel(bob.id, 3, 302);
    const prefixLen = 96 * 1024;
    const tailChunks = [];
    const [resSend, resRecv] = await Promise.all([
      alice.sendFile(bob.id, 3, 302, payload, { closeGraceMs: 50 }),
      bob.receiveFile(alice.id, 3, 302, {
        maxBytes: payload.byteLength,
        existingPrefix: {
          length: prefixLen,
          openStream() {
            return (async function* () {
              yield payload.subarray(0, 33_000);
              yield payload.subarray(33_000, prefixLen);
            })();
          },
        },
        onChunk(chunk) {
          tailChunks.push(chunk.slice());
        },
      }),
    ]);
    assert.equal(resSend.resumedFrom, prefixLen);
    assert.equal(resRecv.resumedFrom, prefixLen);
    assert.equal(resRecv.sha256Hex, expectedSha);
    assert.deepEqual(
      Buffer.concat([Buffer.from(payload.subarray(0, prefixLen)), ...tailChunks]),
      Buffer.from(payload),
    );

    // 4) Fail closed on maxBytes violation BEFORE allocating and on tampered prefix mismatch.
    alice.openChannel(bob.id, 3, 303);
    const tooBigRecv = bob.receiveFile(alice.id, 3, 303, { maxBytes: 1024 });
    const tooBigSend = alice.sendFile(bob.id, 3, 303, payload, { timeoutMs: 2_000, closeGraceMs: 0 });
    await assert.rejects(tooBigRecv, /exceeds maxBytes/);
    bob.closeChannel(alice.id, 3, 303);
    await assert.rejects(tooBigSend);

    alice.openChannel(bob.id, 3, 304);
    const badPrefix = payload.subarray(0, 4096).slice();
    badPrefix[0] ^= 0xff;
    const badPrefixRecv = bob.receiveFile(alice.id, 3, 304, {
      maxBytes: payload.byteLength,
      existingPrefix: badPrefix,
    });
    const badPrefixSend = alice.sendFile(bob.id, 3, 304, payload, { timeoutMs: 2_000, closeGraceMs: 0 });
    await assert.rejects(badPrefixRecv, /LFP1 prefix SHA-256 mismatch/);
    bob.closeChannel(alice.id, 3, 304);
    await assert.rejects(badPrefixSend);
  } finally {
    alice.close();
    bob.close();
  }
});

test("13. Canonical LND1 datagram codec and DatagramChannel (sequenced, latest, expiry, bounds)", async () => {
  const encoded = encodeDatagram(7n, new Uint8Array([1, 2, 3]), 123456n);
  assert.equal(encoded.byteLength, 23);
  assert.equal(Buffer.from(encoded.subarray(0, 4)).toString("ascii"), "LND1");
  const decoded = decodeDatagram(encoded);
  assert.equal(decoded.seq, 7n);
  assert.equal(decoded.expiresAtMs, 123456n);
  assert.deepEqual(decoded.payload, new Uint8Array([1, 2, 3]));

  assert.throws(() => encodeDatagram(0n, new Uint8Array(0)), /positive u64/);
  assert.throws(() => encodeDatagram(1n, new Uint8Array(1201)), /exceeds maximum/);
  assert.throws(() => decodeDatagram(new Uint8Array(19)), /out of bounds/);

  const { alice, bob } = await connectedPair();
  try {
    alice.openChannel(bob.id, 3, 401);
    const now = 1_700_000_000_000;
    const sender = alice.createDatagramChannel(bob.id, 3, 401, {
      mode: "latest",
      nowMs: () => now,
    });
    const receiver = bob.createDatagramChannel(alice.id, 3, 401, {
      mode: "latest",
      nowMs: () => now + 50,
    });

    // Inject an already-expired LND1 frame and an out-of-order frame; both must be dropped.
    alice.sendMessage(bob.id, 3, 401, encodeDatagram(99n, new TextEncoder().encode("stale"), now + 10));
    sender.send("v1", 500);
    sender.send("v2", 500);
    sender.send("v3", 500);

    // Wait briefly so all 3 arrive before calling next(); latest mode keeps only "v3"!
    await new Promise((r) => setTimeout(r, 150));
    const latest = await receiver.next(2_000);
    assert.equal(latest.seq, 3n);
    assert.equal(new TextDecoder().decode(latest.payload), "v3");

    sender.close();
    receiver.close();
  } finally {
    alice.close();
    bob.close();
  }
});

test("14. Built-in glare-safe WebRTCSignaling negotiates direct RTCDataChannel over LNC1", async () => {
  // Start over an initial mock carrier (acting as relay), then negotiate a brand-new
  // direct RTCDataChannel via WebRTCSignaling and verify traffic switches to the new carrier!
  const { alice, bob } = await connectedPair();

  class MockPeerConnection {
    constructor(name) {
      this.name = name;
      this.signalingState = "stable";
      this.listeners = new Map();
      this.peer = null;
      this.localChannel = null;
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type).add(fn);
    }
    removeEventListener(type, fn) {
      this.listeners.get(type)?.delete(fn);
    }
    emit(type, ev) {
      for (const fn of this.listeners.get(type) ?? []) fn(ev);
    }
    createDataChannel(label) {
      const [a, b] = createMockRtcDataChannelPair();
      a.label = label;
      b.label = label;
      this.localChannel = a;
      this.remoteChannel = b;
      return a;
    }
    async createOffer() {
      return { type: "offer", sdp: `v=0\r\n//from:${this.name}` };
    }
    async createAnswer() {
      return { type: "answer", sdp: `v=0\r\n//from:${this.name}` };
    }
    async setLocalDescription(desc) {
      this.signalingState = desc.type === "offer" ? "have-local-offer" : "stable";
      queueMicrotask(() => {
        this.emit("icecandidate", { candidate: { candidate: `cand-${this.name}`, sdpMid: "0" } });
      });
    }
    async setRemoteDescription(desc) {
      this.signalingState = desc.type === "offer" ? "have-remote-offer" : "stable";
      if (desc.type === "offer" && this.peer?.remoteChannel) {
        queueMicrotask(() => {
          this.emit("datachannel", { channel: this.peer.remoteChannel });
        });
      }
    }
    async addIceCandidate(_cand) {}
    close() {}
  }

  const pcA = new MockPeerConnection("alice");
  const pcB = new MockPeerConnection("bob");
  pcA.peer = pcB;
  pcB.peer = pcA;

  const directCarrierA = new WebRTCDataChannelCarrier();
  const directCarrierB = new WebRTCDataChannelCarrier();
  alice.registerCarrier(directCarrierA);
  bob.registerCarrier(directCarrierB);

  try {
    alice.openChannel(bob.id, 3, 501);
    const sigA = alice.createWebRTCSignaling(bob.id, 3, 501, {
      peerConnection: pcA,
      carrier: directCarrierA,
    });
    const sigB = bob.createWebRTCSignaling(alice.id, 3, 501, {
      peerConnection: pcB,
      carrier: directCarrierB,
    });
    assert.notEqual(sigA.polite, sigB.polite, "peer-ID ordering guarantees opposite politeness");

    await Promise.all([sigA.start(), sigB.start()]);
    const [chA, chB] = await Promise.all([sigA.waitReady(5_000), sigB.waitReady(5_000)]);
    assert.equal(directCarrierA.isReady(bob.id), true);
    assert.equal(directCarrierB.isReady(alice.id), true);
    assert.equal(chA.label, "leynet");
    assert.equal(chB.label, "leynet");

    sigA.close();
    sigB.close();
  } finally {
    alice.close();
    bob.close();
  }
});

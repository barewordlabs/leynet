import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DatagramChannel,
  LeyNetWebClient,
  WebRTCDataChannelCarrier,
  WebRTCSignaling,
  generateIdentity,
  loadLeyNetWasm,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CRATE_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(CRATE_ROOT, "..", "..");

function resolveWasmPath() {
  const candidates = [
    process.env.LEYNET_WASM_PATH,
    path.join(REPO_ROOT, "target", "wasm32-unknown-unknown", "release", "leynet_wasm.wasm"),
    path.join(REPO_ROOT, "target", "wasm32-unknown-unknown", "debug", "leynet_wasm.wasm"),
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  throw new Error("leynet_wasm.wasm not found; run infra/scripts/check-wasm.py first");
}

function makePattern(size, seed) {
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    out[i] = ((i * 41 + seed * 19) ^ (i >> 8)) & 0xff;
  }
  return out;
}

class MockDataChannel {
  constructor() {
    this.readyState = "open";
    this.binaryType = "arraybuffer";
    this.bufferedAmount = 0;
    this.peer = null;
    this.listeners = new Map();
    this.onopen = null;
    this.onmessage = null;
    this.onclose = null;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) {
    this.listeners.get(type)?.delete(fn);
  }
  emit(type, ev) {
    if (type === "message" && this.onmessage) this.onmessage(ev);
    if (type === "close" && this.onclose) this.onclose(ev);
    for (const fn of this.listeners.get(type) ?? []) fn(ev);
  }
  send(data) {
    if (this.readyState !== "open" || !this.peer || this.peer.readyState !== "open") return;
    const copy = new Uint8Array(data).slice().buffer;
    setImmediate(() => {
      if (this.peer?.readyState === "open") {
        this.peer.emit("message", { data: copy });
      }
    });
  }
  close() {
    if (this.readyState === "closed") return;
    this.readyState = "closed";
    this.emit("close", {});
  }
}

function connectPair(clientA, clientB) {
  const dcA = new MockDataChannel();
  const dcB = new MockDataChannel();
  dcA.peer = dcB;
  dcB.peer = dcA;
  const carA = new WebRTCDataChannelCarrier();
  const carB = new WebRTCDataChannelCarrier();
  const unsubA = clientA.registerCarrier(carA);
  const unsubB = clientB.registerCarrier(carB);
  carA.attachPeer(clientB.id, dcA);
  carB.attachPeer(clientA.id, dcB);
  return () => {
    unsubA();
    unsubB();
    dcA.close();
    dcB.close();
  };
}

const wasmBytes = fs.readFileSync(resolveWasmPath());

test("1. Multi-peer live roster churn + hostile datagram injection never disrupts honest channels", async () => {
  const wasm = await loadLeyNetWasm(wasmBytes);
  const ns = "example.org/wasm-adv/multi-peer/v1";
  const idA = generateIdentity(wasm);
  const idB = generateIdentity(wasm);
  const idC = generateIdentity(wasm);
  const idD = generateIdentity(wasm);

  const alice = LeyNetWebClient.create({
    wasm,
    secretHex: idA.secret_hex,
    appNamespace: ns,
    contacts: [{ name: "Bob", card: idB.card, access: "full" }],
    tickIntervalMs: 25,
  });
  const bob = LeyNetWebClient.create({
    wasm,
    secretHex: idB.secret_hex,
    appNamespace: ns,
    contacts: [{ name: "Alice", card: idA.card, access: "full" }],
    tickIntervalMs: 25,
  });

  try {
    connectPair(alice, bob);
    alice.grantScope(bob.id, 15);
    bob.grantScope(alice.id, 15);
    await Promise.all([
      alice.waitForPeerOnline(bob.id, 5_000),
      bob.waitForPeerOnline(alice.id, 5_000),
    ]);

    const revBefore = alice.status().peers.find((p) => p.id === bob.id).path_revision;
    alice.openChannel(bob.id, 15, 300);
    alice.openChannel(bob.id, 15, 301);

    // Start a 1 MiB blob transfer on channel 300 while simultaneously:
    //  a) churning unrelated peers C & D (add, rename, access change, remove, re-add),
    //  b) injecting 300 malformed/random/truncated datagrams directly into both meshes,
    //  c) streaming 12 messages across sibling channel 301.
    const blob = makePattern(1024 * 1024, 9);
    const expectedSha = crypto.createHash("sha256").update(blob).digest("hex");
    const siblingGot = [];
    const unsubSib = bob.onMessage((m) => {
      if (m.channelId === 301) siblingGot.push(new TextDecoder().decode(m.payload));
    });

    const blobPromise = Promise.all([
      alice.sendBlob(bob.id, 15, 300, blob, { transferId: "under-attack", timeoutMs: 20_000 }),
      bob.receiveBlob(alice.id, 15, 300, {
        transferId: "under-attack",
        maxBytes: blob.byteLength,
        timeoutMs: 20_000,
      }),
    ]);

    for (let i = 0; i < 12; i++) {
      alice.addContact({ name: `Carol-${i}`, card: idC.card, access: i % 2 === 0 ? "services" : "full" });
      alice.addContact({ name: `Dave-${i}`, card: idD.card, access: "packets" });
      alice.sendMessage(bob.id, 15, 301, `sib-${i}`);
      for (let j = 0; j < 25; j++) {
        const junk = crypto.randomBytes((i * 17 + j * 31) % 1700);
        try {
          alice.mesh.ingestDatagram(junk, bob.id);
        } catch {
          // Expected fail-closed rejection on malformed datagram.
        }
        try {
          bob.mesh.ingestDatagram(junk, alice.id);
        } catch {
          // Expected fail-closed rejection.
        }
      }
      if (i % 3 === 2) {
        alice.removeContact(idC.id);
        alice.removeContact(idD.id);
      }
      await new Promise((r) => setTimeout(r, 5));
    }

    const [sendReceipt, recvResult] = await blobPromise;
    assert.equal(sendReceipt.sha256Hex, expectedSha);
    assert.equal(recvResult.sha256Hex, expectedSha);
    assert.deepEqual(recvResult.data, blob);

    // Wait briefly for all 12 sibling messages to arrive cleanly in exact order.
    const deadline = Date.now() + 5_000;
    while (siblingGot.length < 12 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 15));
    }
    unsubSib();
    assert.deepEqual(
      siblingGot,
      Array.from({ length: 12 }, (_, i) => `sib-${i}`),
    );

    // Bob's path_revision must NEVER have regressed or reset from unrelated churn.
    const revAfter = alice.status().peers.find((p) => p.id === bob.id).path_revision;
    assert.equal(revAfter, revBefore);

    // Public-only export must never leak secret_hex; full export roundtrips cleanly.
    const pubJson = alice.mesh.exportState(false);
    assert.ok(!pubJson.includes("secret_hex"));
    const fullJson = alice.mesh.exportState(true);
    assert.ok(fullJson.includes("secret_hex"));
  } finally {
    alice.close();
    bob.close();
  }
});

test("2. Concurrent multi-channel RPC multiplexing + channel/contact/client teardown & error cleanup", async () => {
  const wasm = await loadLeyNetWasm(wasmBytes);
  const ns = "example.org/wasm-adv/rpc/v1";
  const idA = generateIdentity(wasm);
  const idB = generateIdentity(wasm);

  const alice = LeyNetWebClient.create({
    wasm,
    secretHex: idA.secret_hex,
    appNamespace: ns,
    contacts: [{ name: "Bob", card: idB.card, access: "full" }],
    tickIntervalMs: 25,
  });
  const bob = LeyNetWebClient.create({
    wasm,
    secretHex: idB.secret_hex,
    appNamespace: ns,
    contacts: [{ name: "Alice", card: idA.card, access: "full" }],
    tickIntervalMs: 25,
  });

  try {
    connectPair(alice, bob);
    alice.grantScope(bob.id, 21);
    bob.grantScope(alice.id, 21);
    await Promise.all([
      alice.waitForPeerOnline(bob.id, 5_000),
      bob.waitForPeerOnline(alice.id, 5_000),
    ]);

    // 1) 12 concurrent multi-chunk streaming RPC calls over one channel.
    alice.openChannel(bob.id, 21, 401);
    const server = bob.createRpcServer(alice.id, 21, 401, async (call) => {
      const idx = call.body[0];
      const chunk = makePattern(8192, idx);
      for (let seq = 0; seq < 12; seq++) {
        const frame = new Uint8Array(1 + chunk.length);
        frame[0] = seq;
        frame.set(chunk, 1);
        await call.chunk(frame);
      }
      call.finish();
    });
    const client = alice.createRpcClient(bob.id, 21, 401);
    try {
      await Promise.all(
        Array.from({ length: 12 }, async (_, idx) => {
          const chunks = await client.call(new Uint8Array([idx]), 15_000).collect();
          assert.equal(chunks.length, 12);
          const expected = makePattern(8192, idx);
          for (let seq = 0; seq < 12; seq++) {
            assert.equal(chunks[seq][0], seq);
            assert.deepEqual(chunks[seq].subarray(1), expected);
          }
        }),
      );
    } finally {
      client.close();
      server.close();
    }

    // 2) Concurrent bidirectional blob transfers on two sibling channels simultaneously.
    alice.openChannel(bob.id, 21, 402);
    bob.openChannel(alice.id, 21, 403);
    const blobAB = makePattern(512 * 1024, 31);
    const blobBA = makePattern(512 * 1024, 67);
    const shaAB = crypto.createHash("sha256").update(blobAB).digest("hex");
    const shaBA = crypto.createHash("sha256").update(blobBA).digest("hex");

    const [sAB, rAB, sBA, rBA] = await Promise.all([
      alice.sendBlob(bob.id, 21, 402, blobAB, { transferId: "ab", timeoutMs: 20_000 }),
      bob.receiveBlob(alice.id, 21, 402, { transferId: "ab", maxBytes: blobAB.byteLength, timeoutMs: 20_000 }),
      bob.sendBlob(alice.id, 21, 403, blobBA, { transferId: "ba", timeoutMs: 20_000 }),
      alice.receiveBlob(bob.id, 21, 403, { transferId: "ba", maxBytes: blobBA.byteLength, timeoutMs: 20_000 }),
    ]);
    assert.equal(sAB.sha256Hex, shaAB);
    assert.equal(rAB.sha256Hex, shaAB);
    assert.equal(sBA.sha256Hex, shaBA);
    assert.equal(rBA.sha256Hex, shaBA);
  } finally {
    alice.close();
    bob.close();
  }
});

test("3. WebRTCSignaling serializes early ICE + close without waitReady + DatagramChannel ttlMs", async () => {
  const wasm = await loadLeyNetWasm(wasmBytes);
  const ns = "example.org/wasm-adv/webrtc-dgram/v1";
  const idA = generateIdentity(wasm);
  const idB = generateIdentity(wasm);
  // Ensure `polite` is strictly `bob` (id > peerId) so `alice` is the offerer.
  const [offerId, answerId] = idA.id < idB.id ? [idA, idB] : [idB, idA];

  const alice = LeyNetWebClient.create({
    wasm,
    secretHex: offerId.secret_hex,
    appNamespace: ns,
    contacts: [{ name: "Bob", card: answerId.card, access: "full" }],
    tickIntervalMs: 25,
  });
  const bob = LeyNetWebClient.create({
    wasm,
    secretHex: answerId.secret_hex,
    appNamespace: ns,
    contacts: [{ name: "Alice", card: offerId.card, access: "full" }],
    tickIntervalMs: 25,
  });

  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);

  try {
    connectPair(alice, bob);
    alice.grantScope(bob.id, 30);
    bob.grantScope(alice.id, 30);
    await Promise.all([
      alice.waitForPeerOnline(bob.id, 5_000),
      bob.waitForPeerOnline(alice.id, 5_000),
    ]);

    // 1) DatagramChannel rejects non-finite or negative ttlMs cleanly.
    alice.openChannel(bob.id, 30, 501);
    const dgram = new DatagramChannel(alice, bob.id, 30, 501);
    try {
      for (const badTtl of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -1]) {
        assert.throws(() => dgram.send("hello", badTtl), /finite non-negative/);
      }
    } finally {
      dgram.close();
    }

    // 2) WebRTCSignaling.close() before waitReady() must NOT emit unhandledRejection.
    alice.openChannel(bob.id, 30, 502);
    const noopPc = {
      signalingState: "stable",
      createDataChannel: () => new MockDataChannel(),
      createOffer: async () => ({ type: "offer", sdp: "v=0" }),
      createAnswer: async () => ({ type: "answer", sdp: "v=0" }),
      setLocalDescription: async () => {},
      setRemoteDescription: async () => {},
      addIceCandidate: async () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      close: () => {},
    };
    const closedEarly = new WebRTCSignaling(alice, bob.id, 30, 502, {
      peerConnection: noopPc,
      carrier: new WebRTCDataChannelCarrier(),
    });
    closedEarly.close();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(unhandled.length, 0, `unexpected unhandledRejection: ${unhandled[0]}`);

    // 3) Strict browser-like RTCPeerConnection that throws InvalidStateError if
    //    addIceCandidate runs before setRemoteDescription finishes.
    let remoteSetOnBob = false;
    let bobIceAdded = 0;
    const remoteTypes = [];
    const bobCarrier = new WebRTCDataChannelCarrier();
    const bobListeners = new Map();
    const bobDc = new MockDataChannel();
    const strictBobPc = {
      signalingState: "stable",
      createDataChannel: () => bobDc,
      createOffer: async () => ({ type: "offer", sdp: "v=0-bob" }),
      createAnswer: async () => ({ type: "answer", sdp: "v=0-answer" }),
      setLocalDescription: async () => {
        // Emit datachannel once answer is set locally.
        for (const fn of bobListeners.get("datachannel") ?? []) {
          fn({ channel: bobDc });
        }
      },
      setRemoteDescription: async (description) => {
        remoteTypes.push(description.type);
        // Deliberately slow async transition so simultaneous ICE arrives mid-flight.
        await new Promise((r) => setTimeout(r, 40));
        remoteSetOnBob = true;
      },
      addIceCandidate: async () => {
        if (!remoteSetOnBob) {
          throw new Error("InvalidStateError: remote description not set");
        }
        bobIceAdded += 1;
      },
      addEventListener: (type, fn) => {
        const set = bobListeners.get(type) ?? new Set();
        set.add(fn);
        bobListeners.set(type, set);
      },
      removeEventListener: (type, fn) => bobListeners.get(type)?.delete(fn),
      close: () => {},
    };

    alice.openChannel(bob.id, 30, 503);
    const bobSig = new WebRTCSignaling(bob, alice.id, 30, 503, {
      peerConnection: strictBobPc,
      carrier: bobCarrier,
    });
    try {
      // Descriptions that this protocol never sends must not reach the connection.
      const types = ["rollback", "pranswer", "bogus", "", 1, null, ["offer"]];
      const refused = types.map((type) => ({ type, sdp: "v=0" }));
      for (const description of [...refused, { sdp: "v=0" }, "offer", 7, null, []]) {
        const signal = JSON.stringify({ type: "sdp", description });
        alice.sendMessage(bob.id, 30, 503, signal, { streamId: 1 });
      }
      // Send an early ICE candidate BEFORE the offer, then offer + second ICE in the same tick.
      alice.sendMessage(
        bob.id,
        30,
        503,
        JSON.stringify({ type: "ice", candidate: { candidate: "cand-early" } }),
        { streamId: 1 },
      );
      alice.sendMessage(
        bob.id,
        30,
        503,
        JSON.stringify({ type: "sdp", description: { type: "offer", sdp: "v=0-offer" } }),
        { streamId: 1 },
      );
      alice.sendMessage(
        bob.id,
        30,
        503,
        JSON.stringify({ type: "ice", candidate: { candidate: "cand-burst" } }),
        { streamId: 1 },
      );
      const ready = await bobSig.waitReady(5_000);
      assert.equal(ready, bobDc);
      // Give the queued ICE drain microtask a turn to finish.
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(remoteSetOnBob, true);
      assert.equal(bobIceAdded, 2);
      assert.deepEqual(remoteTypes, ["offer"]);
      assert.equal(unhandled.length, 0);
    } finally {
      bobSig.close();
    }
  } finally {
    process.off("unhandledRejection", onUnhandled);
    alice.close();
    bob.close();
  }
});

test("4. A slow file sink makes the sender wait instead of filling the memory", async () => {
  const wasm = await loadLeyNetWasm(wasmBytes);
  const idA = generateIdentity(wasm);
  const idB = generateIdentity(wasm);
  const client = (me, peer) =>
    LeyNetWebClient.create({
      wasm,
      secretHex: me.secret_hex,
      appNamespace: "example.org/wasm-adv/slow-sink/v1",
      contacts: [{ name: "Peer", card: peer.card, access: "full" }],
      tickIntervalMs: 25,
    });
  const alice = client(idA, idB);
  const bob = client(idB, idA);
  try {
    connectPair(alice, bob);
    alice.grantScope(bob.id, 30);
    bob.grantScope(alice.id, 30);
    await Promise.all([
      alice.waitForPeerOnline(bob.id, 5_000),
      bob.waitForPeerOnline(alice.id, 5_000),
    ]);
    alice.openChannel(bob.id, 30, 701);

    const file = makePattern(12 * 1024 * 1024, 5);
    let arrived = 0;
    let used = 0;
    let most = 0;
    bob.onMessage(
      (msg) => {
        arrived += msg.payload.byteLength;
        most = Math.max(most, arrived - used);
      },
      (msg) => msg.channelId === 701,
    );
    const hash = crypto.createHash("sha256");
    const received = bob.receiveFile(alice.id, 30, 701, {
      maxBytes: file.byteLength,
      onChunk: async (chunk) => {
        await new Promise((r) => setTimeout(r, 12));
        used += chunk.byteLength;
        hash.update(chunk);
      },
    });
    const [sent, got] = await Promise.all([alice.sendFile(bob.id, 30, 701, file), received]);
    assert.equal(got.bytes, file.byteLength);
    assert.equal(hash.digest("hex"), sent.sha256Hex);
    assert.ok(most < 3.5 * 1024 * 1024, `${most} bytes waited in memory`);

    // The channel works as before for whatever comes next.
    const next = bob.nextMessage((msg) => msg.channelId === 701, 5_000);
    alice.sendMessage(bob.id, 30, 701, "done");
    assert.equal(new TextDecoder().decode((await next).payload), "done");
  } finally {
    alice.close();
    bob.close();
  }
});

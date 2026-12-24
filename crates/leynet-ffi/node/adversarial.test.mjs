import assert from "node:assert/strict";
import {
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  randomBytes,
} from "node:crypto";
import { performance } from "node:perf_hooks";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";

const moduleSpecifier = process.env.LEYNET_NODE_MODULE
  ? pathToFileURL(process.env.LEYNET_NODE_MODULE).href
  : new URL("./dist/index.js", import.meta.url).href;

const {
  Access,
  Delivery,
  LeyNetError,
  Network,
  Status,
  _activeCallbackCount,
} = await import(moduleSpecifier);

const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

function makeKeyStore(faults = {}) {
  const slots = new Map();
  const getSlot = (salt) => {
    const key = salt ? Buffer.from(salt).toString("hex") : "root";
    let pair = slots.get(key);
    if (!pair) {
      const secret = randomBytes(32);
      const priv = createPrivateKey({
        key: Buffer.concat([X25519_PKCS8_PREFIX, secret]),
        format: "der",
        type: "pkcs8",
      });
      const spki = createPublicKey(priv).export({ format: "der", type: "spki" });
      pair = { priv, pub: spki.subarray(spki.length - 32) };
      slots.set(key, pair);
    }
    return pair;
  };
  return {
    hardware: false,
    publicKey(salt) {
      if (faults.throwPublic) throw new Error("injected publicKey failure");
      if (faults.shortPublic) return Buffer.alloc(12);
      return Buffer.from(getSlot(salt).pub);
    },
    agree(salt, public32, peer32) {
      if (faults.throwAgree) throw new Error("injected agree failure");
      const pair = getSlot(salt);
      if (!Buffer.from(public32).equals(pair.pub)) {
        throw new Error("mismatched public key");
      }
      const peerKey = createPublicKey({
        key: Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(peer32)]),
        format: "der",
        type: "spki",
      });
      return diffieHellman({ privateKey: pair.priv, publicKey: peerKey });
    },
  };
}

async function waitForZeroCallbacks(timeoutMs = 5000) {
  const deadline = performance.now() + timeoutMs;
  while (performance.now() < deadline) {
    if (_activeCallbackCount() === 0) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.equal(_activeCallbackCount(), 0, "leaked JS callback bridges");
}

test("adversarial: throwing & malformed KeyStore and Extensions fail closed without leaking bridges", async () => {
  const before = _activeCallbackCount();

  // 1) Throwing publicKey fails closed.
  await assert.rejects(
    () =>
      Network.open({
        keyStore: makeKeyStore({ throwPublic: true }),
        namespace: "com.example.node.adv.throwpub",
      }),
    (err) => err instanceof LeyNetError && err.status === Status.UNAVAILABLE,
  );

  // 2) Short publicKey fails closed.
  await assert.rejects(
    () =>
      Network.open({
        keyStore: makeKeyStore({ shortPublic: true }),
        namespace: "com.example.node.adv.shortpub",
      }),
    (err) => err instanceof LeyNetError && err.status === Status.UNAVAILABLE,
  );

  // 3) Extensions commit failure fences subsequent durable writes with DELIVERY_UNCERTAIN.
  let saved = null;
  let savedDir = null;
  let failCommit = false;
  const owner = await Network.open({
    keyStore: makeKeyStore(),
    namespace: "com.example.node.adv.ext",
    extensions: {
      load: () => saved,
      commit: (buf) => {
        if (failCommit) throw new Error("disk full");
        saved = Buffer.from(buf);
        return true;
      },
      loadDirectory: () => savedDir,
      commitDirectory: (buf) => {
        savedDir = Buffer.from(buf);
        return true;
      },
      allow: (_peer, name) => {
        if (name === "throw-allow") throw new Error("policy exception");
        return name !== "blocked";
      },
    },
  });
  const guest = new Network({
    secret32: randomBytes(32),
    namespace: "com.example.node.adv.ext",
  });
  try {
    const code = await owner.invite(Access.FULL);
    const [guestId, ownerId] = await Promise.all([owner.accept(), guest.pair(code)]);

    // Throwing allow callback must fail closed (DENIED), never crash.
    await assert.rejects(
      () => owner.peer(guestId).channel("throw-allow", { timeoutMs: 3000 }),
      (err) => err instanceof LeyNetError && err.status === Status.DENIED,
    );

    // Commit failure fences the durable profile.
    failCommit = true;
    await assert.rejects(
      () => owner.setMember(guestId, "Fenced", Access.FULL),
      (err) =>
        err instanceof LeyNetError &&
        (err.status === Status.UNAVAILABLE || err.status === Status.DELIVERY_UNCERTAIN),
    );
    await assert.rejects(
      () => owner.setMember(guestId, "StillFenced", Access.FULL),
      (err) => err instanceof LeyNetError && err.status === Status.DELIVERY_UNCERTAIN,
    );
  } finally {
    // Close without awaiting shutdown() on callback-backed network: must not deadlock main thread.
    owner.close();
    guest.close();
  }

  await waitForZeroCallbacks();
  assert.equal(_activeCallbackCount(), before);
});

test("adversarial: 12 concurrent blocked waits never starve fast health/send/cancel operations", async () => {
  const ns = "com.example.node.adv.starve";
  const owner = new Network({ secret32: randomBytes(32), namespace: ns });
  const guest = new Network({ secret32: randomBytes(32), namespace: ns });
  try {
    const code = await owner.invite(Access.FULL);
    const [guestId, ownerId] = await Promise.all([owner.accept(), guest.pair(code)]);

    const listener = owner.listen("bulk", [guestId]);
    const svc = await owner.serve("rpc-adv", [guestId]);
    const ev1 = owner.events();
    const ev2 = guest.events();

    const [sCh, cCh] = await Promise.all([
      listener.accept({ wait: true, timeoutMs: 10000 }),
      guest.peer(ownerId).channel("bulk", { delivery: Delivery.ORDERED, timeoutMs: 10000 }),
    ]);

    try {
      // Launch 12 long-running blocked waits across different APIs simultaneously.
      const code2 = await owner.invite(Access.SERVICES);
      assert.ok(code2.length > 0);
      const waiters = [
        owner.accept().catch(() => "cancelled"),
        ev1.next(10000).catch(() => "ev1"),
        ev2.next(10000).catch(() => "ev2"),
        svc.accept(10000).catch(() => "svc"),
        listener.accept({ wait: true, timeoutMs: 10000 }).catch(() => "list"),
        cCh.receive(10000).catch(() => "cch"),
        ...Array.from({ length: 6 }, () => guest.events().next(10000).catch(() => "ev")),
      ];

      await new Promise((r) => setTimeout(r, 80));

      // Fast ops must remain sub-second even with 12 threads parked in native waits.
      const t0 = performance.now();
      const health = await owner.health();
      assert.equal(health.state, "ready");
      await sCh.send(Buffer.from("fast-ping"), { timeoutMs: 5000 });
      await owner.cancelInvite();
      const elapsed = performance.now() - t0;
      assert.ok(elapsed < 2000, `fast ops starved under 12 waiters: ${elapsed.toFixed(1)} ms`);

      await Promise.all([owner.shutdown(), guest.shutdown()]);
      await Promise.all(waiters);
    } finally {
      cCh.close();
      sCh.close();
      ev1.close();
      ev2.close();
      svc.close();
      listener.close();
    }
  } finally {
    owner.close();
    guest.close();
  }
});

test("adversarial: parallel worker_threads load addon and terminate abruptly mid-wait without crashing", async () => {
  const workerSource = `
    import { parentPort, workerData } from "node:worker_threads";
    import { randomBytes } from "node:crypto";
    const { Network, Access } = await import(workerData.moduleSpecifier);
    const net = new Network({ secret32: randomBytes(32), namespace: "com.example.node.adv.worker" });
    await net.invite(Access.SERVICES);
    const ev = net.events();
    // Park two async operations in native waits, then signal parent to terminate abruptly.
    void net.accept().catch(() => {});
    void ev.next(60000).catch(() => {});
    parentPort.postMessage("parked");
    setInterval(() => {}, 1000);
  `;

  const workers = Array.from({ length: 4 }, () => {
    return new Worker(workerSource, {
      eval: true,
      workerData: { moduleSpecifier },
      env: process.env,
    });
  });

  await Promise.all(
    workers.map(
      (w) =>
        new Promise((resolve, reject) => {
          w.once("message", (msg) => {
            if (msg === "parked") resolve();
          });
          w.once("error", reject);
        }),
    ),
  );

  // Abruptly terminate all 4 workers while native waits are active (exercises async_abort + HandleBox mutex).
  await Promise.all(workers.map((w) => w.terminate()));

  // Main thread must still open and operate networks cleanly afterwards.
  const probe = new Network({
    secret32: randomBytes(32),
    namespace: "com.example.node.adv.afterworkers",
  });
  try {
    const health = await probe.health();
    assert.ok(typeof health.state === "string");
  } finally {
    await probe.shutdown();
    probe.close();
  }
});

test("adversarial: non-integer, NaN, Infinity, and overflowing numeric args fail closed", async () => {
  const net = new Network({
    secret32: randomBytes(32),
    namespace: "com.example.node.adv.nums",
  });
  try {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 1.5, -1, 256, 2 ** 32]) {
      assert.throws(
        () => net.inject(bad, new Uint8Array(64)),
        (err) => err instanceof LeyNetError && err.status === Status.INVALID_ARGUMENT,
      );
      await assert.rejects(
        () => net.invite(bad),
        (err) => err instanceof LeyNetError && err.status === Status.INVALID_ARGUMENT,
      );
    }
    const tr = net.openTransport(1);
    try {
      for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, 1.5, 65536, -1]) {
        assert.throws(
          () => tr.setPath(0, { mtu: bad, rttMs: 10 }),
          (err) => err instanceof LeyNetError && err.status === Status.INVALID_ARGUMENT,
        );
      }
    } finally {
      tr.close();
    }
  } finally {
    await net.shutdown();
    net.close();
  }
});

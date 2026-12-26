import assert from "node:assert/strict";
import {
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  randomBytes,
} from "node:crypto";
import { spawnSync } from "node:child_process";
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
  Host,
  LeyNetError,
  Network,
  Status,
  _activeCallbackCount,
  checkKeyStore,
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

/* What a promise ends with. The limit is far above what any of this takes. */
function outcome(promise) {
  return Promise.race([
    promise.then(
      () => "done",
      (err) => err.statusName ?? String(err),
    ),
    new Promise((resolve) => setTimeout(resolve, 60_000, "still waiting").unref()),
  ]);
}

test("adversarial: close() on a network, a channel, a group, a call or a watch ends the calls that wait on it", async () => {
  const options = { namespace: "com.example.node.adv.close", config: { local_discovery: false } };
  const open = () => new Network({ ...options, secret32: randomBytes(32) });
  const closed = /^(state|cancelled)$/;

  // An invitation is good for three minutes, and so was a wait for it.
  const alone = open();
  await alone.invite();
  const waiting = [alone.accept(), alone.review()].map(outcome);
  const watch = alone.recoveryWatch();
  const hint = outcome(watch.wait(120_000));
  watch.close();
  assert.equal(await hint, "cancelled");
  alone.close();
  alone.close();
  for (const end of waiting) assert.match(await end, closed);

  // Inside a callback, close() takes effect when the current call has returned.
  let saved = null;
  let onCommit = () => {};
  const careful = await Network.open({
    ...options,
    secret32: randomBytes(32),
    extensions: {
      load: () => saved,
      commit: (bytes) => {
        saved = Buffer.from(bytes);
        onCommit();
        return true;
      },
    },
  });
  await careful.invite();
  const accepting = outcome(careful.accept());
  onCommit = () => careful.close();
  assert.notEqual(await outcome(careful.setArchiveLimit(4)), "still waiting");
  assert.match(await accepting, closed);

  const [owner, guest] = [open(), open()];
  try {
    const code = await owner.invite(Access.FULL);
    const [guestId, ownerId] = await Promise.all([owner.accept(), guest.pair(code)]);
    const service = await owner.serve("slow", [guestId]);
    const [call, incoming] = await Promise.all([
      guest.peer(ownerId).rpc("slow").then((client) => client.call(Buffer.from("question"), 120_000)),
      service.accept(60_000),
    ]);
    const answer = outcome(call.next());
    call.close();
    assert.equal(await answer, "cancelled");
    incoming.close();

    // A network takes everything along that was opened with it.
    const [near, far, group, member] = await Promise.all([
      owner.peer(guestId).channel("quiet"),
      guest.peer(ownerId).channel("quiet"),
      owner.group("news", [guestId]),
      guest.peer(ownerId).channel("news"),
    ]);
    await owner.stageRecovery("later", [guestId], "news", Buffer.from("are you there?"));
    const reading = outcome(far.receive(120_000));
    guest.close();
    assert.notEqual(await reading, "still waiting");

    // Now the other device is away, and a send waits for it without a limit. Until
    // the channel has noticed, a message can still set out.
    const limit = Date.now() + 60_000;
    while (near.stats().ready) {
      assert.ok(Date.now() < limit, "the other device never went away");
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    await near.queue(Buffer.from("are you there?"));
    const sends = [near.send(Buffer.from("hello?")), near.flush(), near.receive(120_000)].map(outcome);
    near.close();
    for (const end of sends) assert.equal(await end, "cancelled");
    const news = [group.send(Buffer.from("hello?")), owner.deliverRecovery("later", group)].map(outcome);
    group.close();
    for (const end of news) assert.equal(await end, "cancelled");
    member.close();

    const rest = [
      service.accept(120_000),
      owner.listen("quieter", [guestId]).accept({ timeoutMs: 120_000 }),
    ].map(outcome);
    owner.close();
    for (const end of rest) assert.notEqual(await end, "still waiting");
  } finally {
    owner.close();
    guest.close();
  }
});

test("adversarial: calls that end others get through when every thread waits", async () => {
  const net = new Network({
    secret32: randomBytes(32),
    namespace: "com.example.node.adv.full",
    config: { local_discovery: false },
  });
  // More than the addon has threads for.
  const waits = Array.from({ length: 1100 }, () => net.recoveryWatch().wait(120_000));
  assert.equal(await outcome(net.cancelInvite()), "done");
  net.close();
  assert.equal(await outcome(Promise.all(waits)), "done");
});

test("adversarial: callbacks are called as methods of their object", async () => {
  // A private field throws for any other `this`.
  class Keys {
    #store = makeKeyStore();
    publicKey(salt) {
      return this.#store.publicKey(salt);
    }
    agree(salt, own, peer) {
      return this.#store.agree(salt, own, peer);
    }
  }
  class Store {
    #saved = null;
    asked = [];
    load() {
      return this.#saved;
    }
    commit(bytes) {
      this.#saved = Buffer.from(bytes);
      return true;
    }
    allow(_peer, name) {
      this.asked.push(name);
      return true;
    }
    get size() {
      return this.#saved?.length ?? 0;
    }
  }
  class Sockets {
    #calls = new Set();
    #note(name, answer) {
      this.#calls.add(name);
      return answer;
    }
    valid() {
      return this.#note("valid", true);
    }
    resolve(host, port) {
      return this.#note("resolve", [`${host}:${port}`]);
    }
    bindUdp() {
      return this.#note("bindUdp", -1);
    }
    connectTcp() {
      return this.#note("connectTcp", -1);
    }
    localIpv4() {
      return this.#note("localIpv4", "127.0.0.1");
    }
    get calls() {
      return [...this.#calls].sort();
    }
  }

  const options = { namespace: "com.example.node.adv.this", config: { local_discovery: false } };
  const keyStore = new Keys();
  await checkKeyStore(keyStore);
  const store = new Store();
  const sockets = new Sockets();
  const owner = await Network.open({ ...options, keyStore, extensions: store });
  const guest = new Network({ ...options, secret32: randomBytes(32) });
  const cutOff = await Network.open({ ...options, secret32: randomBytes(32), networkIo: sockets });
  let id;
  try {
    const code = await owner.invite(Access.FULL);
    // These sockets never open, but LeyNet has asked for them.
    await assert.rejects(cutOff.pair(code), LeyNetError);
    assert.ok(sockets.calls.includes("valid"), sockets.calls.join());
    assert.ok(sockets.calls.includes("connectTcp"), sockets.calls.join());

    const [guestId, ownerId] = await Promise.all([owner.accept(), guest.pair(code)]);
    id = ownerId;
    assert.ok(store.size > 0, "commit() saved nothing in its object");
    const channels = await Promise.all([
      owner.peer(guestId).channel("chat"),
      guest.peer(ownerId).channel("chat"),
    ]);
    assert.ok(store.asked.includes("chat"));
    for (const channel of channels) channel.close();
    await owner.shutdown();
  } finally {
    for (const net of [owner, guest, cutOff]) net.close();
  }
  await waitForZeroCallbacks();

  // load() finds what commit() has saved.
  const again = await Network.open({ ...options, keyStore, extensions: store });
  const { id: same, owner: owns } = again.snapshot();
  again.close();
  assert.deepEqual([same, owns], [id, true]);
  await waitForZeroCallbacks();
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

test("adversarial: NetworkIo open, migrate, validation, and zero callback leak", async () => {
  await assert.rejects(
    () =>
      Network.open({
        secret32: randomBytes(32),
        namespace: "com.example.node.adv.netio.bad",
        networkIo: { valid: "not-a-fn" },
      }),
    (err) => err instanceof LeyNetError && err.status === Status.INVALID_ARGUMENT,
  );

  const makeIo = () => ({
    valid: () => true,
    resolve: () => [],
    bindUdp: () => -1,
    connectTcp: () => -1,
    localIpv4: () => "127.0.0.1",
    localIpv6: () => null,
  });

  const before = _activeCallbackCount();
  const net = await Network.open({
    secret32: randomBytes(32),
    namespace: "com.example.node.adv.netio",
    config: { local_discovery: false },
    networkIo: makeIo(),
  });
  try {
    await net.migrate(makeIo());
    await net.shutdown();
  } finally {
    net.close();
  }
  // Also migrate a network initially opened without JS callbacks onto a JS
  // networkIo and close it directly without shutdown to prove async_free
  // prevents main-thread callback deadlock.
  const plain = await Network.open({
    secret32: randomBytes(32),
    namespace: "com.example.node.adv.netio.plain",
    config: { local_discovery: false },
  });
  try {
    await plain.migrate(makeIo());
  } finally {
    plain.close();
  }
  const deadline = Date.now() + 5000;
  while (_activeCallbackCount() > before && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.equal(_activeCallbackCount(), before);
});

/* Runs in its own process, because a frozen one cannot time itself out. */
async function callWhileCallbacksAreNeeded(moduleUrl) {
  const { randomBytes } = await import("node:crypto");
  const { Access, Network } = await import(moduleUrl);
  let saved = null;
  let commits = 0;
  const options = { namespace: "com.example.node.adv.freeze", config: { local_discovery: false } };
  const owner = await Network.open({
    ...options,
    secret32: randomBytes(32),
    extensions: {
      load: () => saved,
      commit: (bytes) => {
        saved = Buffer.from(bytes);
        commits += 1;
        return true;
      },
    },
  });
  const guest = new Network({ ...options, secret32: randomBytes(32) });
  const code = await owner.invite(Access.FULL);
  const [guestId] = await Promise.all([owner.accept(), guest.pair(code)]);
  // LeyNet holds its lock until `commit` returns. JavaScript never goes back to
  // its event loop here, and asks for the same lock all the time.
  for (let round = 0; round < 5; round += 1) {
    const before = commits;
    const change = owner.setMember(guestId, `Laptop ${round}`, Access.FULL);
    const end = Date.now() + 10_000;
    while (commits === before && Date.now() < end) owner.snapshot();
    if (commits === before) throw new Error("the change was never saved");
    await change;
  }
  owner.close();
  guest.close();
  console.log("never froze");
}

test("adversarial: a synchronous call never freezes while LeyNet needs a callback", () => {
  const script = `${callWhileCallbacksAreNeeded}\nawait callWhileCallbacksAreNeeded(${JSON.stringify(moduleSpecifier)});`;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    encoding: "utf8",
    timeout: 90_000,
    killSignal: "SIGKILL",
  });
  assert.equal(child.signal, null, "the process froze");
  assert.equal(child.status, 0, child.stderr);
  assert.match(child.stdout, /never froze/);
});

/* Runs in its own process for the same reason. */
async function useOwnSockets(moduleUrl, socketsPath) {
  const { randomBytes } = await import("node:crypto");
  const { createRequire } = await import("node:module");
  const { Access, LeyNetError, Network } = await import(moduleUrl);
  const sockets = createRequire(moduleUrl)(socketsPath);
  // LeyNet can ask `valid` during any call from JavaScript. Then `duringCall`
  // answers, once.
  let duringCall = null;
  let calling = false;
  let answered = 0;
  const options = { namespace: "com.example.node.adv.sockets", config: { local_discovery: false } };
  const owner = new Network({ ...options, secret32: randomBytes(32) });
  const guest = await Network.open({
    ...options,
    secret32: randomBytes(32),
    networkIo: {
      valid: () => {
        if (calling) {
          answered += 1;
          const answer = duringCall;
          duringCall = null;
          answer?.();
        }
        return true;
      },
      resolve: (host, port) => [`${host}:${port}`],
      bindUdp: (address) => sockets.udp(address),
      connectTcp: (address) => sockets.tcp(address),
      localIpv4: () => "127.0.0.1",
    },
  });
  const code = await owner.invite(Access.FULL);
  const [, ownerId] = await Promise.all([owner.accept(), guest.pair(code)]);

  const calls = [
    () => guest.snapshot(),
    () => guest.owner(),
    () => guest.connectivity(ownerId),
    () => guest.listen("other", [ownerId]).close(),
  ];
  const callUntil = async (done) => {
    const end = Date.now() + 30_000;
    for (let i = 0; !done(); i += 1) {
      if (Date.now() > end) throw new Error("LeyNet never asked during a call");
      await new Promise((r) => setTimeout(r, 7));
      calling = true;
      try {
        calls[i % calls.length]();
      } finally {
        calling = false;
      }
    }
  };
  await callUntil(() => answered >= 8);

  // LeyNet waits for this answer, which waits for LeyNet. That must end.
  let nested = null;
  duringCall = () => {
    try {
      guest.snapshot();
    } catch (err) {
      nested = err;
    }
  };
  await callUntil(() => duringCall === null);
  if (!(nested instanceof LeyNetError) || !/waits for this callback/.test(nested.detail)) {
    throw new Error(`a call inside a callback ended with ${nested}`);
  }
  await callUntil(() => true);
  guest.snapshot();

  // The call that is waiting still uses what its callback closes.
  duringCall = () => {
    guest.close();
    guest.close();
  };
  try {
    await callUntil(() => duringCall === null);
  } catch (err) {
    if (!(err instanceof LeyNetError)) throw err;
  }
  let closed = null;
  try {
    guest.snapshot();
  } catch (err) {
    closed = err;
  }
  if (closed?.statusName !== "state") throw new Error(`not closed: ${closed}`);
  await new Promise((r) => setTimeout(r, 200));
  owner.close();
  console.log("answered every time");
}

test("adversarial: a live network on the application's sockets never freezes a call", () => {
  const sockets = process.env.LEYNET_TEST_SOCKETS;
  assert.ok(sockets, "infra/scripts/check-scripting.py builds what this test needs");
  const args = [moduleSpecifier, sockets].map((arg) => JSON.stringify(arg)).join(", ");
  const script = `${useOwnSockets}\nawait useOwnSockets(${args});`;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    encoding: "utf8",
    timeout: 150_000,
    killSignal: "SIGKILL",
  });
  assert.equal(child.signal, null, `the process froze or crashed: ${child.stderr}`);
  assert.equal(child.status, 0, child.stderr);
  assert.match(child.stdout, /answered every time/);
});

/* Opens one network for each kind of callbacks. `onLoad` runs inside a callback. */
async function openWithCallbacks(moduleUrl, onLoad) {
  const { createPublicKey, diffieHellman, generateKeyPairSync, randomBytes } = await import(
    "node:crypto"
  );
  const { Network } = await import(moduleUrl);
  const prefix = Buffer.from("302a300506032b656e032100", "hex");
  const pairs = new Map();
  const pair = (salt) => {
    const name = salt === null ? "root" : Buffer.from(salt).toString("hex");
    if (!pairs.has(name)) pairs.set(name, generateKeyPairSync("x25519"));
    return pairs.get(name);
  };
  let saved = null;
  let directory = null;
  const kinds = [
    {
      keyStore: {
        publicKey: (salt) => pair(salt).publicKey.export({ format: "der", type: "spki" }).subarray(-32),
        agree: (salt, _own, peer) =>
          diffieHellman({
            privateKey: pair(salt).privateKey,
            publicKey: createPublicKey({
              key: Buffer.concat([prefix, peer]),
              format: "der",
              type: "spki",
            }),
          }),
      },
    },
    {
      secret32: randomBytes(32),
      networkIo: {
        valid: () => true,
        resolve: () => [],
        bindUdp: () => -1,
        connectTcp: () => -1,
      },
    },
    {
      secret32: randomBytes(32),
      extensions: {
        load: () => {
          onLoad();
          return saved;
        },
        commit: (bytes) => {
          saved = Buffer.from(bytes);
          return true;
        },
        loadDirectory: () => directory,
        commitDirectory: (bytes) => {
          directory = Buffer.from(bytes);
          return true;
        },
      },
    },
  ];
  return await Promise.all(
    kinds.map((kind) =>
      Network.open({
        namespace: "com.example.node.adv.outlive",
        config: { local_discovery: false },
        ...kind,
      }),
    ),
  );
}

/* In a worker thread that ends in one `way` while LeyNet still has its callbacks. */
async function endWithOpenNetworks(moduleUrl, way, ready) {
  const open = await openWithCallbacks(moduleUrl, () => {
    if (way === "exits while it opens") process.exit(0);
  });
  globalThis.keep = open;
  if (way === "returns") return;
  // This would go on for three minutes, and keep the network and its callbacks.
  const inviting = open[2];
  await inviting.invite();
  void inviting.accept().catch(() => {});
  if (way === "exits") process.exit(0);
  ready();
  setInterval(() => {}, 1000);
}

async function outliveWorkers(moduleUrl, workerCode) {
  const { Worker } = await import("node:worker_threads");
  const { _activeCallbackCount } = await import(moduleUrl);
  for (const way of ["returns", "exits", "exits while it opens", "is terminated"]) {
    const worker = new Worker(workerCode, {
      eval: true,
      execArgv: ["--input-type=module"],
      workerData: way,
    });
    if (way === "is terminated") worker.once("message", () => worker.terminate());
    await new Promise((resolve, reject) => {
      worker.once("error", reject);
      worker.once("exit", resolve);
    });
    // LeyNet closes the networks, and only then lets go of the callbacks.
    const end = Date.now() + 60_000;
    while (_activeCallbackCount() > 0) {
      if (Date.now() > end) throw new Error(`a worker ${way}, and its networks stay open`);
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
  }
  console.log("went on after every worker");
}

test("adversarial: LeyNet can use callbacks for longer than their environment lives", () => {
  // A mistake here ends the whole process, so it is not this one.
  const url = JSON.stringify(moduleSpecifier);
  const run = (script) => {
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
      encoding: "utf8",
      timeout: 270_000,
      killSignal: "SIGKILL",
    });
    const output = `${child.signal ?? child.status}\n${child.stdout}\n${child.stderr}`;
    assert.equal(child.status, 0, output);
    assert.doesNotMatch(child.stderr, /assert/i, output);
    return child.stdout;
  };

  const workerCode = `
    import { parentPort, workerData } from "node:worker_threads";
    ${openWithCallbacks}
    ${endWithOpenNetworks}
    await endWithOpenNetworks(${url}, workerData, () => parentPort.postMessage("ready"));`;
  assert.match(
    run(`${outliveWorkers}\nawait outliveWorkers(${url}, ${JSON.stringify(workerCode)});`),
    /went on after every worker/,
  );

  // The same at the end of a program, which close() lets end.
  const program = `
    ${openWithCallbacks}
    globalThis.keep = await openWithCallbacks(${url}, () => {});
    const { Network } = await import(${url});
    const { randomBytes } = await import("node:crypto");
    const net = new Network({ secret32: randomBytes(32), namespace: "com.example.node.adv.end" });
    await net.invite();
    net.accept().catch((err) => console.log("ended with", err.statusName));
    net.close();`;
  assert.match(run(program), /ended with (state|cancelled)/);
});

test("adversarial: Host packet ABI round-trip, bounds, and fail-closed rejection", () => {
  const secret = Buffer.alloc(32, 0x51);
  const host = new Host({ secret32: secret });
  let encoded;
  try {
    encoded = host.profilesJson();
    const parsed = JSON.parse(encoded);
    assert.equal(parsed.format_version, 1);

    const reopened = new Host({ secret32: secret, profiles: encoded });
    try {
      assert.equal(reopened.profilesJson(), encoded);
      reopened.start({ port: 0 });
      const snap = reopened.snapshot();
      assert.equal(typeof snap.id, "string");
      assert.equal(reopened.readPacket(), null);
      assert.throws(
        () => reopened.inject(99, Buffer.from("bad")),
        (err) => err instanceof LeyNetError && err.status === Status.INVALID_ARGUMENT,
      );
      reopened.stop();
    } finally {
      reopened.close();
      reopened.close(); // idempotent double close
    }
  } finally {
    host.close();
  }

  const future = encoded.replace('"format_version":1', '"format_version":200');
  for (const bad of [future, "[]"]) {
    assert.throws(
      () => new Host({ secret32: secret, profiles: bad }),
      (err) => err instanceof LeyNetError && err.status === Status.CONFIGURATION,
    );
  }
  assert.throws(
    () => new Host({ secret32: secret, config: '{"local_discovery":false}\0junk' }),
    (err) => err instanceof LeyNetError && err.status === Status.INVALID_ARGUMENT,
  );
});

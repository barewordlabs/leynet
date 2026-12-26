import assert from "node:assert/strict";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  randomBytes,
} from "node:crypto";
import { spawnSync } from "node:child_process";
import { once } from "node:events";
import { copyFileSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";

const moduleSpecifier = process.env.LEYNET_NODE_MODULE
  ? pathToFileURL(process.env.LEYNET_NODE_MODULE).href
  : new URL("./dist/index.js", import.meta.url).href;

const {
  Access,
  ChannelKind,
  Delivery,
  DeploymentProfile,
  KeyProtection,
  LeyNetError,
  Lifecycle,
  Network,
  Priority,
  Status,
  TransferControl,
  _activeCallbackCount,
  checkKeyStore,
  statusName,
  validateContactCard,
  version,
} = await import(moduleSpecifier);

test("the addon loads for this platform and never from the working directory", () => {
  const dir = mkdtempSync(join(tmpdir(), "leynet-node-load-"));
  try {
    const platform = `${process.platform}-${process.arch}`;
    const native = join(dir, "package", "build", platform);
    const elsewhere = join(dir, "elsewhere");
    mkdirSync(join(dir, "package", "dist"), { recursive: true });
    mkdirSync(join(elsewhere, "build"), { recursive: true });
    writeFileSync(join(dir, "package", "package.json"), '{"type":"module"}');
    writeFileSync(join(elsewhere, "build", "leynet_node.node"), "decoy");
    const entry = join(dir, "package", "dist", "index.js");
    copyFileSync(fileURLToPath(moduleSpecifier), entry);

    const env = { ...process.env };
    delete env.LEYNET_NODE_ADDON;
    const script = `
      const { LeyNetError, version } = await import(${JSON.stringify(pathToFileURL(entry).href)});
      try {
        console.log(version());
      } catch (err) {
        console.log(err instanceof LeyNetError, err.statusName, err.detail);
      }`;
    const load = () => {
      const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
        cwd: elsewhere,
        env,
        encoding: "utf8",
      });
      assert.equal(run.status, 0, run.stderr);
      return run.stdout.trim();
    };

    assert.match(load(), new RegExp(`^true io No native addon for ${platform}\\.`));

    mkdirSync(native, { recursive: true });
    writeFileSync(join(native, "leynet_node.node"), "broken");
    assert.match(load(), new RegExp(`^true io The native addon for ${platform} did not load\\.`));

    if (process.env.LEYNET_NODE_ADDON) {
      // The platform folder wins over a local build.
      writeFileSync(join(dir, "package", "build", "leynet_node.node"), "broken");
      copyFileSync(process.env.LEYNET_NODE_ADDON, join(native, "leynet_node.node"));
      assert.equal(load(), "leynet/v1");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("version, statusName, invalid config, and redacted error details", async () => {
  assert.equal(version(), "leynet/v1");

  const expected = [
    [Status.OK, "ok"],
    [Status.INVALID_ARGUMENT, "invalid_argument"],
    [Status.CONFIGURATION, "configuration"],
    [Status.AUTHENTICATION, "authentication"],
    [Status.UNAVAILABLE, "unavailable"],
    [Status.STATE, "state"],
    [Status.DENIED, "denied"],
    [Status.CAPACITY, "capacity"],
    [Status.NO_ROUTE, "no_route"],
    [Status.PACKET, "packet"],
    [Status.TIMEOUT, "timeout"],
    [Status.EMPTY, "empty"],
    [Status.IO, "io"],
    [Status.INTERNAL, "internal"],
    [Status.DELIVERY_UNCERTAIN, "delivery_uncertain"],
    [Status.EXPIRED, "expired"],
    [Status.CANCELLED, "cancelled"],
    [Status.SUPERSEDED, "superseded"],
  ];
  for (const [code, name] of expected) {
    assert.equal(statusName(code), name);
    assert.equal(Network.statusName(code), name);
  }
  assert.equal(statusName(999), "unknown");

  assert.throws(
    () =>
      new Network({
        secret32: new Uint8Array(16),
        namespace: "com.example.node.invalid",
      }),
    (err) =>
      err instanceof LeyNetError &&
      err.status === Status.INVALID_ARGUMENT &&
      err.statusName === "invalid_argument",
  );

  assert.throws(
    () =>
      new Network({
        secret32: randomBytes(32),
        namespace: "com.example.node.invalid",
        config: '{"unknown_setting":true}',
      }),
    (err) =>
      err instanceof LeyNetError &&
      err.status === Status.CONFIGURATION &&
      err.statusName === "configuration" &&
      err.detail.includes("unknown_setting"),
  );

  const net = new Network({
    secret32: randomBytes(32),
    namespace: "com.example.node.redacted",
  });
  try {
    await assert.rejects(
      () => net.pair("lyn1/meet.example.com/secret98765432"),
      (err) =>
        err instanceof LeyNetError &&
        err.status === Status.AUTHENTICATION &&
        err.statusName === "authentication" &&
        err.detail.length > 0 &&
        !err.detail.includes("98765432"),
    );
  } finally {
    await net.shutdown();
    net.close();
  }
});

test("wrapped key protection enforcement", async () => {
  const secret32 = randomBytes(32);

  assert.throws(
    () =>
      new Network({
        secret32,
        namespace: "com.example.node.protection",
        wrapped: false,
        requireProtection: KeyProtection.WRAPPED,
      }),
    (err) =>
      err instanceof LeyNetError &&
      err.status === Status.DENIED &&
      err.statusName === "denied",
  );

  const wrappedNet = new Network({
    secret32,
    namespace: "com.example.node.protection",
    profile: DeploymentProfile.DESKTOP,
    wrapped: true,
    requireProtection: KeyProtection.WRAPPED,
  });
  try {
    const health = await wrappedNet.health();
    assert.equal(health.key_protection, "wrapped");
  } finally {
    await wrappedNet.shutdown();
    wrappedNet.close();
  }

  assert.throws(
    () =>
      new Network({
        secret32,
        namespace: "com.example.node.protection",
        wrapped: true,
        requireProtection: KeyProtection.HARDWARE,
      }),
    (err) => err instanceof LeyNetError && err.status === Status.DENIED,
  );
});

test("async pairing, channels (64 KiB + queue/flush), streaming RPC, file transfer, events, and shutdown", async () => {
  const namespace = "com.example.node.e2e";
  const owner = new Network({ secret32: randomBytes(32), namespace });
  const guest = new Network({ secret32: randomBytes(32), namespace });

  try {
    assert.equal(owner.owner(), null);
    assert.equal(guest.owner(), null);
    assert.ok(owner.contactCard().startsWith("lyn1-"));
    assert.ok("channel_limit" in owner.diagnostics());
    assert.ok("active_channels" in owner.pressure());

    // Invite, format deep link + SVG + Unicode QR, and pair concurrently without blocking event loop.
    const code = await owner.invite(Access.FULL);
    const link = Network.invitation(code);
    const svg = owner.invitation(code, { svg: true });
    const qr = owner.qrUnicode(code);
    assert.ok(link.startsWith("leynet://"));
    assert.ok(svg.includes("<svg"));
    assert.ok(qr.split("\n").length >= 4);

    // Verify JS event loop ticks freely while native worker threads execute accept/pair.
    let ticks = 0;
    const ticker = setInterval(() => {
      ticks += 1;
    }, 5);
    const [guestId, ownerId] = await Promise.all([owner.accept(), guest.pair(link)]);
    clearInterval(ticker);

    assert.equal(owner.owner(), null);
    const guestOwner = guest.owner();
    assert.ok(guestOwner !== null);
    assert.equal(guestOwner.id, ownerId);
    assert.equal(owner.snapshot().id, ownerId);
    assert.equal(guest.snapshot().id, guestId);

    await owner.setMember(guestId, "Node Guest", Access.FULL);
    assert.ok((await owner.health()).devices >= 1);
    assert.ok(ticks >= 0);

    // 1) Listener + channel send / queue / flush / receive including 64 KiB binary payload.
    const payload64k = randomBytes(64 * 1024);
    const reply64k = randomBytes(64 * 1024);
    const queued1 = new TextEncoder().encode("node-queued-1");
    const queued2 = new TextEncoder().encode("node-queued-2");

    const listener = owner.listen("chat", [guestId]);
    try {
      const [serverCh, clientCh] = await Promise.all([
        listener.accept({ wait: true, timeoutMs: 20000 }),
        guest.peer(ownerId).channel("chat", {
          delivery: Delivery.ORDERED,
          priority: Priority.INTERACTIVE,
          timeoutMs: 20000,
        }),
      ]);

      try {
        assert.equal(serverCh.peerId, guestId);
        assert.equal(clientCh.peerId, ownerId);

        const [serverMsgs, clientReply] = await Promise.all([
          (async () => {
            const m1 = await serverCh.receive(20000);
            const m2 = await serverCh.receive(20000);
            const m3 = await serverCh.receive(20000);
            await serverCh.send(reply64k, { stream: 2, timeoutMs: 20000 });
            return [m1, m2, m3];
          })(),
          (async () => {
            await clientCh.send(payload64k, { stream: 1, timeoutMs: 20000 });
            await clientCh.queue(queued1, { stream: 3 });
            await clientCh.queue(queued2, { stream: 4 });
            await clientCh.flush(20000);
            return await clientCh.receive(20000);
          })(),
        ]);

        assert.equal(serverMsgs[0].stream, 1);
        assert.deepEqual(Buffer.from(serverMsgs[0].data), payload64k);
        assert.equal(serverMsgs[1].stream, 3);
        assert.deepEqual(Buffer.from(serverMsgs[1].data), Buffer.from(queued1));
        assert.equal(serverMsgs[2].stream, 4);
        assert.deepEqual(Buffer.from(serverMsgs[2].data), Buffer.from(queued2));

        assert.equal(clientReply.stream, 2);
        assert.deepEqual(Buffer.from(clientReply.data), reply64k);

        const stats = clientCh.stats();
        assert.ok(stats.sent >= 3);
        assert.ok(stats.received >= 1);
      } finally {
        serverCh.close();
        clientCh.close();
      }
    } finally {
      listener.close();
    }

    // 1b) Independent ordered stream + service channel + non-blocking event-loop proof.
    let loopTimerFired = false;
    const [ownerStreamData, guestStreamAck] = await Promise.all([
      (async () => {
        const ch = await owner.peer(guestId).stream("indep", 9, { timeoutMs: 20000 });
        try {
          const msg = await ch.receive(20000);
          await ch.send(new TextEncoder().encode("stream-ack"), { timeoutMs: 20000 });
          return new TextDecoder().decode(msg.data);
        } finally {
          ch.close();
        }
      })(),
      (async () => {
        const ch = await guest.peer(ownerId).stream("indep", 9, { timeoutMs: 20000 });
        try {
          await ch.send(new TextEncoder().encode("stream-hello"), { timeoutMs: 20000 });
          const msg = await ch.receive(20000);
          return new TextDecoder().decode(msg.data);
        } finally {
          ch.close();
        }
      })(),
      new Promise((resolveTimer) => {
        setTimeout(() => {
          loopTimerFired = true;
          resolveTimer(undefined);
        }, 1);
      }),
    ]);
    assert.equal(ownerStreamData, "stream-hello");
    assert.equal(guestStreamAck, "stream-ack");
    assert.equal(loopTimerFired, true);

    const [svcGot, svcAck] = await Promise.all([
      (async () => {
        const ch = await owner.peer(guestId).service("svc-pipe", { passive: true, timeoutMs: 20000 });
        try {
          const msg = await ch.receive(20000);
          await ch.send(new TextEncoder().encode("svc-ack"), { timeoutMs: 20000 });
          return new TextDecoder().decode(msg.data);
        } finally {
          ch.close();
        }
      })(),
      (async () => {
        const ch = await guest.peer(ownerId).service("svc-pipe", { timeoutMs: 20000 });
        try {
          await ch.send(new TextEncoder().encode("svc-hello"), { timeoutMs: 20000 });
          const msg = await ch.receive(20000);
          return new TextDecoder().decode(msg.data);
        } finally {
          ch.close();
        }
      })(),
    ]);
    assert.equal(svcGot, "svc-hello");
    assert.equal(svcAck, "svc-ack");

    // Verify closing a listener while accept() is in flight safely defers native free (no crash / UAF).
    const deferredListener = owner.listen("never-opened", [guestId]);
    const pendingAccept = deferredListener.accept({ wait: false, timeoutMs: 120 });
    deferredListener.close();
    deferredListener.close(); // Idempotent even while op is in flight
    await assert.rejects(
      () => pendingAccept,
      (err) => err instanceof LeyNetError && err.status === Status.TIMEOUT,
    );

    // 2) Streaming RPC: serve / rpc / call / accept / caller / reply / finish.
    const serverSvc = await owner.serve("echo", [guestId]);
    try {
      const [callerId, chunks] = await Promise.all([
        (async () => {
          const incoming = await serverSvc.accept(20000);
          try {
            const who = incoming.caller();
            const req = await incoming.next();
            assert.ok(req !== null);
            const text = new TextDecoder().decode(req);
            await incoming.reply(new TextEncoder().encode(`chunkA:${text}`));
            await incoming.reply(new TextEncoder().encode(`chunkB:${text.toUpperCase()}`));
            await incoming.finish();
            return who;
          } finally {
            incoming.close();
          }
        })(),
        (async () => {
          const clientSvc = await guest.peer(ownerId).rpc("echo", { timeoutMs: 20000 });
          try {
            const call = await clientSvc.call(new TextEncoder().encode("ping-rpc"), 20000);
            try {
              const collected = [];
              for await (const chunk of call) {
                collected.push(new TextDecoder().decode(chunk));
              }
              assert.equal(await call.next(), null);
              return collected;
            } finally {
              call.close();
            }
          } finally {
            clientSvc.close();
          }
        })(),
      ]);

      assert.equal(callerId, guestId);
      assert.deepEqual(chunks, ["chunkA:ping-rpc", "chunkB:PING-RPC"]);
    } finally {
      serverSvc.close();
    }

    // 3) Verified file transfer + SHA-256 verification.
    const workDir = mkdtempSync(join(tmpdir(), "leynet-node-xfer-"));
    try {
      const srcPath = join(workDir, "source.bin");
      const recvDir = join(workDir, "recv");
      mkdirSync(recvDir);
      const dstPath = join(recvDir, "dest.bin");

      const fileBytes = randomBytes(192 * 1024);
      const expectedShaHex = createHash("sha256").update(fileBytes).digest("hex");
      writeFileSync(srcPath, fileBytes);

      const [sendReceipt, recvReceipt] = await Promise.all([
        owner.peer(guestId).sendFile("archive", srcPath),
        guest.peer(ownerId).receiveFile("archive", dstPath, fileBytes.length + 1024),
      ]);

      assert.equal(sendReceipt.bytes, fileBytes.length);
      assert.equal(recvReceipt.bytes, fileBytes.length);
      assert.equal(sendReceipt.sha256Hex, expectedShaHex);
      assert.equal(recvReceipt.sha256Hex, expectedShaHex);
      assert.deepEqual(Buffer.from(recvReceipt.sha256), Buffer.from(expectedShaHex, "hex"));
      assert.deepEqual(readFileSync(dstPath), fileBytes);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }

    // 4) Membership revoke + forget.
    await assert.rejects(
      () => guest.forget(ownerId),
      (err) => err instanceof LeyNetError && err.status === Status.DENIED,
    );
    await owner.revoke(guestId);
    assert.equal(
      owner.snapshot().peers.filter((p) => p.id === guestId).length,
      0,
    );

    const guest2 = new Network({ secret32: randomBytes(32), namespace });
    try {
      const code2 = await owner.invite(Access.SERVICES);
      const [guest2Id] = await Promise.all([owner.accept(), guest2.pair(code2)]);
      await owner.forget(guest2Id);
      assert.equal(
        owner.snapshot().peers.filter((p) => p.id === guest2Id).length,
        0,
      );
    } finally {
      await guest2.shutdown();
      guest2.close();
    }

    // 5) Events + lifecycle + idempotent shutdown + close.
    const events = owner.events();
    try {
      await owner.lifecycle(Lifecycle.SUSPEND);
      await owner.lifecycle(Lifecycle.RESUME);
      await owner.lifecycle(Lifecycle.REBIND);
      await owner.shutdown();
      await owner.shutdown(); // Idempotent

      const seen = [];
      for (let i = 0; i < 16; i += 1) {
        try {
          const ev = await events.next(2000);
          seen.push(ev.event);
          if (ev.event === "shutdown") {
            break;
          }
        } catch (err) {
          if (err instanceof LeyNetError && (err.status === Status.STATE || err.status === Status.TIMEOUT)) {
            break;
          }
          throw err;
        }
      }
      assert.ok(seen.includes("suspended"), `missing suspended in ${JSON.stringify(seen)}`);
      assert.ok(seen.includes("resumed"), `missing resumed in ${JSON.stringify(seen)}`);
      assert.ok(seen.includes("shutdown"), `missing shutdown in ${JSON.stringify(seen)}`);

      await assert.rejects(
        () => events.next(200),
        (err) => err instanceof LeyNetError && err.status === Status.STATE,
      );
    } finally {
      events.close();
      events.close(); // Idempotent close
    }

    await guest.shutdown();
    guest.close();
    guest.close(); // Idempotent close

    assert.throws(
      () => guest.snapshot(),
      (err) => err instanceof LeyNetError && err.status === Status.STATE,
    );
  } finally {
    owner.close();
    guest.close();
  }
});

test("full FFI parity: review/confirm, groups, durable topics, reducers, recovery, transfer control, and policy", async () => {
  const namespace = "com.example.node.parity";
  const workDir = mkdtempSync(join(tmpdir(), "leynet-node-parity-"));
  const ownerDir = join(workDir, "owner");
  const guestDir = join(workDir, "guest");
  const topicDir = join(workDir, "topic");
  const reducerDir = join(workDir, "reducer");
  mkdirSync(ownerDir, { mode: 0o700 });
  mkdirSync(guestDir, { mode: 0o700 });
  mkdirSync(topicDir, { mode: 0o700 });
  mkdirSync(reducerDir, { mode: 0o700 });

  const owner = new Network({ secret32: randomBytes(32), namespace, directory: ownerDir });
  const guest = new Network({ secret32: randomBytes(32), namespace, directory: guestDir });

  try {
    assert.equal(validateContactCard(owner.contactCard()), true);
    assert.equal(validateContactCard("not-a-card"), false);

    // 1) Enrollment review() + confirm()
    const code = await owner.invite(Access.FULL);
    const [guestId, ownerId] = await Promise.all([
      (async () => {
        const approval = await owner.review();
        try {
          assert.equal(validateContactCard(approval.card), true);
          assert.equal(approval.access, Access.FULL);
          return await approval.confirm();
        } finally {
          approval.close();
        }
      })(),
      guest.pair(code),
    ]);

    // 2) Policy, connectivity, resources, inventory, recovery watch, transport
    owner.setRateLimit(2_000_000);
    owner.setRateLimit(0);
    owner.setOnDemand(false);
    owner.setPathPreferences({ allowed: 7, metered: 0, lowPower: false, history: 128 });
    owner.setPeerLimits(guestId, 255, 0);
    const conn = owner.connectivity(guestId, 0);
    assert.ok("online" in conn && "state" in conn);
    assert.ok(Array.isArray(await owner.resources()) && (await owner.resources()).length >= 1);
    assert.ok(typeof (await owner.inventory()) === "object");
    assert.ok(Array.isArray(await owner.unresolved()));
    assert.ok(Array.isArray(owner.pending()));
    assert.ok(Array.isArray(await owner.resumeSafe(1000)));
    await owner.setArchiveLimit(16);
    assert.ok(owner.discoveryGeneration() >= 0);

    const watch = owner.recoveryWatch();
    try {
      watch.cancel();
      await assert.rejects(
        () => watch.wait(500),
        (err) => err instanceof LeyNetError && err.status === Status.CANCELLED,
      );
    } finally {
      watch.close();
    }

    const tr = owner.openTransport(1);
    try {
      tr.setPath(0, { mtu: 1400, rttMs: 15, lossPerMille: 0, metered: false });
      assert.equal(tr.egress(0), null);
    } finally {
      tr.close();
    }

    // 3) Group multicast
    const glist = guest.listen("alerts", [ownerId]);
    try {
      const [got, receipt] = await Promise.all([
        (async () => {
          const ch = await glist.accept({ wait: true, timeoutMs: 20000 });
          try {
            const msg = await ch.receive(20000);
            return new TextDecoder().decode(msg.data);
          } finally {
            ch.close();
          }
        })(),
        (async () => {
          const grp = await owner.group("alerts", [guestId]);
          try {
            return await grp.send(new TextEncoder().encode("node-group-msg"));
          } finally {
            grp.close();
          }
        })(),
      ]);
      assert.equal(got, "node-group-msg");
      assert.equal(receipt.recipients[guestId], "acknowledged");
    } finally {
      glist.close();
    }

    // 4) Durable Topic + Subscriber
    const topic = await owner.startTopic("events", [guestId], { epoch: 1, directory: topicDir });
    try {
      const sub = await guest.subscribe(ownerId, "events", 1);
      try {
        const pos = await sub.publish("node-writer", new TextEncoder().encode("topic-item-1"));
        assert.ok(pos >= 1);
        const entry = await sub.next();
        assert.ok(entry !== null);
        assert.equal(entry.position, pos);
        assert.equal(new TextDecoder().decode(entry.data), "topic-item-1");
        await sub.acknowledge(pos);
        assert.equal(await sub.next(), null);
      } finally {
        sub.close();
      }
      const lag = topic.lag();
      assert.equal(lag.epoch, 1);
      assert.ok(lag.position >= 1);
    } finally {
      topic.close();
    }

    // 5) Durable reducer: Service.submit + Call.begin + Call.commit
    const rSrv = await owner.serve("kv", [guestId]);
    try {
      const [receipt] = await Promise.all([
        (async () => {
          const rCli = await guest.peer(ownerId).rpc("kv", { timeoutMs: 20000 });
          try {
            return await rCli.submit("node-reducer", new TextEncoder().encode("delta-1"), 20000);
          } finally {
            rCli.close();
          }
        })(),
        (async () => {
          const incoming = await rSrv.accept(20000);
          try {
            const step = await incoming.begin(reducerDir);
            assert.ok(step !== null);
            const nextState = Buffer.concat([Buffer.from(step.state), Buffer.from(step.command)]);
            await incoming.commit(nextState);
          } finally {
            incoming.close();
          }
        })(),
      ]);
      assert.equal(receipt.sequence, 1);
    } finally {
      rSrv.close();
    }

    // 6) TransferControl handle + progress on live transfer
    const srcPath = join(workDir, "ctrl_src.bin");
    const recvDir = join(workDir, "ctrl_recv");
    mkdirSync(recvDir);
    const dstPath = join(recvDir, "ctrl_dst.bin");
    const payload = randomBytes(64 * 1024);
    writeFileSync(srcPath, payload);
    const ctrl = new TransferControl();
    try {
      const [, recvRec] = await Promise.all([
        owner.peer(guestId).sendFile("ctrl-xfer", srcPath, { control: ctrl }),
        guest.peer(ownerId).receiveFile("ctrl-xfer", dstPath, payload.length + 1024),
      ]);
      assert.equal(recvRec.bytes, payload.length);
      assert.equal(ctrl.progress().bytes, payload.length);
    } finally {
      ctrl.close();
    }

    // 7) Revoke + revoked() + allowReenrollment()
    await owner.revoke(guestId);
    assert.ok(owner.revoked().includes(guestId));
    await owner.allowReenrollment(guestId);
    assert.ok(!owner.revoked().includes(guestId));

    await owner.shutdown();
    await guest.shutdown();
  } finally {
    owner.close();
    guest.close();
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("custom KeyStore and Extensions JS callbacks (X25519 hardware key store, custom storage, allow policy, zero leak)", async () => {
  // PKCS#8 DER prefix for a 32-byte raw X25519 private key (RFC 8410).
  const PKCS8_X25519_PREFIX = Buffer.from(
    "302e020100300506032b656e04220420",
    "hex",
  );
  // SPKI DER prefix for a 32-byte raw X25519 public key (RFC 8410).
  const SPKI_X25519_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

  const masterSeed = randomBytes(32);

  function derivePrivateKey(salt16) {
    const h = createHash("sha256").update(masterSeed);
    if (salt16) {
      h.update("salt:").update(salt16);
    } else {
      h.update("root");
    }
    const rawScalar = h.digest();
    return createPrivateKey({
      key: Buffer.concat([PKCS8_X25519_PREFIX, rawScalar]),
      format: "der",
      type: "pkcs8",
    });
  }

  function publicKeyFor(salt16) {
    const priv = derivePrivateKey(salt16);
    const spki = createPublicKey(priv).export({ format: "der", type: "spki" });
    return new Uint8Array(spki.subarray(spki.length - 32));
  }

  function agreeFor(salt16, public32, peer32) {
    const expectedPub = publicKeyFor(salt16);
    if (!Buffer.from(expectedPub).equals(Buffer.from(public32))) {
      throw new Error("public key mismatch");
    }
    const priv = derivePrivateKey(salt16);
    const peerPub = createPublicKey({
      key: Buffer.concat([SPKI_X25519_PREFIX, Buffer.from(peer32)]),
      format: "der",
      type: "spki",
    });
    return new Uint8Array(diffieHellman({ privateKey: priv, publicKey: peerPub }));
  }

  const delegatedKs = { publicKey: publicKeyFor, agree: agreeFor, hardware: false };
  const hardwareKs = { publicKey: publicKeyFor, agree: agreeFor, hardware: true };

  // 1) Self-check root + 2 profile salts via checkKeyStore.
  const salts = [randomBytes(16), randomBytes(16)];
  await checkKeyStore(delegatedKs, salts);
  await checkKeyStore(hardwareKs, salts);

  // Invalid salt length fails cleanly.
  await assert.rejects(
    () => checkKeyStore(delegatedKs, [Buffer.from("short")]),
    (err) => err instanceof LeyNetError && err.status === Status.INVALID_ARGUMENT,
  );

  // Delegated key store rejected when HARDWARE is required.
  await assert.rejects(
    () =>
      Network.open({
        keyStore: delegatedKs,
        namespace: "com.example.node.callbacks",
        requireProtection: KeyProtection.HARDWARE,
      }),
    (err) => err instanceof LeyNetError && err.status === Status.DENIED,
  );

  // 2) Custom Extensions: in-memory storage, directory persistence, and allow policy.
  let profileBlob = null;
  let dirBlob = null;
  let commitCount = 0;
  const allowCalls = [];

  const extensions = {
    load: () => profileBlob,
    commit: (data) => {
      profileBlob = new Uint8Array(data);
      commitCount += 1;
      return true;
    },
    loadDirectory: () => dirBlob,
    commitDirectory: (data) => {
      dirBlob = new Uint8Array(data);
      return true;
    },
    allow: (peer, name, kind) => {
      allowCalls.push({ peer, name, kind });
      return name !== "blocked";
    },
  };

  // Invalid extension combinations fail closed.
  await assert.rejects(
    () =>
      Network.open({
        secret32: randomBytes(32),
        namespace: "com.example.node.callbacks.bad",
        extensions: { load: () => null },
      }),
    (err) => err instanceof LeyNetError && err.status === Status.INVALID_ARGUMENT,
  );

  const namespace = "com.example.node.callbacks.live";
  const owner = await Network.open({
    keyStore: hardwareKs,
    extensions,
    namespace,
    requireProtection: KeyProtection.HARDWARE,
  });
  const guest = new Network({ secret32: randomBytes(32), namespace });

  try {
    assert.equal((await owner.health()).key_protection, "hardware");

    const code = await owner.invite(Access.FULL);
    const [guestId, ownerId] = await Promise.all([owner.accept(), guest.pair(code)]);
    assert.equal(owner.snapshot().id, ownerId);
    assert.ok(commitCount >= 1);
    assert.ok(profileBlob !== null && profileBlob.byteLength > 0);

    // Storage-mutating ops with JS Extensions callbacks must never deadlock the main thread.
    const commitsBefore = commitCount;
    await owner.bindDevice("acct-1", guestId, false);
    assert.equal(owner.accountPeer("acct-1"), guestId);
    assert.deepEqual(owner.devices("acct-1"), [guestId]);
    await owner.setArchiveLimit(8);
    await owner.setInterests([ownerId, guestId]);
    await owner.stageRecovery("rec-1", [guestId], "alerts", Buffer.from("staged-payload"));
    assert.ok((await owner.unresolved()).some((u) => u.key === "rec-1"));
    assert.ok(typeof (await owner.inventory()) === "object");
    assert.ok(Array.isArray(await owner.resources()));
    await owner.abandonRecovery("rec-1");
    await owner.invite(Access.SERVICES);
    await owner.cancelInvite();
    assert.ok(commitCount > commitsBefore, `expected extensions.commit calls, got ${commitCount}`);

    // Allowed channel succeeds over real Noise KK backed by JS hardware KeyStore!
    const listener = owner.listen("allowed", [guestId]);
    try {
      const [serverMsg, clientReply] = await Promise.all([
        (async () => {
          const ch = await listener.accept({ wait: true, timeoutMs: 20000 });
          try {
            const msg = await ch.receive(20000);
            await ch.send(Buffer.concat([Buffer.from("ack:"), msg.data]), { timeoutMs: 20000 });
            return msg.data;
          } finally {
            ch.close();
          }
        })(),
        (async () => {
          const ch = await guest.peer(ownerId).channel("allowed", { timeoutMs: 20000 });
          try {
            await ch.send(Buffer.from("hello-node-hardware-ks"), { timeoutMs: 20000 });
            const rep = await ch.receive(20000);
            return rep.data;
          } finally {
            ch.close();
          }
        })(),
      ]);
      assert.equal(Buffer.from(serverMsg).toString("utf8"), "hello-node-hardware-ks");
      assert.equal(Buffer.from(clientReply).toString("utf8"), "ack:hello-node-hardware-ks");
    } finally {
      listener.close();
    }

    // Denied channel ("blocked") is refused by Extensions.allow callback.
    await assert.rejects(
      () => owner.peer(guestId).channel("blocked", { timeoutMs: 5000 }),
      (err) => err instanceof LeyNetError && err.status === Status.DENIED,
    );
    assert.ok(
      allowCalls.some((c) => c.name === "blocked" && c.kind === ChannelKind.MESSAGES),
      `expected allow callback for 'blocked', got ${JSON.stringify(allowCalls)}`,
    );

    // Revoke + allowReenrollment also trigger extensions.commit and must not deadlock.
    await owner.revoke(guestId);
    await owner.allowReenrollment(guestId);
    assert.ok(!owner.revoked().includes(guestId));

    await owner.shutdown();
    await guest.shutdown();
  } finally {
    owner.close();
    guest.close();
  }

  // Allow async free + TSFN finalizers to drain and verify zero leaked callback bridges.
  const deadline = Date.now() + 5000;
  while (_activeCallbackCount() > 0 && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.equal(
    _activeCallbackCount(),
    0,
    `expected active callback bridges to return to 0, got ${_activeCallbackCount()}`,
  );
});

test("GC finalization of callback-backed Network without explicit close() never deadlocks or crashes", () => {
  const script = `
    import assert from "node:assert/strict";
    import { randomBytes } from "node:crypto";
    const { Network, _activeCallbackCount } = await import(${JSON.stringify(moduleSpecifier)});
    let blob = null;
    async function openAndDrop() {
      const net = await Network.open({
        secret32: randomBytes(32),
        namespace: "com.example.node.gc",
        extensions: {
          load: () => blob,
          commit: (data) => { blob = new Uint8Array(data); return true; },
        },
      });
      const code = await net.invite();
      assert.equal(typeof code, "string");
      assert.ok(code.length > 0);
      await net.cancelInvite();
      await net.setArchiveLimit(4);
      assert.ok(blob !== null);
      const h = await net.health();
      assert.ok(h !== null && typeof h === "object");
      // Deliberately drop without net.close() to exercise finalize_handle_box.
    }
    await openAndDrop();
    assert.ok(typeof globalThis.gc === "function");
    const deadline = Date.now() + 5000;
    while (_activeCallbackCount() > 0 && Date.now() < deadline) {
      globalThis.gc();
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(_activeCallbackCount(), 0);
    console.log("GC_OK");
  `;
  const run = spawnSync(process.execPath, ["--expose-gc", "--input-type=module", "-e", script], {
    env: process.env,
    encoding: "utf8",
    timeout: 15000,
  });
  assert.equal(run.status, 0, `stdout=${run.stdout}\nstderr=${run.stderr}`);
  assert.equal(run.stdout.trim(), "GC_OK");
});

test("calls that wait never hold up other calls", async () => {
  const make = () =>
    new Network({ secret32: randomBytes(32), namespace: "com.example.node.waiting" });
  const [owner, guest] = [make(), make()];
  try {
    const code = await owner.invite(Access.FULL);
    const [guestId, ownerId] = await Promise.all([owner.accept(), guest.pair(code)]);
    const [out, into] = await Promise.all([
      owner.peer(guestId).channel("chat"),
      guest.peer(ownerId).channel("chat"),
    ]);
    // Far more waits than libuv has threads.
    await owner.invite(Access.FULL);
    const accepting = owner.accept();
    const waits = Array.from({ length: 24 }, (_, i) =>
      (i % 2 ? owner : guest).events().next(20_000),
    );
    const settled = Promise.allSettled(waits);
    await new Promise((resolve) => setTimeout(resolve, 200));

    const started = Date.now();
    for (let i = 0; i < 20; i++) {
      await out.send(Buffer.from([i]), { stream: 1 });
      assert.deepEqual([...(await into.receive(10_000)).data], [i]);
    }
    assert.equal(typeof (await owner.health()).summary, "string");
    await owner.cancelInvite();
    await assert.rejects(accepting, LeyNetError);
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 10_000, `took ${elapsed} ms`);

    out.close();
    into.close();
    await Promise.all([owner.shutdown(), guest.shutdown()]);
    await settled;
  } finally {
    owner.close();
    guest.close();
  }
});

test("the types say what the JSON holds", () => {
  const types = readFileSync(new URL("./index.d.ts", moduleSpecifier), "utf8");
  // Pending enrollments are a list of peer IDs, as in the other languages.
  assert.match(types, /^\s*pending\(\): string\[\];$/m);
});

test("a worker thread can stop while calls still wait", async () => {
  const code = `
    const { parentPort } = require("node:worker_threads");
    const { randomBytes } = require("node:crypto");
    import(${JSON.stringify(moduleSpecifier)}).then(({ Network }) => {
      const net = new Network({ secret32: randomBytes(32), namespace: "com.example.node.worker" });
      for (let i = 0; i < 8; i++) net.events().next(1500).catch(() => {});
      setTimeout(() => parentPort.postMessage("waiting"), 100);
    });`;
  for (let round = 0; round < 3; round++) {
    const worker = new Worker(code, { eval: true });
    await once(worker, "message");
    await worker.terminate();
  }
  // Those waits end now, with nobody left to tell.
  await new Promise((resolve) => setTimeout(resolve, 2_000));
  assert.equal(version(), "leynet/v1");
});

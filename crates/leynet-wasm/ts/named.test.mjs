/** Named channels between two browser clients. */
import assert from "node:assert/strict";
import test, { mock } from "node:test";

import { LeyNetWasmError } from "../dist/index.js";
import { Relay, both, client, connectedPair, content, pause, same, text } from "./harness.mjs";

const code = (expected) => (err) => {
  assert.ok(err instanceof LeyNetWasmError, String(err));
  assert.equal(err.machineCode, expected);
  return true;
};

test("Messages arrive in both directions, once and in order, and are confirmed", async (t) => {
  const { toBob, toAlice } = await connectedPair(t);
  const [a, b] = await both(toBob, toAlice, "documents");
  const messages = [0, 1, 1200, 1201, 65_535, 65_536, 65_536, 65_536, 65_536, 7].map(content);
  for (const [from, to] of [
    [a, b],
    [b, a],
  ]) {
    const sent = messages.map((message) => from.send(message));
    for (const message of messages) same((await to.receive()).payload, message);
    await Promise.all(sent);
  }
  assert.equal(text(await a.send("to b", { streamId: 16 }).then(() => b.receive())), "to b");

  // What arrived before the end can still be read.
  await Promise.all([a.send("last"), a.send("words")]);
  a.close();
  a.close();
  const rest = [];
  for await (const message of b) rest.push(text(message));
  assert.deepEqual(rest, ["last", "words"]);
  for (const channel of [a, b]) {
    await assert.rejects(channel.send("late"), code("state"));
    await assert.rejects(channel.receive(), code("state"));
  }
  // The name is free again.
  const [again, other] = await both(toBob, toAlice, "documents");
  await again.send("once more");
  assert.equal(text(await other.receive()), "once more");
});

test("A message that cannot be sent fails alone", async (t) => {
  const { toBob, toAlice } = await connectedPair(t);
  const [a, b] = await both(toBob, toAlice, "documents");
  // The first ones fill the channel, so that the others wait here.
  const good = Array.from({ length: 9 }, (_, n) => content(65_536, n));
  const sending = [...good.map((message) => a.send(message))];
  const refused = [a.send(new Uint8Array(65_537)), a.send("x", { streamId: 17 })];
  sending.push(a.send("after"));
  const results = await Promise.allSettled(refused);
  for (const message of good) same((await b.receive()).payload, message);
  assert.equal(text(await b.receive()), "after");
  await Promise.all(sending);
  for (const { reason } of results) code("packet")(reason);
});

test("A slow reader makes the sender wait, and the memory stays bounded", async (t) => {
  const { toBob, toAlice } = await connectedPair(t);
  const [a, b] = await both(toBob, toAlice, "documents");
  let confirmed = 0;
  const count = 80;
  const sent = Promise.all(
    Array.from({ length: count }, (_, n) => a.send(content(65_536, n)).then(() => confirmed++)),
  );
  // Nobody reads. Wait until nothing more arrives.
  for (let before = -1; before !== confirmed; await pause(400)) before = confirmed;
  assert.ok(confirmed >= 32 && confirmed <= 55, `${confirmed} messages were taken`);
  for (let n = 0; n < count; n++) same((await b.receive()).payload, content(65_536, n));
  await sent;
});

test("A connection that breaks delays messages and loses none", async (t) => {
  const { toBob, toAlice, relay } = await connectedPair(t);
  const [a, b] = await both(toBob, toAlice, "documents");
  for (let round = 0; round < 3; round++) {
    relay.cut();
    const sent = [a.send(`a${round}`), b.send(`b${round}`)];
    assert.equal(text(await b.receive()), `a${round}`);
    assert.equal(text(await a.receive()), `b${round}`);
    await Promise.all(sent);
  }
});

test("A peer that crashed can come back, and a message without receipt is uncertain", async (t) => {
  const { alice, toBob, toAlice, relay, crash } = await connectedPair(t);
  const [idle, first] = await both(toBob, toAlice, "idle");
  const [busy] = await both(toBob, toAlice, "busy");
  await idle.send("before");
  assert.equal(text(await first.receive()), "before");
  await busy.send("confirmed");

  relay.loses = () => true;
  const lost = assert.rejects(busy.send("lost"), code("delivery_uncertain"));
  const second = await crash();
  relay.loses = () => false;

  // The idle channel goes on with the new client. The other one cannot know.
  const theirs = second.peer(alice.id);
  const reopening = theirs.channel("busy");
  const reopened = await theirs.channel("idle");
  await lost;
  await assert.rejects(busy.send("more"), code("state"));
  await idle.send("after");
  assert.equal(text(await reopened.receive()), "after");
  await reopened.send("answer");
  assert.equal(text(await idle.receive()), "answer");
  // Opened again, it starts anew.
  const again = await toBob.channel("busy");
  await again.send("anew");
  assert.equal(text(await (await reopening).receive()), "anew");

  // Every end that the client itself makes is told to those who wait.
  relay.loses = () => true;
  const ends = [
    assert.rejects(idle.receive(), code("state")),
    assert.rejects(idle.send("unheard"), code("delivery_uncertain")),
  ];
  alice.close();
  await Promise.all(ends);
  assert.throws(() => alice.openNamedChannel({ peerId: second.id, name: "x" }), /closed/);
});

test("Streams of one name and kinds of channels do not mix", async (t) => {
  const { toBob, toAlice } = await connectedPair(t);
  const options = [
    {},
    { kind: "service" },
    { kind: "stream", stream: 1 },
    { kind: "stream", stream: 0xffff_ffff },
  ];
  const pairs = await Promise.all(options.map((one) => both(toBob, toAlice, "same", one)));
  await Promise.all(pairs.map(([a], n) => a.send(`message ${n}`)));
  for (const [n, [, b]] of pairs.entries()) assert.equal(text(await b.receive()), `message ${n}`);
  // The end of one is not the end of the others.
  pairs[2][0].close();
  await assert.rejects(pairs[2][1].receive(), code("state"));
  await pairs[3][1].send("still here");
  assert.equal(text(await pairs[3][0].receive()), "still here");
});

test("Updates may get lost, but never come late or in the wrong order", async (t) => {
  const { toBob, toAlice, relay } = await connectedPair(t);
  // The relay keeps the order, so what was sent before this has arrived as well.
  const [fence] = await both(toBob, toAlice, "fence");
  for (const kind of ["datagram", "sequenced", "latest"]) {
    const [a, b] = await both(toBob, toAlice, "cursor", { kind });
    const read = async () => {
      await fence.send("everything before this has arrived");
      const updates = [];
      while (true) {
        const next = await b.receive(1).catch(() => null);
        if (!next) return updates;
        updates.push(text(next));
      }
    };
    await Promise.all(["1", "2", "3"].map((update) => a.send(update)));
    assert.deepEqual(await read(), kind === "latest" ? ["3"] : ["1", "2", "3"], kind);

    // Nobody repeats a lost one.
    relay.loses = () => true;
    await a.send("lost");
    relay.loses = () => false;
    await a.send("next");
    assert.deepEqual(await read(), ["next"]);

    // They change places on the way.
    relay.held = [];
    await a.send("older");
    await a.send("newer");
    await pause(20);
    relay.held.reverse();
    relay.release();
    const expected = kind === "datagram" ? ["newer", "older"] : ["newer"];
    assert.deepEqual(await read(), expected);

    await a.send(new Uint8Array(1200));
    assert.equal((await b.receive()).payload.byteLength, 1200);
    await assert.rejects(a.send(new Uint8Array(1201)), code("packet"));
  }
});

test("An update expires on its way and while nobody reads it", async (t) => {
  const { toBob, toAlice, relay } = await connectedPair(t);
  const [a, b] = await both(toBob, toAlice, "cursor", { kind: "datagram", ttlMs: 150 });
  await a.send("in time");
  const message = await b.receive();
  assert.equal(text(message), "in time");
  assert.ok(message.expiresAtMs > Date.now() - 1000 && message.expiresAtMs <= Date.now() + 150);

  relay.held = [];
  await a.send("on its way");
  await pause(200);
  relay.release();
  await a.send("unread");
  await pause(200);
  await a.send("fresh");
  assert.equal(text(await b.receive()), "fresh");
});

test("Updates for a peer that is away do not pile up", async (t) => {
  const { alice, bob, toBob, toAlice, relay } = await connectedPair(t);
  const kinds = { latest: 1, sequenced: 16 };
  const channels = {};
  for (const kind of Object.keys(kinds)) {
    channels[kind] = await both(toBob, toAlice, "cursor", { kind });
  }
  // Half a minute without a word, and the other device counts as away.
  relay.loses = () => true;
  const { now } = Date;
  let ahead = 0;
  t.mock.method(Date, "now", () => now() + ahead);
  ahead = 31_000;
  assert.ok(!alice.isPeerLive(bob.id));

  const left = new Map(Object.values(channels).map(([a]) => [a.channelId, []]));
  const { sendMessage } = alice;
  t.mock.method(alice, "sendMessage", (...args) => {
    sendMessage.apply(alice, args);
    left.get(args[2]).push(text(args[3]));
  });
  const sent = Object.values(channels).map(([a]) =>
    Promise.all(Array.from({ length: 100 }, (_, n) => a.send(String(n)))),
  );
  relay.loses = () => false;
  await Promise.all(sent);
  for (const [kind, count] of Object.entries(kinds)) {
    const [a, b] = channels[kind];
    const newest = Array.from({ length: count }, (_, n) => String(100 - count + n));
    assert.deepEqual(left.get(a.channelId), newest, kind);
    // The other end may start over at this moment, and then these are lost.
    let heard = null;
    while (heard !== "again") {
      await a.send("again");
      heard = await b.receive(50).then(text, () => null);
    }
  }
});

test("A file arrives whole, continues where it stopped, and can fail", async (t) => {
  const { toBob, toAlice } = await connectedPair(t);
  for (const size of [0, 1, 65_536, 300_001]) {
    const data = content(size, size);
    const [receipt, file] = await Promise.all([
      toBob.sendFile("report", data),
      toAlice.receiveFile("report", { maxBytes: 300_001 }),
    ]);
    same(file.data, data);
    assert.deepEqual([receipt.bytes, receipt.resumedFrom], [size, 0]);
  }
  const data = content(300_001, 5);

  // The source breaks off in the middle. Both sides hear of it.
  const kept = [];
  const broken = {
    size: data.byteLength,
    sha256: (await import("node:crypto")).createHash("sha256").update(data).digest("hex"),
    async *openStream() {
      yield data.subarray(0, 200_000);
      throw new Error("the disk is gone");
    },
  };
  const [sent, received] = await Promise.allSettled([
    toBob.sendFile("report", broken),
    toAlice.receiveFile("report", {
      maxBytes: data.byteLength,
      onChunk: (chunk) => void kept.push(chunk.slice()),
    }),
  ]);
  assert.match(String(sent.reason), /the disk is gone/);
  assert.equal(received.status, "rejected");
  const prefix = Buffer.concat(kept);
  assert.ok(prefix.byteLength >= 65_536 && prefix.byteLength < data.byteLength);

  const [receipt, file] = await Promise.all([
    toBob.sendFile("report", data),
    toAlice.receiveFile("report", {
      maxBytes: data.byteLength,
      existingPrefix: new Uint8Array(prefix),
    }),
  ]);
  same(file.data, data);
  assert.deepEqual([receipt.resumedFrom, file.resumedFrom], [prefix.byteLength, prefix.byteLength]);

  // One that is too large for the receiver.
  const results = await Promise.allSettled([
    toBob.sendFile("report", data),
    toAlice.receiveFile("report", { maxBytes: 1000 }),
  ]);
  assert.deepEqual(
    results.map((result) => result.status),
    ["rejected", "rejected"],
  );
});

test("Calls stream their replies, fail alone, and find a service that came back", async (t) => {
  const { alice, toBob, toAlice, crash } = await connectedPair(t);
  const cancelled = [];
  const handler = async (call) => {
    const [what, count] = text(call.body).split(" ");
    if (what === "fail") throw new Error("no");
    if (what === "wait") {
      while (!call.cancelled) await pause(5);
      cancelled.push(call.callId);
      return;
    }
    for (let n = 0; n < Number(count); n++) await call.chunk(content(5000, n));
  };
  const server = toAlice.serve("history", handler);
  assert.throws(() => toAlice.serve("history", handler), code("state"));
  const history = await toBob.serviceClient("history");

  // More pages than fit into the window of one call, in several calls at once.
  const replies = await Promise.all(
    Array.from({ length: 8 }, async () => (await history.call("count 40")).collect()),
  );
  for (const pages of replies) {
    assert.equal(pages.length, 40);
    pages.forEach((page, n) => same(page, content(5000, n)));
  }
  await assert.rejects((await history.call("fail")).collect(), /remote RPC handler failed/);
  const waiting = await history.call("wait");
  const stopped = assert.rejects(waiting.next(), /cancelled/);
  waiting.cancel();
  await stopped;
  while (cancelled.length === 0) await pause(5);
  await assert.rejects((await history.call("wait", 50)).next(), /timed out/);

  // The service ends, and a call that is running ends with it.
  const lost = assert.rejects((await history.call("wait")).collect(), /closed/);
  server.close();
  await lost;
  await assert.rejects(history.call("count 1", 200), code("unavailable"));
  toAlice.serve("history", handler);
  assert.equal((await (await history.call("count 3")).collect()).length, 3);

  // The other device crashes and starts again. A call that hears nothing asks
  // whether it is still known there, and ends if not.
  const running = assert.rejects((await history.call("wait", 60_000)).collect(), /state|uncertain/);
  const second = await crash();
  second.peer(alice.id).serve("history", handler);
  await running;
  assert.equal((await (await history.call("count 20", 30_000)).collect()).length, 20);

  const last = assert.rejects((await history.call("wait")).collect(), /closed/);
  history.close();
  await last;
  await assert.rejects(history.call("count 1"), /closed/);
});

test("A name that the peer does not open is given up, and wrong names are refused", async (t) => {
  const { alice, toBob, toAlice } = await connectedPair(t);
  const alone = [{}, { kind: "latest", passive: true }];
  await Promise.all(
    alone.map((options) =>
      assert.rejects(toBob.channel("nobody", { timeoutMs: 100, ...options }), code("unavailable")),
    ),
  );
  // It does not stay reserved.
  await both(toBob, toAlice, "nobody");
  await assert.rejects(toBob.channel("nobody"), code("state"));

  // Two passive ends wait for each other. An active one finds them.
  const waiting = toBob.channel("quiet", { passive: true });
  const early = await Promise.race([waiting, pause(200)]);
  assert.equal(early, undefined);
  const active = await toAlice.channel("quiet");
  await active.send("hello");
  assert.equal(text(await (await waiting).receive()), "hello");

  const wrong = [
    ["", {}],
    ["with space", {}],
    ["é", {}],
    ["n".repeat(129), {}],
    ["name", { stream: 1 }],
    ["name", { kind: "stream" }],
    ["name", { kind: "stream", stream: 0 }],
    ["name", { ttlMs: 5 }],
    ["name", { kind: "latest", ttlMs: 86_400_001 }],
    ["name", { kind: "unknown" }],
  ];
  for (const [name, options] of wrong) {
    await assert.rejects(toBob.channel(name, options), LeyNetWasmError, JSON.stringify([name, options]));
  }
  await assert.rejects(alice.peer("0123456789abcdef").channel("name"), code("no_route"));
  await both(toBob, toAlice, "n".repeat(128));
});

test("A page whose timers stand still stays connected and goes on with a large file", async (t) => {
  // Browsers give a hidden page a timer every second, and later every minute.
  mock.timers.enable({ apis: ["setTimeout", "setInterval"] });
  t.after(() => mock.timers.reset());
  const relay = new Relay({ delayMs: 5 });
  let ready = false;
  const connecting = connectedPair(t, relay).finally(() => (ready = true));
  while (!ready) {
    mock.timers.tick(25);
    await pause(1);
  }
  const { alice, bob, toBob, toAlice } = await connecting;

  // One minute in which only the other side has timers. Its heartbeats are news.
  const { now } = Date;
  let ahead = 0;
  t.mock.method(Date, "now", () => now() + ahead);
  for (let beat = 0; beat < 12; beat++) {
    ahead += 5_000;
    bob.pumpTick();
    await pause(40);
    assert.ok(bob.isPeerLive(alice.id) && alice.isPeerLive(bob.id), `after ${ahead} ms`);
  }

  const data = content(3 * 1024 * 1024, 3);
  const [receipt, file] = await Promise.all([
    toBob.sendFile("video", data),
    toAlice.receiveFile("video", { maxBytes: data.byteLength }),
  ]);
  assert.equal(receipt.bytes, data.byteLength);
  same(file.data, data);
  assert.equal(relay.overloads, 0);
});

test("Nobody can use a name without being a contact", async (t) => {
  const { bob, toAlice, relay } = await connectedPair(t);
  // It knows the other client, but that one does not know it.
  const stranger = await client(t, relay, bob);
  await Promise.all(
    [stranger.peer(bob.id), toAlice].map((peer) =>
      assert.rejects(peer.channel("documents", { timeoutMs: 300 }), code("unavailable")),
    ),
  );
});

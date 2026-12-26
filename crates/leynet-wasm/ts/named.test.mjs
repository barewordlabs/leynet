/** Named channels between two browser clients. */
import assert from "node:assert/strict";
import test, { mock } from "node:test";

import { LeyNetWasmError, ServiceClient, generateIdentity } from "../dist/index.js";
import {
  Relay,
  both,
  client,
  connectedPair,
  content,
  loadWasm,
  pause,
  same,
  text,
} from "./harness.mjs";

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
  while (confirmed < 32) await pause(10);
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
  // The clock jumps, so that this does not depend on how fast the computer is.
  const { now } = Date;
  let ahead = 0;
  t.mock.method(Date, "now", () => now() + ahead);
  const [a, b] = await both(toBob, toAlice, "cursor", { kind: "datagram", ttlMs: 3000 });
  await a.send("in time");
  const message = await b.receive();
  assert.equal(text(message), "in time");
  assert.ok(message.expiresAtMs > Date.now() - 3000 && message.expiresAtMs <= Date.now() + 3000);

  relay.held = [];
  await a.send("on its way");
  ahead += 3500;
  relay.release();
  await a.send("unread");
  await pause(50);
  ahead += 3500;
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
  let arrived;
  const something = new Promise((resolve) => (arrived = resolve));
  const broken = {
    size: data.byteLength,
    sha256: (await import("node:crypto")).createHash("sha256").update(data).digest("hex"),
    async *openStream() {
      yield data.subarray(0, 200_000);
      await something;
      throw new Error("the disk is gone");
    },
  };
  const [sent, received] = await Promise.allSettled([
    toBob.sendFile("report", broken),
    toAlice.receiveFile("report", {
      maxBytes: data.byteLength,
      onChunk: (chunk) => {
        kept.push(chunk.slice());
        arrived();
      },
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
  // The same with a part that is read in pieces.
  const pieces = {
    length: prefix.byteLength,
    async *openStream() {
      for (let at = 0; at < prefix.byteLength; at += 10_000) yield prefix.subarray(at, at + 10_000);
    },
  };
  const [, again] = await Promise.all([
    toBob.sendFile("report", data),
    toAlice.receiveFile("report", { maxBytes: data.byteLength, existingPrefix: pieces }),
  ]);
  same(again.data, data);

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

/** What this resolves to. Fails if that takes too long, for example because it hangs. */
const within = (ms, work, what) =>
  Promise.race([
    work,
    pause(ms).then(() => {
      throw new Error(`${what} takes too long`);
    }),
  ]);

test("Nobody overhears a named channel, or takes a message away from it", async (t) => {
  const { alice, bob, toBob, toAlice } = await connectedPair(t);
  const overheard = [];
  bob.onMessage((msg) => overheard.push(text(msg)));
  const stop = bob.onMessage(
    (msg) => overheard.push(text(msg)),
    (msg) => msg.peerId === alice.id,
  );
  const waiting = [bob.nextMessage(), bob.nextMessage((msg) => msg.peerId === alice.id)];

  const [a, b] = await both(toBob, toAlice, "documents");
  await a.send("for the channel");
  assert.equal(text(await b.receive()), "for the channel");
  toAlice.serve("clock", (call) => call.respond("noon"));
  const clock = await toBob.serviceClient("clock");
  assert.deepEqual((await (await clock.call("now")).collect()).map(text), ["noon"]);
  assert.deepEqual(overheard, []);

  // The ones who wait get the next message of a raw channel.
  alice.grantScope(bob.id, 7);
  bob.grantScope(alice.id, 7);
  alice.openChannel(bob.id, 7, 1);
  for (const word of ["one", "two"]) alice.sendMessage(bob.id, 7, 1, word);
  assert.deepEqual((await Promise.all(waiting)).map(text), ["one", "two"]);
  assert.deepEqual(overheard, ["one", "one", "two", "two"]);

  // Without a reader of its own, a named channel is for those who ask for it.
  stop();
  const opened = new Promise((resolve) => alice.onEvent(({ type }) => type === "channel_opened" && resolve()));
  const mine = alice.openNamedChannel({ peerId: bob.id, name: "low-level" });
  const theirs = bob.openNamedChannel({ peerId: alice.id, name: "low-level" });
  await opened;
  const onIt = (msg) => msg.scope === 0 && msg.channelId === theirs;
  for (const word of ["three", "four"]) alice.sendMessage(bob.id, 0, mine, word);
  await alice.delivered(mine);
  await assert.rejects(bob.nextMessage(undefined, 50), /timed out/);
  for (const word of ["three", "four"]) assert.equal(text(await bob.nextMessage(onIt)), word);
  assert.equal(overheard.length, 4);
});

test("A file that begins at once arrives although the application reads everything", async (t) => {
  const { alice, bob, toBob, toAlice, relay } = await connectedPair(t);
  // The end with the higher ID is ready first, so it sends the file.
  const [from, to, receiver] =
    alice.id > bob.id ? [alice, toBob, [bob, toAlice]] : [bob, toAlice, [alice, toBob]];
  const [reader, source] = receiver;
  reader.onMessage(() => {}, (msg) => msg.peerId === from.id);
  reader.onMessage(() => {});
  // The last packet of the opening and the first one of the file arrive together.
  const stop = from.onEvent((event) => {
    if (event.type !== "channel_opened") return;
    stop();
    relay.held = [];
    setTimeout(() => relay.release(), 30);
  });
  const data = content(100_000, 4);
  const [receipt, file] = await within(
    10_000,
    Promise.all([
      to.sendFile("photo", data),
      source.receiveFile("photo", { maxBytes: data.byteLength }),
    ]),
    "the file",
  );
  assert.equal(receipt.bytes, data.byteLength);
  same(file.data, data);
});

test("What the peer confirmed stays confirmed after the channel has ended", async (t) => {
  const { alice, toBob, toAlice, relay } = await connectedPair(t);
  const [a, b] = await both(toBob, toAlice, "documents");
  const id = a.channelId;
  for (const message of ["one", "two"]) alice.sendMessage(a.peerId, 0, id, message);
  await alice.delivered(id);
  relay.loses = () => true;
  alice.sendMessage(a.peerId, 0, id, "lost");
  await assert.rejects(within(50, alice.delivered(id), "it"), /too long/);
  a.close();
  relay.loses = () => false;

  assert.equal(alice.messagesSent(id), 3);
  for (const count of [0, 1, 2]) await alice.delivered(id, count);
  await assert.rejects(alice.delivered(id, 3), code("delivery_uncertain"));
  await assert.rejects(alice.delivered(id), code("delivery_uncertain"));
  await assert.rejects(alice.delivered(id + 1000), code("delivery_uncertain"));
  b.close();

  // The same if the peer ends it right after its receipt.
  const [c, d] = await both(toBob, toAlice, "documents");
  const sent = c.send("kept");
  await d.receive();
  d.close();
  await sent;
  await assert.rejects(c.receive(), code("state"));
  await alice.delivered(c.channelId, 1);
});

test("A call that ended before it was sent never reaches the service", async (t) => {
  const { toBob, toAlice, relay } = await connectedPair(t);
  const heard = [];
  toAlice.serve("payments", async (call) => {
    if (call.body.byteLength < 100) heard.push(text(call.body));
    await call.respond("done");
  });
  const payments = await toBob.serviceClient("payments");
  const pay = async (what, timeoutMs) => (await payments.call(what, timeoutMs)).collect();
  await pay("first");

  // Nothing is confirmed meanwhile. These need more room than a channel ever has then.
  relay.held = [];
  const large = Array.from({ length: 8 }, () => pay(new Uint8Array(65_000)));
  await assert.rejects(pay("timed out", 50), /timed out/);
  const cancelled = await payments.call("cancelled");
  const unread = await payments.call("nobody waits for its reply", 50);
  cancelled.cancel();
  await pause(100);
  const kept = pay("kept");
  relay.release();
  for (const reply of [...large, kept]) assert.deepEqual((await reply).map(text), ["done"]);
  await pay("last");
  // Calls arrive in order, so nothing else can follow.
  assert.deepEqual(heard, ["first", "kept", "last"]);
  await assert.rejects(unread.next(), /timed out/);
});

test("A receiver says how much it has before it reads that", async (t) => {
  const { toBob, toAlice } = await connectedPair(t);
  const data = content(200_000, 6);
  const digest = (await import("node:crypto")).createHash("sha256").update(data).digest("hex");
  const kept = 150_000;
  let answered;
  const answer = new Promise((resolve) => (answered = resolve));
  const source = {
    size: data.byteLength,
    sha256: digest,
    async *openStream(offset) {
      // The first time it reads what the receiver says that it has.
      answered();
      yield data.subarray(offset);
    },
  };
  const existingPrefix = {
    length: kept,
    async *openStream() {
      // A large part takes minutes. The sender does not wait that long.
      await answer;
      yield data.subarray(0, kept);
    },
  };
  const received = [];
  const onChunk = (chunk) => void received.push(chunk.slice());
  const [receipt, file] = await within(
    10_000,
    Promise.all([
      toBob.sendFile("video", source),
      toAlice.receiveFile("video", { maxBytes: data.byteLength, existingPrefix, onChunk }),
    ]),
    "the file",
  );
  assert.deepEqual([receipt.resumedFrom, file.resumedFrom, file.sha256Hex], [kept, kept, digest]);
  same(new Uint8Array(Buffer.concat(received)), data.subarray(kept));

  // A part that is not from this file is still refused.
  const wrong = { length: kept, openStream: async function* () { yield content(kept, 7); } };
  const results = await Promise.allSettled([
    toBob.sendFile("video", source),
    toAlice.receiveFile("video", { maxBytes: data.byteLength, existingPrefix: wrong, onChunk }),
  ]);
  assert.deepEqual(results.map(({ status }) => status), ["rejected", "rejected"]);
  assert.match(String(results[1].reason), /prefix SHA-256 mismatch/);
});

test("A service client goes on after an attempt that failed late", async (t) => {
  const { alice, bob, toAlice } = await connectedPair(t);
  const service = new ServiceClient(alice, bob.id, "late");
  const first = service.call("one");
  // Another part of the application calls as soon as it hears of the end.
  let second;
  alice.onEvent((event) => {
    if (event.type === "channel_closed") second ??= service.call("two");
  });
  alice.closeChannel(bob.id, 0, service.channelId);
  await assert.rejects(first, code("unavailable"));
  toAlice.serve("late", (call) => call.respond(call.body));
  assert.deepEqual((await (await second).collect()).map(text), ["two"]);
  assert.deepEqual((await (await service.call("three")).collect()).map(text), ["three"]);
});

test("A call that nobody reads ends at its time limit", async (t) => {
  const { alice, bob, toAlice } = await connectedPair(t);
  let ended;
  const answered = new Promise((resolve) => (ended = resolve));
  toAlice.serve("log", async (call) => {
    if (text(call.body) !== "unread") return call.respond(call.body);
    try {
      while (true) await call.chunk("line");
    } catch (error) {
      ended(error);
    }
  });
  const service = new ServiceClient(alice, bob.id, "log");
  const unread = await service.call("unread", 1000);
  // The server hears of it, although this side still keeps the call.
  assert.match(String(await within(10_000, answered, "the end at the server")), /cancelled/i);
  // What has arrived can still be read. Then it is clear that the rest is missing.
  for (let n = 0; n < 16; n++) assert.equal(text(await unread.next()), "line");
  await assert.rejects(unread.next(), /timed out/);
  assert.deepEqual((await (await service.call("next")).collect()).map(text), ["next"]);
});

const MIB = 1024 * 1024;

/** Both clients send more updates than may go at any time, until the test ends. */
async function flood(t, relay) {
  // This runs before the clients close, since it is the first one.
  let stop;
  t.after(() => stop?.());
  const { toBob, toAlice } = await connectedPair(t, relay);
  const ends = await both(toBob, toAlice, "frames", { kind: "datagram" });
  const seen = [0, 0];
  const update = new Uint8Array(1200);
  let sending = true;
  const readers = ends.map(async (end, side) => {
    for await (const { payload } of end) seen[side] += payload.byteLength;
  });
  const writers = ends.map(async (end) => {
    for (; sending; await pause(10)) for (let n = 0; n < 40; n++) await end.send(update);
  });
  stop = async () => {
    sending = false;
    await Promise.all(writers);
    ends.forEach((end) => end.close());
    await Promise.all(readers);
  };
  return {
    seen,
    /** Waits until so much more has arrived on both sides. */
    async more(bytes, what) {
      const goals = seen.map((so_far) => so_far + bytes);
      const arriving = (async () => {
        while (seen.some((so_far, side) => so_far < goals[side])) await pause(10);
      })();
      await within(15_000, arriving, what);
    },
  };
}

test("What piles up while the network stands still does not overload the relay", async (t) => {
  const relay = new Relay({ delayMs: 5, bytesPerSecond: MIB });
  const { more } = await flood(t, relay);
  await more(MIB / 2, "what comes first");
  for (const ms of [1200, 2500]) {
    await relay.stall(ms);
    // Neither side waits for the other one.
    await more(1.5 * MIB, `what comes after ${ms} ms`);
  }
  assert.equal(relay.overloads, 0, "the relay ended the connection");
});

test("Parallel uploads survive a network that stands still for a moment", async (t) => {
  const relay = new Relay({ delayMs: 20, bytesPerSecond: MIB });
  const { toBob, toAlice } = await connectedPair(t, relay);
  const data = content(MIB / 4, 8);
  let arrived = 0;
  const transfers = Array.from({ length: 8 }, (_, n) =>
    Promise.all([
      toBob.sendFile(`file-${n}`, data),
      toAlice.receiveFile(`file-${n}`, {
        maxBytes: data.byteLength,
        onChunk: (chunk) => void (arrived += chunk.byteLength),
      }),
    ]),
  );
  const all = Promise.all(transfers);
  all.catch(() => {});
  while (arrived < MIB / 2) await pause(5);
  await relay.stall(1000);
  for (const [receipt] of await all) assert.equal(receipt.bytes, data.byteLength);
  assert.equal(relay.overloads, 0, "the relay ended the connection");
});

test("A client gives up a relay that falls silent", async (t) => {
  const relay = new Relay({ bytesPerSecond: MIB });
  const { seen, more } = await flood(t, relay);
  await more(MIB / 4, "what comes first");
  assert.equal(relay.connections, 2);
  // Sending stops before the relay might have to read too much at once.
  relay.silence();
  for (let before = [-1]; `${before}` !== `${seen}`; await pause(400)) before = [...seen];
  assert.equal(relay.connections, 2);
  const { now } = performance;
  t.mock.method(performance, "now", () => now.call(performance) + 16_000);
  await more(MIB / 4, "what comes over a new connection");
  assert.ok(relay.connections >= 4);
  assert.equal(relay.overloads, 0);
});

test("A relay that does not know echoes still works", async (t) => {
  const over = async (echoes, bytes) => {
    const relay = new Relay({ bytesPerSecond: MIB });
    relay.echoes = echoes;
    const { more } = await flood(t, relay);
    // There is only the pace, which keeps some distance to the limit.
    await more(bytes, `what comes over a relay that would ${echoes} them`);
    assert.ok(relay.connections <= 10, `${relay.connections} connections`);
    assert.equal(relay.overloads, 0);
  };
  await Promise.all([over("ignore", 1.5 * MIB), over("close", MIB / 4)]);
});

test("A limit that no meeting point can have is refused", async (t) => {
  const stranger = generateIdentity(await loadWasm());
  for (const bytesPerSecond of [0, 16_383, 268_435_457, Number.POSITIVE_INFINITY, Number.NaN]) {
    const relay = new Relay({ bytesPerSecond });
    await assert.rejects(client(t, relay, stranger), /must be from 16384 to 268435456/);
  }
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

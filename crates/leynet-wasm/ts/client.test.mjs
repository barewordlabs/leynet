/**
 * What the client promises beside its named channels: raw channels, the direct path over
 * WebRTC, pairing, and waiting. Two clients share a relay inside this process.
 */
import assert from "node:assert/strict";
import test from "node:test";

import {
  DatagramChannel,
  LeyNetWebClient,
  WebRTCDataChannelCarrier,
  WebRTCSignaling,
  endpointToWebSocketUrl,
  generateIdentity,
} from "../dist/index.js";
import {
  both,
  connectedPair,
  content,
  loadWasm,
  passIssuer,
  pause,
  same,
  startMeetingPoint,
  startProxy,
  startWorker,
  text,
} from "./harness.mjs";

const SCOPE = 7;
const CHANNEL = 1;

/** Two clients with an open raw channel, and the events of both. */
async function rawPair(t, profile) {
  const pair = await connectedPair(t);
  const { alice, bob } = pair;
  const events = { alice: [], bob: [] };
  alice.onEvent((event) => events.alice.push(event));
  bob.onEvent((event) => events.bob.push(event));
  alice.grantScope(bob.id, SCOPE);
  bob.grantScope(alice.id, SCOPE);
  alice.openChannel(bob.id, SCOPE, CHANNEL, profile);
  await until(() => events.bob.some(({ type }) => type === "channel_opened"));
  return { ...pair, events };
}

async function until(ready, ms = 10_000) {
  const end = performance.now() + ms;
  while (!ready()) {
    assert.ok(performance.now() < end, "this takes too long");
    await pause(5);
  }
}

/** Runs this without the errors that it reports, and returns them. */
async function reported(run) {
  const { error } = console;
  const errors = [];
  console.error = (...args) => errors.push(args.at(-1));
  try {
    await run();
  } finally {
    console.error = error;
  }
  return errors;
}

/** Whether this promise is still open after a moment. */
async function waits(promise) {
  const settled = promise.then(
    () => true,
    () => true,
  );
  return (await Promise.race([settled, pause(50).then(() => false)])) === false;
}

test("A second RPC client on a channel never gets the replies of the first", async (t) => {
  const { alice, bob } = await rawPair(t);
  const running = new Map();
  bob.createRpcServer(alice.id, SCOPE, CHANNEL, async (call) => {
    const name = text(call.body);
    running.set(name, call);
    for (let n = 0; n < 40; n++) await call.chunk(`${name} ${n}`);
  });
  const first = alice.createRpcClient(bob.id, SCOPE, CHANNEL);
  const calls = [first.call("first"), first.call("also first")];
  assert.equal(text(await calls[0].next()), "first 0");
  await until(() => running.size === 2);
  const waiting = calls[1].next().then(() => calls[1].collect());
  first.close();
  // Nobody may take the part that arrived for the whole reply.
  await assert.rejects(waiting, /closed/);
  await assert.rejects(calls[0].collect(), /closed/);
  assert.throws(() => first.call("late"), /closed/);
  await until(() => [...running.values()].every((call) => call.cancelled));

  const second = alice.createRpcClient(bob.id, SCOPE, CHANNEL);
  const replies = (await second.call("second").collect()).map(text);
  assert.deepEqual(replies, Array.from({ length: 40 }, (_, n) => `second ${n}`));
});

test("Calls fail at once when their server stops", async (t) => {
  const { alice, bob } = await rawPair(t);
  let running = 0;
  const server = bob.createRpcServer(alice.id, SCOPE, CHANNEL, async (call) => {
    running += 1;
    await call.chunk("part");
    while (!call.cancelled) await pause(5);
    running -= 1;
  });
  const client = alice.createRpcClient(bob.id, SCOPE, CHANNEL);
  const calls = [client.call("a", 600_000), client.call("b", 600_000)];
  for (const call of calls) assert.equal(text(await call.next()), "part");
  assert.equal(running, 2);
  server.close();
  for (const call of calls) await assert.rejects(call.next(), /failed/);
  await until(() => running === 0);
});

test("A filter that throws takes no message from anybody", async (t) => {
  const { alice, bob } = await rawPair(t);
  const errors = await reported(async () => {
    const picky = (msg) => JSON.parse(text(msg)).wanted;
    const mine = bob.nextMessage(picky);
    const other = bob.nextMessage((msg) => text(msg) === "for the other");
    for (const word of ["not JSON", "for the other", '{"wanted":true}']) {
      alice.sendMessage(bob.id, SCOPE, CHANNEL, word);
    }
    assert.equal(text(await other), "for the other");
    assert.equal(text(await mine), '{"wanted":true}');
    // It also meets messages that arrived before.
    const later = bob.nextMessage(picky);
    alice.sendMessage(bob.id, SCOPE, CHANNEL, '{"wanted":1}');
    assert.equal(text(await later), '{"wanted":1}');
    assert.equal(text(await bob.nextMessage()), "not JSON");
  });
  assert.ok(errors.length >= 2 && errors.every((error) => error instanceof SyntaxError));
});

test("Receipts come in whatever order somebody asks for them", async (t) => {
  const { alice, bob, toBob, toAlice, relay } = await connectedPair(t);
  const [a] = await both(toBob, toAlice, "receipts");
  relay.held = [];
  const send = (word) => alice.sendMessage(bob.id, 0, a.channelId, word);
  send("one");
  const done = [];
  const asks = [5, 1, 3, 1, 2].map((n) => alice.delivered(a.channelId, n).then(() => done.push(n)));
  relay.release();
  await until(() => done.length === 2);
  assert.deepEqual(done, [1, 1]);
  for (const word of ["two", "three", "four", "five"]) send(word);
  await Promise.all(asks);
  assert.deepEqual(done, [1, 1, 2, 3, 5]);
});

test("A source that is not read to its end is closed", async (t) => {
  const { toBob, toAlice } = await connectedPair(t);
  const data = content(300_000);
  const streams = [];
  const source = {
    size: data.length,
    openStream(offset) {
      const stream = { read: offset, state: "open" };
      streams.push(stream);
      return new ReadableStream({
        pull(controller) {
          if (stream.read >= data.length) {
            stream.state = "ended";
            controller.close();
            return;
          }
          controller.enqueue(data.slice(stream.read, stream.read + 10_000));
          stream.read += 10_000;
        },
        cancel() {
          stream.state = "cancelled";
        },
      });
    },
  };
  const existingPrefix = data.slice(0, 50_000);
  const [, file] = await Promise.all([
    toBob.sendFile("file", source),
    toAlice.receiveFile("file", { maxBytes: 1e6, existingPrefix }),
  ]);
  same(file.data, data);
  assert.ok(streams.length >= 2);
  assert.deepEqual(
    streams.filter(({ state }) => state === "open"),
    [],
  );
  assert.ok(streams.some(({ state }) => state === "cancelled"));

  // The same for one whose transfer fails.
  streams.length = 0;
  const failed = await Promise.allSettled([
    toBob.sendFile("large", source),
    toAlice.receiveFile("large", { maxBytes: 1000 }),
  ]);
  assert.ok(failed.every(({ status }) => status === "rejected"));
  await until(() => streams.every(({ state }) => state !== "open"));
});

test("Whoever waits without a limit really waits", async (t) => {
  const { alice, bob } = await rawPair(t);
  for (const forever of [Number.POSITIVE_INFINITY, 2 ** 31]) {
    const message = bob.nextMessage(undefined, forever);
    assert.ok(await waits(message));
    alice.sendMessage(bob.id, SCOPE, CHANNEL, "here");
    assert.equal(text(await message), "here");

    const [from, to] = [
      new DatagramChannel(alice, bob.id, SCOPE, CHANNEL),
      new DatagramChannel(bob, alice.id, SCOPE, CHANNEL),
    ];
    const update = to.next(forever);
    assert.ok(await waits(update));
    from.send("now");
    assert.equal(text(await update), "now");
    from.close();
    to.close();
  }
  const signaling = new WebRTCSignaling(alice, bob.id, SCOPE, CHANNEL, {
    peerConnection: new PeerConnection(),
    carrier: new WebRTCDataChannelCarrier(),
  });
  const ready = signaling.waitReady(Number.POSITIVE_INFINITY);
  assert.ok(await waits(ready));
  signaling.close();
  await assert.rejects(ready, /closed/);
});

test("A failing listener costs the others no update", async (t) => {
  const { alice, bob } = await rawPair(t);
  const from = new DatagramChannel(alice, bob.id, SCOPE, CHANNEL);
  const to = new DatagramChannel(bob, alice.id, SCOPE, CHANNEL);
  const heard = [];
  to.onDatagram(() => {
    throw new Error("a bug in the application");
  });
  to.onDatagram((update) => heard.push(text(update)));
  const errors = await reported(async () => {
    from.send("one");
    assert.equal(text(await to.next()), "one");
  });
  assert.deepEqual(heard, ["one"]);
  assert.match(String(errors[0]), /a bug in the application/);
});

test("A message over the limit of the receiver never arrives in part", async (t) => {
  const { alice, bob, events } = await rawPair(t, { maxMessageBytes: 1024 * 1024 });
  const taken = [];
  bob.onMessage((msg) => taken.push(msg.payload.byteLength));
  alice.sendMessage(bob.id, SCOPE, CHANNEL, content(200_000));
  await until(() => taken.length === 1);
  alice.sendMessage(bob.id, SCOPE, CHANNEL, content(500_000));
  const ends = (list, type) => list.find((event) => event.type === type);
  await until(() => ends(events.bob, "channel_failed"));
  await until(() => ends(events.alice, "channel_remote_error"));
  assert.equal(ends(events.bob, "channel_failed").error, "packet");
  assert.match(ends(events.alice, "channel_remote_error").detail, /longer than the receiver/);
  assert.deepEqual(taken, [200_000]);
  assert.throws(() => alice.sendMessage(bob.id, SCOPE, CHANNEL, "more"));
});

/** One end of a data channel. While `dead`, it stays open and loses everything. */
class DataChannel extends EventTarget {
  readyState = "open";
  binaryType = "arraybuffer";
  dead = false;
  /** LeyNet's datagrams that were sent here. */
  datagrams = 0;

  constructor(label) {
    super();
    this.label = label;
  }

  static pair(label) {
    const ends = [new DataChannel(label), new DataChannel(label)];
    [ends[0].other, ends[1].other] = [ends[1], ends[0]];
    return ends;
  }

  send(data) {
    const { buffer } = data.slice();
    if (data.byteLength > 50) this.datagrams += 1;
    if (this.dead || !this.other) return;
    setImmediate(() => {
      this.other.dispatchEvent(Object.assign(new Event("message"), { data: buffer }));
    });
  }

  close() {
    this.readyState = "closed";
  }
}

/** As much of a connection as an application's own data channel needs. */
class PeerConnection extends EventTarget {
  signalingState = "stable";
  createDataChannel = (label) => new DataChannel(label);
  close() {}
}

test("A direct path that dies in silence gives way to the relay, until it works again", async (t) => {
  const { alice, bob, toBob, toAlice, relay } = await connectedPair(t);
  const ends = DataChannel.pair("leynet");
  const carriers = [alice, bob].map((client, n) => {
    const carrier = new WebRTCDataChannelCarrier();
    client.registerCarrier(carrier);
    carrier.attachPeer([bob, alice][n].id, ends[n]);
    return carrier;
  });
  const [a, b] = await both(toBob, toAlice, "path");
  let relayed = 0;
  relay.loses = (bytes) => {
    if (bytes.byteLength > 50) relayed += 1;
    return false;
  };
  const exchange = async (word) => {
    await Promise.all([a.send(word), b.send(word)]);
    assert.deepEqual([text(await a.receive()), text(await b.receive())], [word, word]);
  };
  // The first datagrams take both ways, until the peer uses the new one as well.
  await exchange("both ways");
  relayed = 0;
  const before = ends[0].datagrams;
  await exchange("directly");
  assert.ok(ends[0].datagrams > before);
  assert.equal(relayed, 0);

  // Both channels stay open. Messages still arrive, long before the peer is offline.
  for (const end of ends) end.dead = true;
  const start = performance.now();
  await exchange("over the relay");
  assert.ok(performance.now() - start < 15_000);
  assert.ok(relayed > 0);
  await until(() => !carriers[0].isReady(bob.id) && !carriers[1].isReady(alice.id), 20_000);
  const last = ends.map((end) => end.datagrams);
  await exchange("only over the relay");
  assert.deepEqual(
    ends.map((end) => end.datagrams),
    last,
  );

  for (const end of ends) end.dead = false;
  const works = (carrier, id) => carrier.isReady(id) && !carrier.isDoubtful(id);
  await until(() => works(carriers[0], bob.id) && works(carriers[1], alice.id), 20_000);
  await exchange("both ways again");
  relayed = 0;
  await exchange("directly again");
  assert.equal(relayed, 0);
  assert.ok(ends[0].datagrams > last[0]);
});

test("A direct path that only works in one direction gives way as well", async (t) => {
  const { alice, bob, toBob, toAlice } = await connectedPair(t);
  const ends = DataChannel.pair("leynet");
  const carriers = [alice, bob].map((client, n) => {
    const carrier = new WebRTCDataChannelCarrier();
    client.registerCarrier(carrier);
    carrier.attachPeer([bob, alice][n].id, ends[n]);
    return carrier;
  });
  const [a, b] = await both(toBob, toAlice, "path");
  const [, updates] = await both(toBob, toAlice, "updates", { kind: "latest" });
  // Whatever Alice sends gets lost, and she still hears Bob all the time.
  ends[0].dead = true;
  const busy = setInterval(() => void updates.send("still here"), 100);
  t.after(() => clearInterval(busy));
  const start = performance.now();
  await a.send("one");
  assert.equal(text(await b.receive()), "one");
  assert.ok(performance.now() - start < 15_000);
  assert.ok(carriers[0].isDoubtful(bob.id));
  for (let n = 0; n < 5; n++) {
    await Promise.all([a.send("more"), b.send("back")]);
    assert.deepEqual([text(await b.receive()), text(await a.receive())], ["more", "back"]);
  }
});

test("Only the channel with LeyNet's label becomes the direct path", async (t) => {
  const { alice, bob } = await rawPair(t);
  const carrier = new WebRTCDataChannelCarrier();
  alice.registerCarrier(carrier);
  const connection = new PeerConnection();
  const signaling = new WebRTCSignaling(alice, bob.id, SCOPE, CHANNEL, {
    peerConnection: connection,
    carrier,
    channelLabel: "path",
  });
  t.after(() => signaling.close());
  const offer = (channel) =>
    connection.dispatchEvent(Object.assign(new Event("datachannel"), { channel }));
  const own = new DataChannel("game-state");
  offer(own);
  alice.sendMessage(bob.id, SCOPE, CHANNEL, "over the relay");
  assert.equal(carrier.isReady(bob.id), false);
  assert.equal(own.datagrams, 0);
  const path = new DataChannel("path");
  offer(path);
  assert.equal(await signaling.waitReady(), path);
  alice.sendMessage(bob.id, SCOPE, CHANNEL, "directly");
  assert.ok(path.datagrams > 0);
  assert.equal(own.datagrams, 0);
});

test("A connection that cannot be created is tried again", async (t) => {
  const { alice, bob, relay } = await connectedPair(t);
  let fails = true;
  const wasm = await loadWasm();
  const carol = LeyNetWebClient.create({
    wasm,
    meetingEndpoint: "relay.test",
    webSocketFactory() {
      if (fails) throw new Error("not from a page with https");
      return relay.connect();
    },
    contacts: [{ name: "Peer", card: alice.card, access: "full" }],
    reconnectBaseMs: 1,
  });
  t.after(() => carol.close());
  // Every call says so, not only the first one.
  for (let n = 0; n < 2; n++) assert.throws(() => carol.connectPeer(alice.id), /https/);
  fails = false;
  const { connections } = relay;
  carol.connectPeer(alice.id);
  assert.equal(relay.connections, connections + 1);
  // Later it fails for a while, when the connection breaks.
  const errors = await reported(async () => {
    fails = true;
    relay.cut();
    await pause(50);
    fails = false;
    await until(() => relay.connections > connections + 3);
  });
  assert.ok(errors.length > 0 && errors.every((error) => /https/.test(String(error))));
  await alice.waitForPeerOnline(bob.id);
});

test("A client that cannot start leaves nothing behind", async () => {
  const wasm = await loadWasm();
  for (let n = 0; n < 300; n++) {
    assert.throws(() => LeyNetWebClient.create({ wasm, relayBytesPerSecond: 1 }), /must be from/);
  }
  LeyNetWebClient.create({ wasm }).close();
});

test("An approval that comes too late adds no contact", async (t) => {
  const meetingEndpoint = await startMeetingPoint(t);
  const wasm = await loadWasm();
  const make = () => {
    const sockets = [];
    const made = LeyNetWebClient.create({
      wasm,
      meetingEndpoint,
      webSocketFactory(url) {
        const socket = new WebSocket(url);
        sockets.push(socket);
        return socket;
      },
    });
    t.after(() => made.close());
    return { made, sockets };
  };
  for (const late of ["after the end", "never"]) {
    const [host, guest] = [make(), make()];
    const offer = await host.made.offerPairing({
      async onApprove() {
        // The meeting point ends this after a while, whoever still thinks about it.
        const [socket] = host.sockets;
        const closed = new Promise((resolve) => socket.addEventListener("close", resolve));
        socket.close();
        await closed;
        if (late === "never") await new Promise(() => {});
        return true;
      },
    });
    await Promise.all([
      assert.rejects(offer.waitForJoiner(), /stopped waiting/),
      assert.rejects(guest.made.joinPairing(offer.pairCode)),
    ]);
    assert.equal(host.made.status().peers.length, 0);
  }

  // Whoever cancels the offer meanwhile does not wait for the answer either.
  const [undecided, visitor] = [make(), make()];
  const open = await undecided.made.offerPairing({
    onApprove() {
      setImmediate(() => open.cancel());
      return new Promise(() => {});
    },
  });
  await Promise.all([
    assert.rejects(open.waitForJoiner(), /cancelled/),
    assert.rejects(visitor.made.joinPairing(open.pairCode), /declined/),
  ]);
  assert.equal(undecided.made.status().peers.length, 0);

  // One that comes in time still works, and one that says no.
  const [host, guest, other] = [make(), make(), make()];
  const offer = await host.made.offerPairing({ onApprove: () => pause(50).then(() => true) });
  const [mine] = await Promise.all([
    offer.waitForJoiner(),
    guest.made.joinPairing(offer.pairCode),
  ]);
  assert.equal(mine.peerId, guest.made.id);
  const refused = await host.made.offerPairing({ onApprove: () => false });
  await Promise.all([
    assert.rejects(refused.waitForJoiner(), /rejected by application/),
    assert.rejects(other.made.joinPairing(refused.pairCode), /declined/),
  ]);
  assert.equal(host.made.status().peers.length, 1);
});

for (const [name, start] of [
  ["leynet-meet", startMeetingPoint],
  ["the Worker", startWorker],
]) {
  test(`A device comes back over another network, and a second copy takes nothing: ${name}`, async (t) => {
    const endpoint = await start(t);
    const proxy = await startProxy(t, endpoint);
    const wasm = await loadWasm();
    const [a, b] = [generateIdentity(wasm), generateIdentity(wasm)];
    const make = (own, other, meetingEndpoint) => {
      const sockets = [];
      const made = LeyNetWebClient.create({
        wasm,
        secretHex: own.secret_hex,
        appNamespace: "org.example.twice",
        meetingEndpoint,
        contacts: [{ name: "Peer", card: other.card, access: "full" }],
        tickIntervalMs: 20,
        reconnectBaseMs: 10,
        webSocketFactory(url) {
          sockets.push(new WebSocket(url));
          return sockets.at(-1);
        },
      });
      t.after(() => made.close());
      made.connectPeer(other.id);
      return { made, sockets };
    };
    const alice = make(a, b, proxy.endpoint);
    const bob = make(b, a, endpoint);
    await alice.made.waitForPeerOnline(b.id);
    const [one, two] = await both(alice.made.peer(b.id), bob.made.peer(a.id), "talk");
    const talk = async (word) => {
      await Promise.all([one.send(word), two.send(word)]);
      assert.deepEqual([text(await one.receive()), text(await two.receive())], [word, word]);
    };
    await talk("hello");

    // Somebody opens a second tab. The first one goes on, whether it is busy or not.
    const tab = make(a, b, endpoint);
    await pause(3500);
    for (let n = 0; n < 10; n++) {
      await talk(`still here ${n}`);
      await pause(50);
    }
    assert.equal(alice.sockets.length, 1);
    assert.equal(bob.sockets.length, 1);
    assert.equal(tab.made.isPeerLive(b.id), false);
    tab.made.close();

    // The network of the first one changes. Its browser notices, but the old connection
    // looks as good as before to the meeting point.
    proxy.die();
    const began = performance.now();
    alice.sockets[0].dispatchEvent(new Event("close"));
    await talk("back");
    assert.ok(performance.now() - began < 12_000, `${performance.now() - began} ms`);
    assert.equal(alice.sockets.length, 2);
  });
}

test("A connection that dies without a word is replaced, whether it is in use or waits", async (t) => {
  // The clock jumps a little, so that this takes seconds and not a minute.
  const now = performance.now.bind(performance);
  let skipped = 0;
  t.mock.method(performance, "now", () => now() + skipped);
  const endpoint = await startWorker(t);
  const proxy = await startProxy(t, endpoint);
  const wasm = await loadWasm();
  const [a, b] = [generateIdentity(wasm), generateIdentity(wasm)];
  const make = (own, other, meetingEndpoint) => {
    const sockets = [];
    const made = LeyNetWebClient.create({
      wasm,
      secretHex: own.secret_hex,
      appNamespace: "org.example.silent",
      meetingEndpoint,
      contacts: [{ name: "Peer", card: other.card, access: "full" }],
      tickIntervalMs: 20,
      reconnectBaseMs: 10,
      webSocketFactory(url) {
        sockets.push(new WebSocket(url));
        return sockets.at(-1);
      },
    });
    t.after(() => made.close());
    made.connectPeer(other.id);
    return { made, sockets };
  };

  // Nobody else is there yet, and nothing says that the connection has died.
  const alice = make(a, b, proxy.endpoint);
  await until(() => proxy.received > 0);
  proxy.die();
  await pause(100);
  assert.equal(alice.sockets.length, 1);
  skipped += 45_000;
  await until(() => alice.sockets.length === 2);
  const bob = make(b, a, endpoint);
  await alice.made.waitForPeerOnline(b.id);
  const [one, two] = await both(alice.made.peer(b.id), bob.made.peer(a.id), "talk");
  await one.send("hello");
  assert.equal(text(await two.receive()), "hello");

  // Now while it is in use. Both sides are quiet.
  proxy.die();
  skipped += 9_000;
  await pause(500);
  assert.equal(alice.sockets.length, 2);
  skipped += 1_000;
  await until(() => alice.sockets.length === 3, 15_000);
  await one.send("back");
  assert.equal(text(await two.receive()), "back");
});

test("Only an address that can have several servers gets a door", () => {
  const url = endpointToWebSocketUrl;
  assert.equal(url("meet.example.com", 7), "wss://meet.example.com/v1/meet/07");
  assert.equal(url("wss://meet.example.com", 0xa7), "wss://meet.example.com/v1/meet/a7");
  assert.equal(url("wss://a.example/v1/meet", 0), "wss://a.example/v1/meet/00");
  assert.equal(url("meet.example.com"), "wss://meet.example.com/v1/meet");
  assert.equal(url("127.0.0.1:48774", 7), "ws://127.0.0.1:48774/v1/meet");
  assert.equal(url("ws://127.0.0.1:1", 7), "ws://127.0.0.1:1/v1/meet");
  // Somebody runs a proxy there and knows what it expects.
  assert.equal(url("wss://a.example/meeting?x=1", 7), "wss://a.example/meeting?x=1");
});

test("A meeting point that asks for a pass serves those with one", async (t) => {
  const wasm = await loadWasm();
  const issuer = passIssuer();
  const now = Math.floor(Date.now() / 1000);
  const [good, over] = [issuer.issue(now + 1000), issuer.issue(now - 1)];
  const strange = passIssuer().issue(now + 1000);
  for (const text of ["", "x".repeat(184), good.slice(2), `${good}00`]) {
    if (!text) continue;
    const wrong = () => LeyNetWebClient.create({ wasm, meetingPass: text });
    assert.throws(wrong, (error) => !error.message.includes(text));
  }
  for (const meetingEndpoint of [
    await startMeetingPoint(t, ["--pass-key", issuer.key]),
    await startWorker(t, [issuer.key]),
  ]) {
    const client = (meetingPass) => {
      const made = LeyNetWebClient.create({ wasm, meetingEndpoint, meetingPass });
      t.after(() => made.close());
      return made;
    };
    const refused = async (pass, machineCode) =>
      assert.rejects(client(pass).offerPairing(), (error) => error.machineCode === machineCode);
    await refused(undefined, "pass_missing");
    await refused(over, "pass_refused");
    await refused(strange, "pass_refused");

    const [owner, guest] = [client(good), client()];
    const offer = await owner.offerPairing();
    await Promise.all([offer.waitForJoiner(), guest.joinPairing(offer.pairCode)]);
    owner.connectPeer(guest.id);
    guest.connectPeer(owner.id);
    await Promise.all([owner.waitForPeerOnline(guest.id), guest.waitForPeerOnline(owner.id)]);
    assert.deepEqual([owner.meetingRefusal, guest.meetingRefusal], [null, null]);

    // Two without a pass hear about it, whoever comes first.
    const [one, other] = [client(), client()];
    one.addContact({ name: "other", card: other.card });
    other.addContact({ name: "one", card: one.card });
    one.connectPeer(other.id);
    other.connectPeer(one.id);
    await until(() => one.meetingRefusal && other.meetingRefusal);
    assert.deepEqual([one.meetingRefusal, other.meetingRefusal], ["pass_missing", "pass_missing"]);
    await assert.rejects(one.waitForPeerOnline(other.id, 50), /has a pass/);
  }
});

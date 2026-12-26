/**
 * The browser client and a native application, over a real meeting point. The
 * application uses only the public API of `leynet_host::LeyNet`.
 */
import assert from "node:assert/strict";
import test from "node:test";

import { LeyNetWebClient } from "../dist/index.js";
import { NativeApplication, content, loadWasm, pause, same, startMeetingPoint, text } from "./harness.mjs";

test("A browser client and a native application exchange everything", async (t) => {
  const endpoint = await startMeetingPoint(t);
  const namespace = "org.example.browser-and-native";
  const app = new NativeApplication(t, endpoint, namespace);
  const sockets = [];
  let echoes = 0;
  const client = LeyNetWebClient.create({
    wasm: await loadWasm(),
    appNamespace: namespace,
    webSocketFactory: (url) => {
      const socket = new WebSocket(url);
      sockets.push(socket);
      socket.addEventListener("message", ({ data }) => {
        if (data.byteLength === 8) echoes += 1;
      });
      return socket;
    },
  });
  t.after(() => client.close());
  const overheard = [];
  client.onMessage((message) => overheard.push(message));

  const { peerId } = await client.joinPairing(await app.run("invite"), { purpose: 2 });
  client.connectPeer(peerId);
  assert.equal(await app.run("peer"), client.id);
  const peer = client.peer(peerId);

  await t.test("messages in both directions", async () => {
    const kinds = [{}, { kind: "service" }, { kind: "stream", stream: 3 }];
    for (const options of kinds) {
      const { kind = "messages" } = options;
      const echo = app.run("echo", kind, "documents");
      const channel = await peer.channel("documents", options);
      const messages = [0, 5, 1200, 1201, 65_535, 65_536, 65_536, 65_536, 65_536, 65_536].map(content);
      const sent = messages.map((message) => channel.send(message));
      for (const message of messages) same((await channel.receive()).payload, message);
      await Promise.all(sent);
      channel.close();
      assert.equal(await echo, String(messages.length));

      // The native side speaks first, and ends it.
      const said = app.run("say", kind, "greeting", "hello-from-native");
      const greeting = await peer.channel("greeting", options);
      for await (const message of greeting) await greeting.send(message.payload);
      assert.equal(await said, "hello-from-native");
    }
    // It can also wait until somebody opens the name.
    const listening = app.run("listen", "inbox");
    const inbox = await peer.channel("inbox");
    await inbox.send("anybody there?");
    assert.equal(text(await inbox.receive()), "anybody there?");
    inbox.close();
    assert.equal(await listening, "1");
  });

  await t.test("updates that may get lost", async () => {
    for (const kind of ["datagram", "sequenced", "latest"]) {
      const echo = app.run("echo", kind, "cursor");
      const channel = await peer.channel("cursor", { kind, ttlMs: 10_000 });
      const heard = new Set();
      for (let n = 0; heard.size < 5; n++) {
        assert.ok(n < 500, `only ${heard.size} updates of kind ${kind} came back`);
        await channel.send(`${n},${n * 2}`);
        const update = await channel.receive(40).catch(() => null);
        if (!update) continue;
        const [x, y] = text(update).split(",").map(Number);
        assert.ok(x <= n && y === x * 2);
        heard.add(x);
      }
      channel.close();
      assert.ok(Number(await echo) >= heard.size);
    }
  });

  await t.test("a file from the browser, which continues where it stopped", async () => {
    // More than a relay accepts within a second. It would end the connection.
    const size = 12 * 1024 * 1024 + 7;
    const data = content(size, 3);
    const connections = sockets.length;
    const breaksAt = 3_000_000;
    const source = {
      size,
      async *openStream(offset) {
        yield data.subarray(offset, breaksAt);
        throw new Error("the file is gone");
      },
    };
    const first = await Promise.allSettled([
      peer.sendFile("video", source),
      app.run("receive-file", "video", size, 3),
    ]);
    // Reading it for the digest fails, before anything is sent.
    assert.match(String(first[0].reason), /the file is gone/);
    assert.equal(first[1].status, "rejected");
    assert.equal(await app.run("partial", "video", size, 3), "0");

    const digest = Buffer.from(await crypto.subtle.digest("SHA-256", data)).toString("hex");
    const second = await Promise.allSettled([
      peer.sendFile("video", { ...source, sha256: digest }),
      app.run("receive-file", "video", size, 3),
    ]);
    assert.match(String(second[0].reason), /the file is gone/);
    assert.equal(second[1].status, "rejected");
    const kept = Number(await app.run("partial", "video", size, 3));
    assert.ok(kept > 0 && kept <= breaksAt, `${kept} bytes are stored`);

    const progress = [];
    const [sent, received] = await Promise.all([
      peer.sendFile("video", data, { onProgress: ({ bytes }) => progress.push(bytes) }),
      app.run("receive-file", "video", size, 3),
    ]);
    assert.deepEqual([sent.bytes, sent.resumedFrom, sent.sha256Hex], [size, kept, digest]);
    assert.equal(received, `${size} ${kept}`);
    assert.deepEqual([progress[0], progress.at(-1)], [kept, size]);
    assert.equal(sockets.length, connections, "the relay ended the connection");
    assert.ok(echoes >= 20, `the meeting point sent only ${echoes} echoes`);
  });

  await t.test("a file from the native side, which continues where it stopped", async () => {
    const size = 5 * 1024 * 1024 + 11;
    const data = content(size, 9);
    const kept = 2_000_000;
    const part = new Blob([data.subarray(0, kept)]);
    const existingPrefix = { length: kept, openStream: () => part.stream() };
    const [file, sent] = await Promise.all([
      peer.receiveFile("photo", { maxBytes: size, existingPrefix }),
      app.run("send-file", "photo", size, 9),
    ]);
    same(file.data, data);
    assert.equal(file.resumedFrom, kept);
    assert.equal(sent, `${size} ${kept}`);

    // An empty one, and one that the browser does not want.
    const [empty] = await Promise.all([
      peer.receiveFile("empty", { maxBytes: 0 }),
      app.run("send-file", "empty", 0, 0),
    ]);
    assert.equal(empty.data.byteLength, 0);
    const refused = await Promise.allSettled([
      peer.receiveFile("large", { maxBytes: 1000 }),
      app.run("send-file", "large", 1001, 0),
    ]);
    assert.deepEqual(
      refused.map(({ status }) => status),
      ["rejected", "rejected"],
    );
  });

  await t.test("calls to a native service", async () => {
    app.run("serve", "history").catch(() => {});
    const history = await peer.serviceClient("history");
    const pages = async (request, timeoutMs) =>
      (await (await history.call(request, timeoutMs)).collect()).map(text);
    // A call can have 16 replies on their way.
    const counts = [0, 1, 16, 17, 100, 100, 100, 100];
    const replies = await Promise.all(counts.map((count) => pages(`count-${count}`)));
    replies.forEach((reply, n) =>
      assert.deepEqual(reply, Array.from({ length: counts[n] }, (_, page) => String(page))),
    );
    await assert.rejects(pages("fail-now"), /remote RPC handler failed/);
    // The client asks for a sign of life meanwhile.
    assert.deepEqual(await pages("slow-3000"), ["done"]);
    const waiting = await history.call("wait-here");
    assert.equal(await Promise.race([waiting.next(), pause(100)]), undefined);
    waiting.cancel();
    assert.equal(await app.run("cancelled", 1), "1");
    await assert.rejects(pages("wait-here", 1000), /timed out/);
    assert.equal(await app.run("cancelled", 2), "2");
  });

  await t.test("calls to a service in the browser", async () => {
    const server = peer.serve("clock", async (call) => {
      const [what, count] = text(call.body).split("-");
      if (what === "fail") throw new Error("no");
      if (what === "slow") await pause(Number(count));
      for (let n = 0; n < Number(count) && what === "count"; n++) await call.chunk(String(n));
      if (what === "slow") await call.respond("done");
    });
    // One of them takes so long that the native side asks for a sign of life.
    const replies = await app.run("call", "clock", "count-100", "slow-3000", "count-17");
    const count = (pages) => Array.from({ length: pages }, (_, n) => String(n)).join(",");
    assert.deepEqual(replies.split(" "), [count(100), "done", count(17)]);
    await assert.rejects(app.run("call", "clock", "fail-now"));
    assert.equal(await app.run("call", "clock", "count-1"), "0");
    server.close();
  });

  await t.test("a connection that breaks", async () => {
    app.run("echo", "messages", "chat").catch(() => {});
    app.run("serve", "archive").catch(() => {});
    const chat = await peer.channel("chat");
    const archive = await peer.serviceClient("archive");
    for (let round = 0; round < 3; round++) {
      const again = new Promise((resolve) => {
        const stop = client.onEvent((event) => {
          if (event.type !== "channel_opened" || event.channel_id !== chat.channelId) return;
          stop();
          resolve();
        });
      });
      // A call that is running ends with an error, and the next one works.
      const lost = assert.rejects((await archive.call("wait-here", 60_000)).next(), /state|uncertain/);
      sockets.at(-1).close();
      await Promise.all([again, lost]);
      await chat.send(`round ${round}`);
      assert.equal(text(await chat.receive()), `round ${round}`);
      const pages = await (await archive.call("count-20", 60_000)).collect();
      assert.equal(pages.length, 20);
    }
  });

  await t.test("a client that leaves", async () => {
    // Nobody waits for it: neither who reads, nor a call that is running.
    const echo = app.run("echo", "messages", "farewell");
    const channel = await peer.channel("farewell");
    await channel.send("one");
    assert.equal(text(await channel.receive()), "one");
    const waiting = app.run("say", "messages", "question", "are-you-there");
    const question = await peer.channel("question");
    assert.equal(text(await question.receive()), "are-you-there");
    const unanswered = assert.rejects(waiting);
    client.close();
    assert.equal(await echo, "1");
    await unanswered;
    await assert.rejects(channel.send("late"), /closed/);
  });
  assert.deepEqual(overheard, []);
});

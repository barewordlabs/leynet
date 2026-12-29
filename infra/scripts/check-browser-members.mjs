// Run against an already-built SDK and explicit native fixtures. Like the
// dashboard test this needs a local installation of Playwright and Chrome.
import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile, stat } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { connect } from "node:net";
import test from "node:test";
import { NativeApplication, startMeetingPoint } from "../../crates/leynet-wasm/ts/harness.mjs";

const { chromium } = createRequire(import.meta.url)("playwright");

// Use a real loopback origin. The public meeting service only accepts
// non-browser sockets. This fixture admits the disposable page alone.
async function serve(t, meeting) {
  const files = new Map([
    ["/", ["text/html", '<!doctype html><link rel="icon" href="data:,"><title>LeyNet</title>']],
    ["/sdk.wasm", ["application/wasm", await readFile(process.env.LEYNET_WASM_PATH)]],
  ]);
  for (const name of ["index", "client", "meeting", "named", "protocol", "services", "pacer", "wasm"]) {
    const file = new URL(`../../crates/leynet-wasm/dist/${name}.js`, import.meta.url);
    files.set(`/${name}.js`, ["text/javascript", await readFile(file)]);
  }

  const sockets = new Set();
  const server = createServer((request, response) => {
    const file = files.get(request.url);
    if (!file || request.headers.host !== endpoint) return response.writeHead(404).end();
    response.writeHead(200, { "Content-Type": file[0] }).end(file[1]);
  });
  server.on("upgrade", (request, socket, head) => {
    const key = request.headers["sec-websocket-key"];
    if (request.headers.host !== endpoint || request.headers.origin !== `http://${endpoint}`
        || !key || !/^\/v1\/meet(?:\/[0-9a-f]{2})?$/.test(request.url)) {
      return socket.destroy();
    }
    const upstream = connect(Number(meeting.split(":").at(-1)), "127.0.0.1");
    for (const side of [socket, upstream]) {
      sockets.add(side);
      side.on("error", () => side.destroy());
      side.on("close", () => {
        sockets.delete(side);
        upstream.destroy();
        socket.destroy();
      });
    }
    upstream.write([
      `GET ${request.url} HTTP/1.1`, `Host: ${meeting}`, "Upgrade: websocket", "Connection: Upgrade",
      "Sec-WebSocket-Version: 13", `Sec-WebSocket-Key: ${key}`, "", "",
    ].join("\r\n"));
    if (head.length) upstream.write(head);
    socket.pipe(upstream).pipe(socket);
  });
  await once(server.listen(0, "127.0.0.1"), "listening");
  const endpoint = `127.0.0.1:${server.address().port}`;
  t.after(() => {
    server.close();
    for (const socket of sockets) socket.destroy();
  });
  return endpoint;
}

test("Chrome reaches a second native member and loses access on revocation", { timeout: 90_000 }, async t => {
  for (const name of ["LEYNET_WASM_PATH", "LEYNET_MEET_BIN", "LEYNET_NATIVE_APP_BIN"]) {
    assert.ok(process.env[name], `set ${name} to the candidate file`);
    assert.ok((await stat(process.env[name])).isFile(), `expected a file for ${name}`);
  }
  const meeting = await startMeetingPoint(t);
  const endpoint = await serve(t, meeting);
  const namespace = "org.example.chrome";
  const owner = new NativeApplication(t, meeting, namespace);
  const member = new NativeApplication(t, meeting, namespace);
  const ownerId = await member.run("pair", await owner.run("invite"));
  const peerId = await member.run("id");
  const browser = await chromium.launch({ channel: "chrome" });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.goto(`http://${endpoint}/`);
  const id = await page.evaluate(async ({ code, namespace, peerId, ownerId }) => {
    const { loadLeyNetWasm, LeyNetWebClient } = await import("/index.js");
    const wasm = await loadLeyNetWasm(await WebAssembly.compileStreaming(fetch("/sdk.wasm")));
    const app = window.app = LeyNetWebClient.create({ wasm, appNamespace: namespace });
    const result = await app.joinManagedNetwork(code, { meetingEndpoint: location.host });
    if (result.peerId !== ownerId) throw Error("Wrong owner");
    await app.waitForPeerOnline(peerId, 30_000);
    if (app.status().directory.state !== "current") throw Error("Expected current directory");
    return app.id;
  }, { code: await owner.run("invite"), namespace, peerId, ownerId });

  const echo = member.run("echo-peer", id, "browser");
  echo.catch(() => {}); // The native listener can end when the owner revokes the browser.
  const reply = await page.evaluate(async memberId => {
    const channel = await window.app.peer(memberId).channel("browser");
    await channel.send("verified in Chrome");
    const message = await channel.receive(10_000);
    window.revoked = channel.receive(15_000).then(() => false, e => /has ended: denied/.test(String(e)));
    return new TextDecoder().decode(message.payload ?? message);
  }, peerId);
  assert.equal(reply, "verified in Chrome");
  await owner.run("revoke", id);
  assert.equal(await page.evaluate(() => window.revoked), true);
  await page.evaluate(() => window.app.close());
  console.log("Verified Chrome", browser.version());
});

/**
 * What the tests of named channels share: two clients with a relay inside this
 * process, a real meeting point, and a native application.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto, { generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import { LeyNetWebClient, generateIdentity, loadLeyNetWasm } from "../dist/index.js";

const TARGET = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../target");

function built(variable, ...candidates) {
  const paths = [process.env[variable], ...candidates.map((name) => path.join(TARGET, name))];
  const found = paths.find((file) => file && existsSync(file));
  assert.ok(found, `${candidates[0]} not found; run infra/scripts/check-wasm.py`);
  return found;
}

let module;
export async function loadWasm() {
  module ??= new WebAssembly.Module(
    await readFile(
      built(
        "LEYNET_WASM_PATH",
        "wasm32-unknown-unknown/release/leynet_wasm.wasm",
        "wasm32-unknown-unknown/debug/leynet_wasm.wasm",
      ),
    ),
  );
  return loadLeyNetWasm(module);
}

/** Bytes that are different everywhere, as in `examples/wasm_application.rs`. */
export function content(size, seed = 0) {
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) out[i] = (i * 41 + seed) ^ (i >> 8) ^ ((i >> 16) * 13);
  return out;
}

export const text = (message) => new TextDecoder().decode(message.payload ?? message);

export function same(actual, expected) {
  assert.equal(actual.byteLength, expected.byteLength);
  assert.equal(Buffer.compare(actual, expected), 0, "the content is different");
}

/** A test can stop the global timers. The relay goes on. */
const { setTimeout: later, setImmediate: soon, setInterval, clearInterval, performance } = globalThis;
export const pause = (ms) => new Promise((resolve) => later(resolve, ms));

/**
 * A relay for two clients. It ends a connection that sends too much within a second,
 * like the real ones, which take 4 MiB.
 */
export class Relay {
  /** Packets for which this returns true get lost. */
  loses = () => false;
  /** While this is a list, packets wait in it. */
  held = null;
  /** While this is a list, what the clients send does not get here and waits in it. */
  stalled = null;
  overloads = 0;
  /** How many there were so far. */
  connections = 0;
  /** What it does with a request for an echo: "send", "ignore", or "close" like old ones. */
  echoes = "send";
  #sockets = new Set();
  #waiting = null;

  constructor({ delayMs = 0, bytesPerSecond = 4 * 1024 * 1024 } = {}) {
    this.delayMs = delayMs;
    this.bytesPerSecond = bytesPerSecond;
  }

  /** For the option `webSocketFactory`. */
  connect = () => {
    const relay = this;
    const listeners = new Map();
    let since = Number.NEGATIVE_INFINITY;
    let left = 0;
    const socket = {
      readyState: 0,
      binaryType: "arraybuffer",
      other: null,
      silent: false,
      addEventListener: (type, listener) =>
        listeners.set(type, [...(listeners.get(type) ?? []), listener]),
      removeEventListener: (type, listener) =>
        listeners.set(type, (listeners.get(type) ?? []).filter((one) => one !== listener)),
      emit: (type, event = {}) => (listeners.get(type) ?? []).forEach((one) => one(event)),
      send(data) {
        assert.equal(socket.readyState, 1);
        const bytes = data.slice();
        if (relay.stalled) relay.stalled.push(() => arrive(bytes));
        else arrive(bytes);
      },
      close() {
        if (socket.readyState === 3) return;
        socket.readyState = 3;
        relay.#sockets.delete(socket);
        if (relay.#waiting === socket) relay.#waiting = null;
        soon(() => socket.emit("close"));
        socket.other?.close();
      },
    };
    // Like the real ones, it counts a packet when it reads it.
    const arrive = (bytes) => {
      if (socket.readyState !== 1) return;
      const now = performance.now();
      if (now - since >= 1000) [since, left] = [now, relay.bytesPerSecond];
      left -= Math.max(bytes.byteLength, 256);
      if (left < 0) {
        relay.overloads += 1;
        socket.close();
      } else if (socket.other && bytes.byteLength === 8) {
        if (relay.echoes === "send" && !socket.silent) relay.#pass(socket, bytes);
        if (relay.echoes === "close") socket.close();
      } else if (socket.other) {
        if (!relay.loses(bytes)) relay.#pass(socket.other, bytes);
      } else {
        relay.#register(socket);
      }
    };
    this.#sockets.add(socket);
    this.connections += 1;
    soon(() => {
      if (socket.readyState !== 0) return;
      socket.readyState = 1;
      socket.emit("open");
    });
    return socket;
  };

  #register(socket) {
    this.#pass(socket, Uint8Array.of(1));
    if (!this.#waiting) {
      this.#waiting = socket;
      return;
    }
    [socket.other, this.#waiting.other] = [this.#waiting, socket];
    this.#waiting = null;
    this.#pass(socket, Uint8Array.of(2));
    this.#pass(socket.other, Uint8Array.of(2));
  }

  #pass(socket, bytes) {
    const deliver = () => {
      if (this.held) this.held.push(deliver);
      else if (socket.readyState === 1) socket.emit("message", { data: bytes.buffer });
    };
    if (this.delayMs > 0) later(deliver, this.delayMs);
    else soon(deliver);
  }

  /** The connections that are open now never get an echo again. New ones do. */
  silence() {
    for (const socket of this.#sockets) socket.silent = true;
  }

  release() {
    const { held } = this;
    this.held = null;
    held.forEach((deliver) => deliver());
  }

  /** The network stands still for a moment. After that, everything arrives at once. */
  async stall(ms) {
    this.stalled = [];
    await pause(ms);
    const { stalled } = this;
    this.stalled = null;
    stalled.forEach((arrive) => arrive());
  }

  /** Every connection breaks. The clients come back by themselves. */
  cut() {
    for (const socket of [...this.#sockets]) socket.close();
  }
}

/** A client that connects to `peer` over this relay, until the test ends. */
export async function client(t, relay, peer, options = {}) {
  const wasm = await loadWasm();
  const made = LeyNetWebClient.create({
    wasm,
    appNamespace: "org.example.named",
    meetingEndpoint: "relay.test",
    webSocketFactory: relay.connect,
    relayBytesPerSecond: relay.bytesPerSecond,
    contacts: [{ name: "Peer", card: peer.card, access: "full" }],
    tickIntervalMs: 20,
    reconnectBaseMs: 10,
    ...options,
  });
  made.connectPeer(peer.id);
  t.after(() => made.close());
  return made;
}

/** Two clients that know each other and are online, until the test ends. */
export async function connectedPair(t, relay = new Relay()) {
  const wasm = await loadWasm();
  // The timers of a client do not keep Node.js running, and this relay has no sockets.
  // Some versions would end the whole file while a test waits for a message.
  const running = setInterval(() => {}, 60_000);
  t.after(() => clearInterval(running));
  const [a, b] = [generateIdentity(wasm), generateIdentity(wasm)];
  const [alice, bob] = await Promise.all([
    client(t, relay, b, { secretHex: a.secret_hex }),
    client(t, relay, a, { secretHex: b.secret_hex }),
  ]);
  await Promise.all([alice.waitForPeerOnline(b.id), bob.waitForPeerOnline(a.id)]);
  return {
    alice,
    bob,
    relay,
    toBob: alice.peer(b.id),
    toAlice: bob.peer(a.id),
    /** The second device goes without a goodbye. Returns its new client. */
    async crash() {
      const { loses } = relay;
      relay.loses = () => true;
      bob.close();
      relay.loses = loses;
      return client(t, relay, a, { secretHex: b.secret_hex });
    },
  };
}

/** Both ends of a name. */
export const both = (one, other, name, options) =>
  Promise.all([one.channel(name, options), other.channel(name, options)]);

async function freePort() {
  const server = net.createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  server.close();
  await once(server, "close");
  return port;
}

/** Programs that run now. They must not outlive a test run that somebody stops. */
const children = new Set();
process.once("exit", () => children.forEach((child) => child.kill("SIGKILL")));
for (const signal of ["SIGTERM", "SIGINT"]) process.once(signal, () => process.exit(1));

function start(program, args, options) {
  const child = spawn(program, args, options);
  children.add(child);
  child.once("exit", () => children.delete(child));
  return child;
}

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exit = once(child, "exit");
  child.kill("SIGTERM");
  const timer = later(() => child.kill("SIGKILL"), 5000);
  await exit;
  clearTimeout(timer);
}

/** A real meeting point, until the test ends. Returns its endpoint. */
export async function startMeetingPoint(t, args = []) {
  const program = built("LEYNET_MEET_BIN", "debug/leynet-meet", "release/leynet-meet");
  // Somebody else can take a port that was free a moment ago.
  for (let attempt = 0; attempt < 10; attempt++) {
    const endpoint = `127.0.0.1:${await freePort()}`;
    const child = start(program, ["--listen", endpoint, ...args], { stdio: ["ignore", "ignore", "pipe"] });
    const listening = await new Promise((resolve) => {
      child.once("exit", () => resolve(false));
      readline.createInterface({ input: child.stderr }).on("line", (line) => {
        if (line.includes("leynet_meet_listening")) resolve(true);
      });
    });
    if (listening) {
      t.after(() => stop(child));
      return endpoint;
    }
  }
  throw new Error("the meeting point did not start");
}

/** The operator of a meeting point, who issues passes. */
export function passIssuer() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    key: publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex"),
    issue(until) {
      const seconds = Buffer.alloc(8);
      seconds.writeBigUInt64BE(BigInt(until));
      const body = Buffer.concat([Buffer.from("LNP1"), Buffer.alloc(16, 7), seconds]);
      const signed = Buffer.concat([Buffer.from("leynet/v1/meeting-pass\0"), body]);
      return Buffer.concat([body, sign(null, signed, privateKey)]).toString("hex");
    },
  };
}

/**
 * The switch of the Cloudflare Worker (`infra/cloudflare/src/switch.mjs`) behind a
 * minimal WebSocket server, until the test ends. Returns its endpoint. With `passKeys`
 * it only serves those with a pass.
 */
export async function startWorker(t, passKeys = []) {
  const switchModuleUrl = new URL(
    "../../../infra/cloudflare/src/switch.mjs",
    import.meta.url,
  );
  const { MeetingSwitchCore, validateUpgradeRequest } = await import(switchModuleUrl.href);

  let seq = 1;
  let alarm = null;
  const accepted = new Set();
  const adapter = {
    getWebSockets: () => [...accepted].filter((ws) => !ws.closed),
    acceptWebSocket: (ws) => accepted.add(ws),
    getAlarm: async () => alarm?.at ?? null,
    setAlarm: async (at) => {
      clearTimeout(alarm?.timer);
      const ring = () => {
        alarm = null;
        void core.handleAlarm();
      };
      alarm = { at, timer: later(ring, Math.max(0, at - Date.now())) };
    },
    now: () => Date.now(),
    newId: () => `ws-${seq++}`,
    log: () => {},
  };
  const { Passes } = await import(new URL("./pass.mjs", switchModuleUrl).href);
  const passes = passKeys.length > 0 ? new Passes(passKeys) : null;
  const core = new MeetingSwitchCore(adapter, {}, passes);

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

  await once(server.listen(0, "127.0.0.1"), "listening");
  t.after(async () => {
    clearTimeout(alarm?.timer);
    for (const ws of accepted) ws.socket.destroy();
    server.close();
    await once(server, "close");
  });
  return `127.0.0.1:${server.address().port}`;
}

/**
 * Connections to a meeting point that can die without a word, until the test ends. For
 * both ends they then look as if nobody had anything to say.
 */
export async function startProxy(t, endpoint) {
  const port = Number(endpoint.split(":").at(-1));
  const open = new Set();
  let received = 0;
  const server = net.createServer((one) => {
    const other = net.connect(port, "127.0.0.1");
    other.on("data", (bytes) => (received += bytes.length));
    for (const [from, to] of [
      [one, other],
      [other, one],
    ]) {
      open.add(from);
      from.on("data", (bytes) => to.write(bytes));
      from.on("error", () => {});
      from.on("close", () => {
        open.delete(from);
        to.destroy();
      });
    }
  });
  await once(server.listen(0, "127.0.0.1"), "listening");
  t.after(async () => {
    for (const socket of open) socket.destroy();
    server.close();
    await once(server, "close");
  });
  return {
    endpoint: `127.0.0.1:${server.address().port}`,
    /** Bytes from the meeting point so far. */
    get received() {
      return received;
    },
    /** What is open now dies. New connections work. */
    die() {
      for (const socket of open) {
        socket.removeAllListeners("data");
        socket.pause();
      }
    },
  };
}

/** The application in `crates/leynet-host/examples/wasm_application.rs`. */
export class NativeApplication {
  #child;
  #next = 1;
  #calls = new Map();

  constructor(t, endpoint, namespace) {
    const program = built(
      "LEYNET_NATIVE_APP_BIN",
      "debug/examples/wasm_application",
      "release/examples/wasm_application",
    );
    this.#child = start(program, [endpoint, namespace], { stdio: ["pipe", "pipe", "inherit"] });
    t.after(() => stop(this.#child));
    readline.createInterface({ input: this.#child.stdout }).on("line", (line) => {
      const [, number, state, result] = /^(\d+) (ok|error) (.*)$/.exec(line);
      const call = this.#calls.get(number);
      this.#calls.delete(number);
      if (state === "ok") call.resolve(result);
      else call.reject(new Error(result));
    });
    this.#child.once("exit", () => {
      for (const call of this.#calls.values()) call.reject(new Error("the application is gone"));
    });
  }

  /** Runs a command and returns its result. Several can run at the same time. */
  run(...words) {
    const number = String(this.#next++);
    return new Promise((resolve, reject) => {
      this.#calls.set(number, { resolve, reject });
      this.#child.stdin.write(`${number} ${words.join(" ")}\n`);
    });
  }
}

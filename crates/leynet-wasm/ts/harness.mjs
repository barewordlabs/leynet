/**
 * What the tests of named channels share: two clients with a relay inside this
 * process, a real meeting point, and a native application.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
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
const { setTimeout: later, setImmediate: soon, performance } = globalThis;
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
        if (relay.echoes === "send") relay.#pass(socket, bytes);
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

async function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exit = once(child, "exit");
  child.kill("SIGTERM");
  const timer = later(() => child.kill("SIGKILL"), 5000);
  await exit;
  clearTimeout(timer);
}

/** A real meeting point, until the test ends. Returns its endpoint. */
export async function startMeetingPoint(t) {
  const program = built("LEYNET_MEET_BIN", "debug/leynet-meet", "release/leynet-meet");
  // Somebody else can take a port that was free a moment ago.
  for (let attempt = 0; attempt < 10; attempt++) {
    const endpoint = `127.0.0.1:${await freePort()}`;
    const child = spawn(program, ["--listen", endpoint], { stdio: ["ignore", "ignore", "pipe"] });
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
    this.#child = spawn(program, [endpoint, namespace], { stdio: ["pipe", "pipe", "inherit"] });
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

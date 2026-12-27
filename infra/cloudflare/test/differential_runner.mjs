/**
 * Deterministic stdin/stdout JSON script runner driving `MeetingSwitchCore`
 * for differential conformance tests against Rust `leynet_host::meeting::Switch`.
 *
 * Reads a JSON object `{ limits?: {...}, passKeys?: [...], ops: [...] }` from stdin and writes
 * `{ results: [...] }` to stdout.
 */
import { Passes } from "../src/pass.mjs";
import { MeetingSwitchCore } from "../src/switch.mjs";

class FakeWs {
  constructor() {
    this.attachment = null;
    this.sent = [];
    this.closed = false;
  }
  serializeAttachment(v) {
    this.attachment = JSON.parse(JSON.stringify(v));
  }
  deserializeAttachment() {
    return this.attachment ? JSON.parse(JSON.stringify(this.attachment)) : null;
  }
  send(payload) {
    if (this.closed) throw new Error("closed");
    this.sent.push(Buffer.from(payload).toString("hex"));
  }
  close() {
    this.closed = true;
  }
}

const chunks = [];
for await (const chunk of process.stdin) {
  chunks.push(chunk);
}
const input = JSON.parse(Buffer.concat(chunks).toString("utf8"));

let nowMs = 1_700_000_000_000;
let seq = 1;
let alarmMs = null;
const accepted = new Set();
const sockets = new Map();

const adapter = {
  getWebSockets: () => [...accepted].filter((ws) => !ws.closed),
  acceptWebSocket: (ws) => accepted.add(ws),
  getAlarm: async () => alarmMs,
  setAlarm: async (ts) => {
    alarmMs = ts;
  },
  now: () => nowMs,
  newId: () => `ws-${seq++}`,
  log: () => {},
};

const passes = input.passKeys?.length > 0 ? new Passes(input.passKeys) : null;
const core = new MeetingSwitchCore(adapter, input.limits ?? {}, passes);
const results = [];

for (const op of input.ops) {
  if (op.type === "connect") {
    const ws = new FakeWs();
    const ok = await core.acceptSocket(ws, op.ip ?? "127.0.0.1");
    sockets.set(op.client, ws);
    results.push({ ok });
  } else if (op.type === "send") {
    const ws = sockets.get(op.client);
    const bytes = Uint8Array.from(Buffer.from(op.hex, "hex"));
    await core.handleMessage(ws, bytes);
    results.push({ closed: ws.closed });
  } else if (op.type === "close") {
    const ws = sockets.get(op.client);
    core.handleClose(ws);
    results.push({ closed: true });
  } else if (op.type === "wait") {
    nowMs += op.ms;
    if (alarmMs !== null && alarmMs <= nowMs) await core.handleAlarm();
    results.push({});
  } else if (op.type === "drain") {
    const ws = sockets.get(op.client);
    const frames = ws.sent.splice(0, ws.sent.length);
    results.push({ frames, closed: ws.closed });
  }
}

process.stdout.write(JSON.stringify({ results }));

import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { Passes, readPass } from "../src/pass.mjs";
import { instanceName, readSettings } from "../src/settings.mjs";
import {
  ANSWER_TIMEOUT_MS,
  DATA_WAIT_TIMEOUT_MS,
  EXCHANGE_TIMEOUT_MS,
  FORWARD_IDLE_TIMEOUT_MS,
  JOIN_WAIT_TIMEOUT_MS,
  KIND_DATA,
  KIND_RENDEZVOUS,
  LNR1_VERSION,
  MAX_QUEUED_BYTES,
  MESSAGE_OVERHEAD,
  MeetingSwitchCore,
  OPENING_TIMEOUT_MS,
  PARITY_ANY,
  PARITY_EVEN,
  PARITY_ODD,
  PASS_MISSING,
  PASS_REFUSED,
  Purse,
  QUESTION,
  QUEUE_SHARE,
  REFUSED,
  ROLE_JOINER,
  ROLE_OFFERER,
  ROLE_RESERVE,
  decodeSelectorPolicy,
  isValidLnm1Frame,
  normalizeSourceIp,
  rawPathAndQuery,
  selectorMatchesPolicy,
  validateRegistration,
  validateUpgradeRequest,
} from "../src/switch.mjs";

class FakeWebSocket {
  constructor() {
    this.attachment = null;
    this.sent = [];
    this.closed = null;
    /** The lengths of what this device has not read. Null while it reads everything. */
    this.unread = null;
  }
  get readyState() {
    return this.closed ? 2 : 1;
  }
  get bufferedAmount() {
    return (this.unread ?? []).reduce((sum, length) => sum + length, 0);
  }
  get memory() {
    return this.bufferedAmount + (this.unread?.length ?? 0) * MESSAGE_OVERHEAD;
  }
  serializeAttachment(value) {
    this.attachment = JSON.parse(JSON.stringify(value));
  }
  deserializeAttachment() {
    return this.attachment ? JSON.parse(JSON.stringify(this.attachment)) : null;
  }
  send(payload) {
    if (this.closed) throw new Error("socket closed");
    if (this.unread) this.unread.push(payload.byteLength);
    else this.sent.push(payload instanceof Uint8Array ? new Uint8Array(payload) : payload);
  }
  close(code, reason) {
    if (!this.closed) {
      this.closed = { code, reason };
    }
  }
}

function createHarness(limits, passes) {
  let nowMs = 1_700_000_000_000;
  let seq = 1;
  let alarmMs = null;
  const accepted = new Set();
  const logs = [];

  const adapter = {
    // Like the real one, with the newest first, and also those that are still closing.
    getWebSockets: () => [...accepted].reverse(),
    acceptWebSocket: (ws) => {
      accepted.add(ws);
    },
    getAlarm: async () => alarmMs,
    setAlarm: async (ts) => {
      alarmMs = ts;
    },
    now: () => nowMs,
    newId: () => `ws-${seq++}`,
    log: (event, fields) => {
      logs.push({ event, ...fields });
    },
  };

  let core = new MeetingSwitchCore(adapter, limits, passes);

  return {
    get core() {
      return core;
    },
    get now() {
      return nowMs;
    },
    get alarmMs() {
      return alarmMs;
    },
    logs,
    advance(ms) {
      nowMs += ms;
    },
    hibernateAndWake() {
      core = new MeetingSwitchCore(adapter, limits, passes);
    },
    /** The device has answered the close, or its connection is really gone. */
    gone(ws) {
      accepted.delete(ws);
      core.handleClose(ws);
    },
    async connect(ip = "203.0.113.10") {
      const ws = new FakeWebSocket();
      const ok = await core.acceptSocket(ws, ip);
      return { ws, ok };
    },
  };
}

const APP_A = new Uint8Array([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
const APP_B = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]);

function registration(kind, role, purpose, appDomain, roomBytes) {
  const frame = new Uint8Array(48);
  frame.set([0x4c, 0x4e, 0x52, 0x31], 0); // "LNR1"
  frame[4] = LNR1_VERSION;
  frame[5] = kind;
  frame[6] = role;
  frame[7] = purpose;
  frame.set(appDomain, 8);
  frame.set(roomBytes, 16);
  return frame;
}

function joinRoom(a, b) {
  const room = new Uint8Array(32);
  room[0] = a.charCodeAt(0);
  room[1] = b.charCodeAt(0);
  return room;
}

function reserveRoom(a, b, minTens = "0", maxTens = "9", parity = PARITY_ANY) {
  const room = new Uint8Array(32);
  room[0] = a.charCodeAt(0);
  room[1] = b.charCodeAt(0);
  room[2] = minTens ? minTens.charCodeAt(0) : 0;
  room[3] = maxTens ? maxTens.charCodeAt(0) : 0;
  room[4] = parity;
  return room;
}

function lnm1Frame(fromByte, toByte, kind = 2, totalLen = 1690) {
  const out = new Uint8Array(totalLen);
  out.set([0x4c, 0x4e, 0x4d, 0x31], 0); // "LNM1"
  out.fill(fromByte, 4, 12);
  out.fill(toByte, 12, 20);
  out[36] = kind;
  return out;
}

test("upgrade validation enforces exact /v1/meet path and rejects Origin", () => {
  const makeReq = (url, headers = {}, method = "GET") =>
    new Request(url, { method, headers });

  assert.equal(rawPathAndQuery("https://meet.example.org/v1/meet"), "/v1/meet");
  assert.equal(rawPathAndQuery("https://meet.example.org/v1/meet?"), "/v1/meet?");

  assert.equal(
    validateUpgradeRequest(makeReq("https://meet.example.org/v1/meet", { Upgrade: "websocket" }))
      .ok,
    true,
  );
  assert.equal(
    validateUpgradeRequest(
      makeReq("https://meet.example.org/v1/meet", {
        Upgrade: "websocket",
        Origin: "https://evil.example",
      }),
    ).status,
    404,
  );
  assert.equal(
    validateUpgradeRequest(makeReq("https://meet.example.org/v1/meet?", { Upgrade: "websocket" }))
      .status,
    404,
  );
  assert.equal(
    validateUpgradeRequest(
      makeReq("https://meet.example.org/v1/meet?x=1", { Upgrade: "websocket" }),
    ).status,
    404,
  );
  assert.equal(
    validateUpgradeRequest(makeReq("https://meet.example.org/", { Upgrade: "websocket" })).status,
    404,
  );
  assert.equal(
    validateUpgradeRequest(makeReq("https://meet.example.org/v1/meet", {})).status,
    404,
  );
  assert.equal(
    validateUpgradeRequest(makeReq("http://meet.example.org/v1/meet", { Upgrade: "websocket" }))
      .status,
    404,
  );
  assert.equal(
    validateUpgradeRequest(
      makeReq("https://meet.example.org/v1/meet", {
        Upgrade: "websocket",
        "CF-Visitor": '{"scheme":"http"}',
      }),
    ).status,
    404,
  );
  assert.equal(
    validateUpgradeRequest(makeReq("http://127.0.0.1:8787/v1/meet", { Upgrade: "websocket" })).ok,
    true,
  );
});

test("a door is two lowercase hex digits after the path, and nothing else is", () => {
  const ask = (path) =>
    validateUpgradeRequest(
      new Request(`https://meet.example.org${path}`, { headers: { Upgrade: "websocket" } }),
    );
  assert.deepEqual([ask("/v1/meet").door, ask("/v1/meet/00").door], [null, 0]);
  assert.deepEqual([ask("/v1/meet/a7").door, ask("/v1/meet/ff").door], [0xa7, 255]);
  for (const path of [
    "/v1/meet/", "/v1/meet/0", "/v1/meet/0A", "/v1/meet/008", "/v1/meet/08/", "/v1/meet/08?",
    "/v1/meet08", "/v1/meet/g0", "/v1/meet/%30%30", "/v1/meet/08?x=1",
  ]) {
    assert.equal(ask(path).status, 404, path);
  }
});

test("both sides reach the same instance, and all instances are used", () => {
  assert.equal(instanceName(null, 1), "primary");
  for (const instances of [1, 2, 5, 256]) {
    const names = new Set();
    for (let door = 0; door < 256; door += 1) names.add(instanceName(door, instances));
    assert.equal(names.size, instances);
    // A device that knows no doors meets those behind the first one.
    assert.ok(names.has(instanceName(null, instances)));
  }
});

test("a mistake in the settings never opens the meeting point", () => {
  const key = "ab".repeat(32);
  const open = readSettings({});
  assert.deepEqual([open.passes, open.instances, open.limits.connections], [null, 1, 1024]);
  const closed = readSettings({
    LEYNET_PASS_KEYS: ` ${key} , ${"cd".repeat(32)}`,
    LEYNET_BLOCKED_HOLDERS: "11".repeat(16),
    LEYNET_LIMITS: '{"connections":4096,"relayAllowance":1000000,"relayAllowancePerSecond":1024}',
    LEYNET_INSTANCES: "8",
  });
  assert.deepEqual([closed.passes.keys.length, closed.instances], [2, 8]);
  assert.deepEqual([closed.limits.connections, closed.limits.relayAllowance], [4096, 1000000]);
  for (const wrong of [
    { LEYNET_PASS_KEYS: key.slice(1) },
    { LEYNET_PASS_KEYS: key.toUpperCase() },
    { LEYNET_PASS_KEYS: Array(9).fill(key).join(",") },
    { LEYNET_PASS_KEYS: key, LEYNET_BLOCKED_HOLDERS: "11" },
    { LEYNET_BLOCKED_HOLDERS: "11".repeat(16) },
    { LEYNET_LIMITS: "no" },
    { LEYNET_LIMITS: "null" },
    { LEYNET_LIMITS: "[]" },
    { LEYNET_LIMITS: '{"connection":9}' },
    { LEYNET_LIMITS: '{"constructor":9}' },
    { LEYNET_LIMITS: '{"connections":"9"}' },
    { LEYNET_LIMITS: '{"connections":64}' },
    { LEYNET_LIMITS: '{"relayAllowance":262143,"relayAllowancePerSecond":1024}' },
    { LEYNET_LIMITS: '{"relayAllowance":262144}' },
    { LEYNET_LIMITS: '{"relayAllowancePerSecond":1024}' },
    { LEYNET_LIMITS: '{"relayAllowance":262144,"relayAllowancePerSecond":1023}' },
    { LEYNET_LIMITS: '{"relayAllowance":262144,"relayAllowancePerSecond":262145}' },
    { LEYNET_INSTANCES: "0" },
    { LEYNET_INSTANCES: "257" },
    { LEYNET_INSTANCES: "1.5" },
    { LEYNET_INSTANCES: "x" },
  ]) {
    assert.throws(() => readSettings(wrong), Error, JSON.stringify(wrong));
  }
});

test("IPv6 /64 prefix and IPv4-mapped IPv6 normalization match limits.rs", () => {
  assert.equal(normalizeSourceIp("2001:db8::1"), "2001:0db8:0000:0000::/64");
  assert.equal(normalizeSourceIp("2001:db8::2"), "2001:0db8:0000:0000::/64");
  assert.notEqual(normalizeSourceIp("2001:db8::1"), normalizeSourceIp("2001:db8:0:1::1"));
  assert.equal(normalizeSourceIp("::ffff:192.0.2.42"), "192.0.2.42");
  assert.equal(normalizeSourceIp("192.0.2.42"), "192.0.2.42");
});

test("selector policy and LNR1/LNM1 validators match leynet-core byte-for-byte", () => {
  const oddLow = decodeSelectorPolicy(0x30, 0x34, PARITY_ODD);
  assert.ok(oddLow);
  assert.equal(selectorMatchesPolicy(oddLow, 0x34, 0x37), true);
  assert.equal(selectorMatchesPolicy(oddLow, 0x34, 0x38), false);
  assert.equal(selectorMatchesPolicy(oddLow, 0x35, 0x37), false);

  const evenHigh = decodeSelectorPolicy(0x35, 0x39, PARITY_EVEN);
  assert.ok(evenHigh);
  assert.equal(selectorMatchesPolicy(evenHigh, 0x35, 0x30), true);
  assert.equal(selectorMatchesPolicy(evenHigh, 0x35, 0x31), false);
  assert.equal(selectorMatchesPolicy(evenHigh, 0x34, 0x30), false);

  // Invalid policy bounds rejected.
  assert.equal(decodeSelectorPolicy(0x36, 0x34, PARITY_ANY), null);
  assert.equal(decodeSelectorPolicy(0x30, 0x39, 3), null);

  // Zero DATA room, non-zero DATA purpose, and ROLE_RESERVE on DATA rejected.
  assert.equal(
    validateRegistration(registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, new Uint8Array(32))),
    null,
  );
  assert.equal(
    validateRegistration(
      registration(KIND_DATA, ROLE_OFFERER, 1, APP_A, new Uint8Array(32).fill(7)),
    ),
    null,
  );
  assert.equal(
    validateRegistration(
      registration(KIND_DATA, ROLE_RESERVE, 0, APP_A, new Uint8Array(32).fill(7)),
    ),
    null,
  );

  // Trailing non-zero bytes in join/reserve room rejected.
  const badJoin = joinRoom("5", "2");
  badJoin[2] = 1;
  assert.equal(
    validateRegistration(registration(KIND_RENDEZVOUS, ROLE_OFFERER, 3, APP_A, badJoin)),
    null,
  );
  const badReserve = reserveRoom("2", "7", "0", "4", PARITY_ODD);
  badReserve[5] = 1;
  assert.equal(
    validateRegistration(registration(KIND_RENDEZVOUS, ROLE_RESERVE, 3, APP_A, badReserve)),
    null,
  );
  // Starting digits outside policy rejected on ROLE_RESERVE.
  assert.equal(
    validateRegistration(
      registration(KIND_RENDEZVOUS, ROLE_RESERVE, 3, APP_A, reserveRoom("2", "8", "0", "4", PARITY_ODD)),
    ),
    null,
  );

  // LNM1 framing checks.
  assert.equal(isValidLnm1Frame(lnm1Frame(1, 2, 0, 53)), true);
  assert.equal(isValidLnm1Frame(lnm1Frame(1, 2, 2, 1690)), true);
  assert.equal(isValidLnm1Frame(lnm1Frame(1, 2, 2, 52)), false);
  assert.equal(isValidLnm1Frame(lnm1Frame(1, 2, 2, 1691)), false);
  assert.equal(isValidLnm1Frame(lnm1Frame(1, 1, 2, 100)), false);
  assert.equal(isValidLnm1Frame(lnm1Frame(1, 2, 3, 100)), false);
});

test("DATA match forwards duplex 1690-byte LNM1 frames across hibernation and isolates app_domain", async () => {
  const h = createHarness();
  const room = new Uint8Array(32).fill(0xab);

  const a1 = await h.connect("198.51.100.1");
  const b1 = await h.connect("198.51.100.2");
  const a2 = await h.connect("198.51.100.3");
  const b2 = await h.connect("198.51.100.4");

  await h.core.handleMessage(a1.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  // Same room bytes under APP_B must NOT match APP_A's waiting socket!
  await h.core.handleMessage(b1.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_B, room));
  assert.deepEqual(a1.ws.sent, [new Uint8Array([1])]);
  assert.deepEqual(b1.ws.sent, [new Uint8Array([1])]);

  h.hibernateAndWake();

  await h.core.handleMessage(a2.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  await h.core.handleMessage(b2.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_B, room));
  assert.deepEqual(a1.ws.sent, [new Uint8Array([1]), new Uint8Array([2])]);
  assert.deepEqual(a2.ws.sent, [new Uint8Array([1]), new Uint8Array([2])]);
  assert.deepEqual(b1.ws.sent, [new Uint8Array([1]), new Uint8Array([2])]);
  assert.deepEqual(b2.ws.sent, [new Uint8Array([1]), new Uint8Array([2])]);

  h.hibernateAndWake();

  const p1 = lnm1Frame(0x11, 0x22, 2, 1690);
  const p2 = lnm1Frame(0x22, 0x11, 1, 1690);
  await h.core.handleMessage(a1.ws, p1);
  await h.core.handleMessage(a2.ws, p2);

  assert.deepEqual(a2.ws.sent[2], p1);
  assert.deepEqual(a1.ws.sent[2], p2);
  // APP_B pair stays completely untouched.
  assert.equal(b1.ws.sent.length, 2);
  assert.equal(b2.ws.sent.length, 2);

  // Invalid LNM1 (from == to) tears down only APP_A pair.
  await h.core.handleMessage(a1.ws, lnm1Frame(0xaa, 0xaa, 0, 100));
  assert.ok(a1.ws.closed);
  assert.ok(a2.ws.closed);
  assert.equal(b1.ws.closed, null);
  assert.equal(b2.ws.closed, null);
});

test("an echo goes back to its sender, counts like any message, and keeps nothing open", async () => {
  const h = createHarness({ bytesPerSecond: 4 * 256 });
  const room = new Uint8Array(32).fill(0xcd);
  const [one, two] = [await h.connect("198.51.100.1"), await h.connect("198.51.100.2")];
  await h.core.handleMessage(one.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  await h.core.handleMessage(two.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  h.advance(1000);
  h.hibernateAndWake();

  const echo = Uint8Array.of(8, 7, 6, 5, 4, 3, 2, 1);
  for (let n = 0; n < 4; n++) await h.core.handleMessage(one.ws, echo);
  assert.deepEqual(one.ws.sent.slice(2), [echo, echo, echo, echo]);
  assert.equal(two.ws.sent.length, 2);

  h.advance(FORWARD_IDLE_TIMEOUT_MS - 2000);
  await h.core.handleMessage(one.ws, echo);
  await h.core.handleAlarm();
  assert.equal(one.ws.closed, null);
  h.advance(2000);
  await h.core.handleAlarm();
  assert.ok(one.ws.closed && two.ws.closed, "a pair that only asks for echoes is idle");

  const [three, four] = [await h.connect("198.51.100.3"), await h.connect("198.51.100.4")];
  await h.core.handleMessage(three.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  await h.core.handleMessage(four.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  h.advance(1000);
  for (let n = 0; n < 5; n++) await h.core.handleMessage(three.ws, echo);
  assert.equal(three.ws.closed?.code, 1008);
  assert.ok(four.ws.closed);
});

test("same-polarity DATA registration replaces the waiter that its device lost", async () => {
  const h = createHarness();
  const room = new Uint8Array(32).fill(0xcd);

  const host1 = await h.connect("198.51.100.1");
  const host2 = await h.connect("198.51.100.2");
  const joiner = await h.connect("198.51.100.3");

  await h.core.handleMessage(host1.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  await h.core.handleMessage(host2.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  assert.ok(host1.ws.closed);
  assert.equal(host2.ws.closed, null);

  await h.core.handleMessage(joiner.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  assert.deepEqual(host2.ws.sent, [new Uint8Array([1]), new Uint8Array([2])]);
  assert.deepEqual(joiner.ws.sent, [new Uint8Array([1]), new Uint8Array([2])]);
});

/** Two devices that are connected, and their label. */
async function matched(h, fill = 0xcd) {
  const room = new Uint8Array(32).fill(fill);
  const [host, guest] = [await h.connect(`198.51.${fill}.1`), await h.connect(`198.51.${fill}.2`)];
  await h.core.handleMessage(host.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  await h.core.handleMessage(guest.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  assert.equal(guest.ws.sent.length, 2);
  return { room, host: host.ws, guest: guest.ws };
}

const QUESTION_BYTES = Uint8Array.from(QUESTION);

test("a device that comes back over another network takes its peer along", async () => {
  for (const [role, sleeps] of [
    [ROLE_OFFERER, false],
    [ROLE_JOINER, true],
  ]) {
    const h = createHarness();
    const { room, host, guest } = await matched(h);
    const [lost, peer] = role === ROLE_OFFERER ? [host, guest] : [guest, host];
    h.advance(FORWARD_IDLE_TIMEOUT_MS / 2);
    const again = await h.connect("203.0.113.77");
    await h.core.handleMessage(again.ws, registration(KIND_DATA, role, 0, APP_A, room));
    assert.deepEqual(again.ws.sent, [new Uint8Array([1])]);
    // The old connection is asked, and nobody is there any more.
    assert.deepEqual(lost.sent.at(-1), QUESTION_BYTES);
    assert.equal(peer.sent.length, 2);
    assert.ok(h.alarmMs <= h.now + ANSWER_TIMEOUT_MS);
    if (sleeps) h.hibernateAndWake();
    h.advance(ANSWER_TIMEOUT_MS - 1);
    await h.core.handleMessage(peer, lnm1Frame(1, 2, 2, 100));
    await h.core.handleAlarm();
    assert.ok(!host.closed && !guest.closed);
    h.advance(1);
    await h.core.handleAlarm();
    assert.ok(host.closed && guest.closed);
    assert.equal(again.ws.closed, null);
    // The peer has lost its connection and returns.
    const back = await h.connect("203.0.113.78");
    const other = role === ROLE_OFFERER ? ROLE_JOINER : ROLE_OFFERER;
    await h.core.handleMessage(back.ws, registration(KIND_DATA, other, 0, APP_A, room));
    assert.deepEqual(again.ws.sent.at(-1), new Uint8Array([2]));
    const frame = lnm1Frame(1, 2, 2, 100);
    await h.core.handleMessage(again.ws, frame);
    assert.deepEqual(back.ws.sent.at(-1), frame);
  }

  // It is over at once if the old connection is known to be closed.
  const h = createHarness();
  const { room, host, guest } = await matched(h);
  host.send = () => {
    throw new Error("socket closed");
  };
  const again = await h.connect("203.0.113.77");
  await h.core.handleMessage(again.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  assert.ok(host.closed && guest.closed);
});

test("two copies of a device leave each other alone", async () => {
  const frame = lnm1Frame(1, 2, 2, 100);
  // Any message shows that the older one is there. The switch sends none of them back.
  for (const [answer, sleeps] of [
    [QUESTION_BYTES, false],
    [QUESTION_BYTES, true],
    [frame, false],
    [Uint8Array.of(8, 7, 6, 5, 4, 3, 2, 1), false],
  ]) {
    const h = createHarness();
    const { room, host, guest } = await matched(h);
    const copy = await h.connect("203.0.113.77");
    await h.core.handleMessage(copy.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
    assert.deepEqual(host.sent.at(-1), QUESTION_BYTES);
    h.advance(100);
    const before = host.sent.length;
    await h.core.handleMessage(host, answer);
    assert.equal(host.sent.length, before + (answer.length === 8 && answer !== QUESTION_BYTES));
    if (sleeps) h.hibernateAndWake();
    h.advance(ANSWER_TIMEOUT_MS);
    await h.core.handleAlarm();
    assert.ok(!host.closed && !guest.closed && !copy.ws.closed);
    // A second time as well, and once the first one leaves, the other takes over.
    await h.core.handleMessage(copy.ws, frame).catch(() => {});
    const next = await h.connect("203.0.113.78");
    await h.core.handleMessage(next.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
    await h.core.handleMessage(host, QUESTION_BYTES);
    h.advance(ANSWER_TIMEOUT_MS + 1000);
    await h.core.handleAlarm();
    assert.ok(!host.closed && !guest.closed);
    h.gone(host);
    assert.ok(guest.closed);
    const back = await h.connect("203.0.113.79");
    await h.core.handleMessage(back.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
    assert.deepEqual(next.ws.sent.at(-1), new Uint8Array([2]));
  }

  // Both devices run twice. Each pair stays as it is, however often somebody asks.
  const h = createHarness();
  const first = await matched(h);
  const second = await matched(h);
  const all = [first.host, first.guest, second.host, second.guest];
  assert.deepEqual(first.host.sent.at(-1), QUESTION_BYTES);
  assert.deepEqual(first.guest.sent.at(-1), QUESTION_BYTES);
  for (let n = 0; n < 5; n++) {
    for (const ws of all) await h.core.handleMessage(ws, QUESTION_BYTES);
    h.advance(ANSWER_TIMEOUT_MS + 1000);
    await h.core.handleAlarm();
    assert.ok(all.every((ws) => !ws.closed));
    const third = await h.connect("203.0.113.77");
    await h.core.handleMessage(
      third.ws,
      registration(KIND_DATA, n % 2 ? ROLE_OFFERER : ROLE_JOINER, 0, APP_A, first.room),
    );
    h.gone(third.ws);
  }
  for (const [from, to] of [
    [first.host, first.guest],
    [second.guest, second.host],
  ]) {
    await h.core.handleMessage(from, frame);
    assert.deepEqual(to.sent.at(-1), frame);
  }
  // The last question went to both guests, and the first one never answers.
  h.advance(ANSWER_TIMEOUT_MS);
  await h.core.handleAlarm();
  assert.ok(first.host.closed && first.guest.closed);
  assert.ok(!second.host.closed && !second.guest.closed);
});

test("a question that nobody answers ends one pair, and later ones do not delay that", async () => {
  const h = createHarness();
  const [first, second] = [await matched(h), await matched(h)];
  const other = await matched(h, 0x77);
  for (const ws of [first.guest, second.host, second.guest]) {
    await h.core.handleMessage(ws, QUESTION_BYTES);
  }
  for (let n = 0; n < 3; n++) {
    h.advance(ANSWER_TIMEOUT_MS / 3);
    const again = await h.connect("203.0.113.77");
    await h.core.handleMessage(
      again.ws,
      registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, first.room),
    );
    await h.core.handleMessage(second.host, lnm1Frame(1, 2, 2, 100));
  }
  await h.core.handleAlarm();
  assert.ok(first.host.closed && first.guest.closed);
  assert.ok(!second.host.closed && !second.guest.closed);
  assert.equal(other.host.sent.length, 2, "nobody asks other rooms");
});

test("an echo that cannot be sent loses nothing that comes after it", async () => {
  const h = createHarness();
  const { host, guest } = await matched(h);
  const [before, after] = [lnm1Frame(1, 2, 2, 100), lnm1Frame(1, 2, 2, 200)];
  await h.core.handleMessage(host, before);
  // The sender is gone already. Its last messages are still here.
  const send = host.send;
  host.send = () => {
    throw new Error("socket closed");
  };
  await h.core.handleMessage(host, Uint8Array.of(8, 7, 6, 5, 4, 3, 2, 1));
  await h.core.handleMessage(host, after);
  host.send = send;
  assert.deepEqual(guest.sent.slice(2), [before, after]);
});

test("a connection that still closes never comes back after hibernation", async () => {
  const h = createHarness();
  const room = new Uint8Array(32).fill(0xcd);
  // This device changes its network while it waits, and its first connection is dead.
  const [lost, again] = [await h.connect("198.51.100.1"), await h.connect("203.0.113.77")];
  await h.core.handleMessage(lost.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  await h.core.handleMessage(again.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  assert.ok(lost.ws.closed);
  h.hibernateAndWake();
  const peer = await h.connect("198.51.100.2");
  await h.core.handleMessage(peer.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  assert.deepEqual(again.ws.sent.at(-1), new Uint8Array([2]));
  assert.deepEqual(peer.ws.sent, [new Uint8Array([1]), new Uint8Array([2])]);
  // The old one ends at last, which changes nothing.
  h.hibernateAndWake();
  h.gone(lost.ws);
  const frame = lnm1Frame(1, 2, 2, 100);
  await h.core.handleMessage(peer.ws, frame);
  assert.deepEqual(again.ws.sent.at(-1), frame);
  // It counts for nobody any more either.
  assert.equal(h.core.socketsById.size, 2);
  assert.equal(h.core.sourceCounts.has("198.51.100.1"), false);

  // The same for a whole pair that was replaced.
  const next = await h.connect("203.0.113.78");
  await h.core.handleMessage(next.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  h.advance(ANSWER_TIMEOUT_MS);
  await h.core.handleAlarm();
  assert.ok(again.ws.closed && peer.ws.closed);
  const asked = again.ws.sent.length;
  h.hibernateAndWake();
  const back = await h.connect("198.51.100.2");
  await h.core.handleMessage(back.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  assert.deepEqual(back.ws.sent.at(-1), new Uint8Array([2]));
  assert.equal(h.core.socketsById.size, 2);
  assert.equal(again.ws.sent.length, asked);
});

test("receivers that do not read cannot fill the memory", async () => {
  const flood = async (h, from, frame, count) => {
    for (let n = 0; n < count; n++) {
      if (n % 1000 === 0) h.advance(1000);
      await h.core.handleMessage(from, frame);
    }
  };
  for (const length of [53, 1690]) {
    const h = createHarness({ perSource: 1000 });
    const frame = lnm1Frame(1, 2, 2, length);
    // One gets a good part of it, and its connection stays.
    const first = await matched(h, 1);
    first.guest.unread = [];
    await flood(h, first.host, frame, 20_000);
    const share = MAX_QUEUED_BYTES / 9;
    assert.ok(first.guest.memory <= share + 2000 && first.guest.memory > share * 0.9);
    assert.equal(first.guest.closed, null);
    assert.equal(h.logs.filter((entry) => entry.reason === "slow_receiver").length, 1);

    // Many share what there is, whether their connections are still open or not.
    const slow = [first];
    for (let fill = 2; fill <= 60; fill++) {
      const pair = await matched(h, fill);
      pair.guest.unread = [];
      await flood(h, pair.host, frame, 3000);
      if (fill % 2) h.gone(pair.host);
      slow.push(pair);
    }
    const memory = () => slow.reduce((sum, { guest }) => sum + guest.memory, 0);
    assert.ok(slow.some(({ guest }) => guest.closed));
    assert.ok(memory() <= MAX_QUEUED_BYTES, `${memory()}`);
    assert.ok(memory() > MAX_QUEUED_BYTES * 0.8);

    // Whoever reads gets everything, whatever the others do.
    const good = await matched(h, 90);
    await flood(h, good.host, frame, 500);
    assert.equal(good.guest.sent.length, 502);

    // Also after hibernation, and once the others have left.
    h.hibernateAndWake();
    const another = await matched(h, 91);
    another.guest.unread = [];
    await flood(h, another.host, frame, 3000);
    assert.ok(memory() + another.guest.memory <= MAX_QUEUED_BYTES * 1.3);
    for (const { guest } of slow.slice(1)) h.gone(guest);
    first.guest.unread = null;
    await flood(h, first.host, frame, 1000);
    assert.equal(first.guest.sent.length, 1002);
    h.gone(another.guest);
    assert.equal(h.core.queuedBytes, 0);
    assert.equal(h.core.queues.size, 0);
  }

  // One that reads slowly all the time is not taken for one that does not.
  const h = createHarness();
  const { host, guest } = await matched(h);
  guest.unread = [];
  for (let n = 0; n < 50_000; n++) {
    if (n % 1000 === 0) h.advance(1000);
    await h.core.handleMessage(host, lnm1Frame(1, 2, 2, n % 2 ? 1690 : 60));
    if (guest.unread.length > 500) guest.unread.shift();
  }
  assert.equal(guest.unread.length, 500);
  assert.equal(h.logs.filter((entry) => entry.reason === "slow_receiver").length, 0);
  assert.ok(h.core.queuedBytes < 2 * guest.memory);

  // An echo is an answer that somebody has to read as well.
  host.unread = [];
  h.advance(1000);
  await flood(h, host, Uint8Array.of(8, 7, 6, 5, 4, 3, 2, 1), 40_000);
  assert.ok(host.memory < MAX_QUEUED_BYTES / QUEUE_SHARE);
});

test("same-polarity rendezvous registration is refused without disturbing waiter", async () => {
  const h = createHarness();
  const host1 = await h.connect("198.51.100.1");
  const host2 = await h.connect("198.51.100.2");
  const offer = registration(KIND_RENDEZVOUS, ROLE_OFFERER, 0, APP_A, joinRoom("4", "2"));
  await h.core.handleMessage(host1.ws, offer);
  await h.core.handleMessage(host2.ws, offer);
  assert.ok(host2.ws.closed);
  assert.equal(host1.ws.closed, null);
});

test("ROLE_RESERVE enforces SelectorPolicy, wraps around, isolates app_domain, and returns [0,0,0] when full", async () => {
  const h = createHarness({ offersPerSource: 100, perSource: 128 });
  const allocated = new Set();
  const policy = decodeSelectorPolicy(0x30, 0x34, PARITY_ODD);

  for (let i = 0; i < 25; i++) {
    const c = await h.connect("198.51.100.1");
    assert.equal(c.ok, true);
    await h.core.handleMessage(
      c.ws,
      registration(KIND_RENDEZVOUS, ROLE_RESERVE, 0, APP_A, reserveRoom("4", "9", "0", "4", PARITY_ODD)),
    );
    const ack = c.ws.sent[0];
    assert.equal(ack.length, 3);
    assert.equal(ack[0], 1);
    assert.equal(selectorMatchesPolicy(policy, ack[1], ack[2]), true);
    allocated.add(String.fromCharCode(ack[1], ack[2]));
  }
  assert.equal(allocated.size, 25);

  const extra = await h.connect("198.51.100.2");
  await h.core.handleMessage(
    extra.ws,
    registration(KIND_RENDEZVOUS, ROLE_RESERVE, 0, APP_A, reserveRoom("0", "1", "0", "4", PARITY_ODD)),
  );
  assert.deepEqual(extra.ws.sent, [new Uint8Array([0, 0, 0])]);
  assert.ok(extra.ws.closed);

  // Different app_domain gets slot 01 immediately despite APP_A being full.
  const otherApp = await h.connect("198.51.100.3");
  await h.core.handleMessage(
    otherApp.ws,
    registration(KIND_RENDEZVOUS, ROLE_RESERVE, 0, APP_B, reserveRoom("0", "1", "0", "4", PARITY_ODD)),
  );
  assert.deepEqual(otherApp.ws.sent, [new Uint8Array([1, 0x30, 0x31])]);
});

test("4-step LNJ1 exchange completes across hibernation and checks purpose byte", async () => {
  const h = createHarness();
  const purpose = 42;
  const host = await h.connect("198.51.100.1");
  const guest = await h.connect("198.51.100.2");

  // Joiner arriving before host is rejected immediately.
  const earlyGuest = await h.connect("198.51.100.3");
  await h.core.handleMessage(
    earlyGuest.ws,
    registration(KIND_RENDEZVOUS, ROLE_JOINER, purpose, APP_A, joinRoom("7", "4")),
  );
  assert.ok(earlyGuest.ws.closed);

  // Host reserves slot 74 in range 5..9.
  await h.core.handleMessage(
    host.ws,
    registration(KIND_RENDEZVOUS, ROLE_RESERVE, purpose, APP_A, reserveRoom("7", "4", "5", "9", PARITY_ANY)),
  );
  assert.deepEqual(host.ws.sent, [new Uint8Array([1, 0x37, 0x34])]);

  // Guest joins slot 74.
  await h.core.handleMessage(
    guest.ws,
    registration(KIND_RENDEZVOUS, ROLE_JOINER, purpose, APP_A, joinRoom("7", "4")),
  );
  assert.deepEqual(host.ws.sent[1], new Uint8Array([2]));
  assert.deepEqual(guest.ws.sent, [new Uint8Array([1]), new Uint8Array([2])]);

  // Step 0: guest -> host ("LNJ1", 4 B)
  const step0 = new Uint8Array([0x4c, 0x4e, 0x4a, 0x31]);
  await h.core.handleMessage(guest.ws, step0);
  assert.deepEqual(host.ws.sent[2], step0);

  h.hibernateAndWake();

  // Step 1: host -> guest (66 B, first byte === purpose)
  const step1 = new Uint8Array(66).fill(0x22);
  step1[0] = purpose;
  await h.core.handleMessage(host.ws, step1);
  assert.deepEqual(guest.ws.sent[2], step1);

  // Step 2: guest -> host (98 B)
  const step2 = new Uint8Array(98).fill(0x33);
  await h.core.handleMessage(guest.ws, step2);
  assert.deepEqual(host.ws.sent[3], step2);

  h.hibernateAndWake();

  // Step 3: host -> guest (32 B) -> completes and closes both legs cleanly.
  const step3 = new Uint8Array(32).fill(0x44);
  await h.core.handleMessage(host.ws, step3);
  assert.deepEqual(guest.ws.sent[3], step3);
  assert.equal(host.ws.closed?.code, 1000);
  assert.equal(guest.ws.closed?.code, 1000);
});

test("LNJ1 rejects bad magic, wrong purpose byte, text frames, and early waiter messages", async () => {
  const h = createHarness();

  const textWs = await h.connect("198.51.100.1");
  await h.core.handleMessage(textWs.ws, "hello");
  assert.equal(textWs.ws.closed?.code, 1003);

  const waiter = await h.connect("198.51.100.2");
  await h.core.handleMessage(
    waiter.ws,
    registration(KIND_RENDEZVOUS, ROLE_RESERVE, 2, APP_A, reserveRoom("1", "2")),
  );
  await h.core.handleMessage(waiter.ws, new Uint8Array([1, 2, 3]));
  assert.equal(waiter.ws.closed?.code, 1002);

  const host = await h.connect("198.51.100.3");
  const guest = await h.connect("198.51.100.4");
  await h.core.handleMessage(
    host.ws,
    registration(KIND_RENDEZVOUS, ROLE_RESERVE, 2, APP_A, reserveRoom("1", "2")),
  );
  await h.core.handleMessage(
    guest.ws,
    registration(KIND_RENDEZVOUS, ROLE_JOINER, 2, APP_A, joinRoom("1", "2")),
  );
  await h.core.handleMessage(guest.ws, new Uint8Array([0x4c, 0x4e, 0x4a, 0x31]));
  const badStep1 = new Uint8Array(66);
  badStep1[0] = 3; // Mismatched purpose (expected 2)
  await h.core.handleMessage(host.ws, badStep1);
  assert.equal(host.ws.closed?.code, 1002);
  assert.equal(guest.ws.closed?.code, 1002);
});

test("alarm reaps opening, waiting, exchange, and idle forwarding timeouts cleanly", async () => {
  const h = createHarness();

  const stuck = await h.connect("198.51.100.1");
  assert.ok(h.alarmMs !== null);
  h.advance(OPENING_TIMEOUT_MS + 1);
  await h.core.handleAlarm();
  assert.ok(stuck.ws.closed);

  const waiter = await h.connect("198.51.100.2");
  await h.core.handleMessage(
    waiter.ws,
    registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, new Uint8Array(32).fill(9)),
  );
  h.advance(DATA_WAIT_TIMEOUT_MS + 1);
  await h.core.handleAlarm();
  assert.ok(waiter.ws.closed);

  const host = await h.connect("198.51.100.3");
  const guest = await h.connect("198.51.100.4");
  await h.core.handleMessage(
    host.ws,
    registration(KIND_RENDEZVOUS, ROLE_RESERVE, 7, APP_A, reserveRoom("6", "1")),
  );
  await h.core.handleMessage(
    guest.ws,
    registration(KIND_RENDEZVOUS, ROLE_JOINER, 7, APP_A, joinRoom("6", "1")),
  );
  h.advance(EXCHANGE_TIMEOUT_MS + 1);
  await h.core.handleAlarm();
  assert.ok(host.ws.closed);
  assert.ok(guest.ws.closed);

  const d1 = await h.connect("198.51.100.5");
  const d2 = await h.connect("198.51.100.6");
  const room = new Uint8Array(32).fill(5);
  await h.core.handleMessage(d1.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  await h.core.handleMessage(d2.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  h.advance(30_000);
  await h.core.handleMessage(d1.ws, lnm1Frame(1, 2, 2, 100));
  h.advance(FORWARD_IDLE_TIMEOUT_MS - 30_000 + 1);
  await h.core.handleAlarm();
  assert.ok(d1.ws.closed);
  assert.ok(d2.ws.closed);

  const jHost = await h.connect("198.51.100.7");
  await h.core.handleMessage(
    jHost.ws,
    registration(KIND_RENDEZVOUS, ROLE_RESERVE, 7, APP_A, reserveRoom("8", "0")),
  );
  h.advance(JOIN_WAIT_TIMEOUT_MS + 1);
  await h.core.handleAlarm();
  assert.ok(jHost.ws.closed);
});

test("per-leg byte rate limit and per-source IPv6 /64 admission limits enforce caps", async () => {
  const h = createHarness({ perSource: 2, bytesPerSecond: 1024 });

  const c1 = await h.connect("2001:db8::1");
  const c2 = await h.connect("2001:db8::2");
  const c3 = await h.connect("2001:db8::3");
  const c4 = await h.connect("2001:db8:0:1::1");
  assert.equal(c1.ok, true);
  assert.equal(c2.ok, true);
  assert.equal(c3.ok, false);
  assert.equal(c4.ok, true);

  const room = new Uint8Array(32).fill(3);
  await h.core.handleMessage(c1.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  await h.core.handleMessage(c4.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  await h.core.handleMessage(c1.ws, lnm1Frame(1, 2, 2, 600));
  assert.equal(c1.ws.closed, null);
  await h.core.handleMessage(c1.ws, lnm1Frame(1, 2, 2, 600));
  assert.equal(c1.ws.closed?.code, 1008);
  assert.equal(c4.ws.closed?.code, 1008);

  h.core.handleClose(c2.ws);
  h.hibernateAndWake();
  const c5 = await h.connect("2001:db8::9");
  assert.equal(c5.ok, true);
});

test("structured logs never leak room keys, app domains, client IPs, or payload bytes", async () => {
  const h = createHarness();
  const room = new Uint8Array(32).fill(0xef);
  const ip = "203.0.113.77";
  const a = await h.connect(ip);
  const b = await h.connect("198.51.100.88");
  await h.core.handleMessage(a.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  await h.core.handleMessage(b.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  const serialized = JSON.stringify(h.logs);
  assert.equal(serialized.includes(ip), false);
  assert.equal(serialized.includes("198.51.100.88"), false);
  assert.equal(serialized.includes("efefefef"), false);
  assert.equal(serialized.includes("11223344"), false);
});

test("hibernation preserves admission state, and only a matched data pair keeps its label", async () => {
  const h = createHarness({ perSource: 1 });
  const room = new Uint8Array(32).fill(0x42);
  const a = await h.connect("192.0.2.9");
  await h.core.handleMessage(a.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  const waiting = a.ws.deserializeAttachment();
  assert.equal(waiting.sourceKey, "192.0.2.9");
  assert.equal(waiting.roomKey, "001122334455667788" + "42".repeat(32));
  h.hibernateAndWake();
  assert.equal((await h.connect("192.0.2.9")).ok, false);
  const b = await h.connect("2001:db8::1234");
  await h.core.handleMessage(b.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  assert.equal(b.ws.deserializeAttachment().sourceKey, normalizeSourceIp("2001:db8::1234"));
  for (const { ws } of [a, b]) {
    const state = ws.deserializeAttachment();
    assert.equal(state.phase, "forwarding");
    assert.equal(state.roomKey, null);
    assert.equal(state.pairKey, waiting.roomKey);
  }
  const [host, guest] = [await h.connect("192.0.2.10"), await h.connect("192.0.2.11")];
  const join = (role, room) => registration(KIND_RENDEZVOUS, role, 7, APP_A, room);
  await h.core.handleMessage(host.ws, join(ROLE_OFFERER, joinRoom("4", "2")));
  await h.core.handleMessage(guest.ws, join(ROLE_JOINER, joinRoom("4", "2")));
  for (const { ws } of [host, guest]) {
    const state = ws.deserializeAttachment();
    assert.equal(state.phase, "exchanging");
    assert.ok(!state.roomKey && !state.pairKey);
  }
});

test("global handshakes limit caps concurrent opening sockets across distinct IPs and sanitizes multi-byte UTF-8 close reasons", async () => {
  const h = createHarness({ handshakes: 2, connections: 16, perSource: 4 });
  const c1 = await h.connect("198.51.100.1");
  const c2 = await h.connect("198.51.100.2");
  const c3 = await h.connect("198.51.100.3");
  assert.equal(c1.ok, true);
  assert.equal(c2.ok, true);
  assert.equal(c3.ok, false, "third distinct IP must be refused when global handshakes cap is full");

  // Completing registration frees an opening slot.
  const room = new Uint8Array(32).fill(0x55);
  await h.core.handleMessage(c1.ws, registration(KIND_DATA, ROLE_OFFERER, 0, APP_A, room));
  const c4 = await h.connect("198.51.100.4");
  assert.equal(c4.ok, true);

  // Match c1 and c4, then close c1 with a 50-emoji reason (200 UTF-8 bytes > 123-byte RFC 6455 cap).
  await h.core.handleMessage(c4.ws, registration(KIND_DATA, ROLE_JOINER, 0, APP_A, room));
  h.core.handleClose(c1.ws, 1000, "🚀".repeat(50));
  assert.equal(c4.ws.closed?.reason, "peer closed");
});

/** Somebody who issues passes, made with Node.js alone, as another program would. */
function issuer(byte) {
  const der = Buffer.from("302e020100300506032b657004220420", "hex");
  const key = createPrivateKey({
    format: "der",
    type: "pkcs8",
    key: Buffer.concat([der, Buffer.alloc(32, byte)]),
  });
  const publicKey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32);
  const issue = (name, until) => {
    const seconds = Buffer.alloc(8);
    seconds.writeBigUInt64BE(BigInt(until));
    const body = Buffer.concat([Buffer.from("LNP1"), Buffer.from(holder(name), "hex"), seconds]);
    const signed = Buffer.concat([Buffer.from("leynet/v1/meeting-pass\0"), body]);
    return new Uint8Array(Buffer.concat([body, sign(null, signed, key)]));
  };
  return { publicKey: publicKey.toString("hex"), issue };
}

const holder = (name) =>
  createHash("sha256").update("leynet/v1/pass-holder\0").update(name).digest("hex").slice(0, 32);
const START = 1_700_000_000;
const LATER = START + 1_000_000;
const ours = issuer(1);
const passes = () => new Passes([issuer(3).publicKey, ours.publicKey], [holder("blocked")]);
const withPass = (frame, pass) => new Uint8Array(pass ? [...frame, ...pass] : frame);
const data = (role, n, pass) =>
  withPass(registration(KIND_DATA, role, 0, APP_A, new Uint8Array(32).fill(n)), pass);
const answers = (ws) => ws.sent.map((bytes) => [...bytes]);
const wasRefused = (ws, reason) => {
  assert.deepEqual(answers(ws).at(-1), [REFUSED, reason]);
  assert.equal(ws.closed?.code, 1008);
};

test("a pass is the same wherever it is issued, and nobody can change one", async () => {
  const known = readFileSync(
    new URL("../../../crates/leynet-host/src/meeting/pass.txt", import.meta.url),
    "utf8",
  ).trim();
  const pass = ours.issue("license 4711", 1_800_000_000);
  assert.equal(Buffer.from(pass).toString("hex"), known);
  const now = START * 1000;
  assert.equal(await passes().accepts(readPass(pass), now), true);
  assert.equal(await passes().accepts(readPass(pass), 1_800_000_000_000 - 1), true);
  assert.equal(await passes().accepts(readPass(pass), 1_800_000_000_000), false);
  assert.equal(await passes().accepts(readPass(ours.issue("blocked", LATER)), now), false);
  assert.equal(await passes().accepts(readPass(issuer(2).issue("one", LATER)), now), false);
  for (let at = 0; at < pass.length; at += 1) {
    const other = Uint8Array.from(pass);
    other[at] ^= 1;
    const read = readPass(other);
    assert.equal(at < 4, read === null);
    if (read) assert.equal(await passes().accepts(read, now), false, String(at));
  }
  const farAway = readPass(ours.issue("one", 2n ** 64n - 1n));
  assert.equal(await passes().accepts(farAway, now), true);
});

test("one pass connects two devices, and none connects nobody", async () => {
  const pass = ours.issue("one", LATER);
  for (const [first, second] of [[pass, null], [null, pass], [pass, pass]]) {
    const h = createHarness({}, passes());
    const [a, b] = [await h.connect(), await h.connect()];
    await h.core.handleMessage(a.ws, data(ROLE_OFFERER, 1, first));
    h.hibernateAndWake();
    await h.core.handleMessage(b.ws, data(ROLE_JOINER, 1, second));
    assert.deepEqual([answers(a.ws), answers(b.ws)], [[[1], [2]], [[1], [2]]]);
    assert.equal(h.core.strangers, 0);
  }
  const h = createHarness({}, passes());
  const [a, b] = [await h.connect(), await h.connect()];
  await h.core.handleMessage(a.ws, data(ROLE_OFFERER, 1));
  assert.equal(h.core.strangers, 1);
  h.hibernateAndWake();
  await h.core.handleMessage(b.ws, data(ROLE_JOINER, 1));
  for (const { ws } of [a, b]) wasRefused(ws, PASS_MISSING);
  assert.equal(h.core.strangers, 0);
  // Whoever shows a bad one is refused, even if it would need none.
  for (const bad of [
    issuer(2).issue("one", LATER),
    ours.issue("one", START),
    ours.issue("blocked", LATER),
  ]) {
    const { ws } = await h.connect();
    await h.core.handleMessage(ws, data(ROLE_JOINER, 1, bad));
    wasRefused(ws, PASS_REFUSED);
  }
  assert.equal(JSON.stringify(h.logs).includes(holder("blocked")), false);
});

test("whoever offers a code needs a pass, and whoever enters it does not", async () => {
  const h = createHarness({}, passes());
  const code = (role, room, pass) =>
    withPass(registration(KIND_RENDEZVOUS, role, 7, APP_A, room), pass);
  for (const [role, room] of [
    [ROLE_OFFERER, joinRoom("4", "2")],
    [ROLE_RESERVE, reserveRoom("4", "2")],
  ]) {
    const { ws } = await h.connect();
    await h.core.handleMessage(ws, code(role, room));
    wasRefused(ws, PASS_MISSING);
  }
  const [host, guest] = [await h.connect(), await h.connect()];
  const pass = ours.issue("one", LATER);
  await h.core.handleMessage(host.ws, code(ROLE_RESERVE, reserveRoom("4", "2"), pass));
  await h.core.handleMessage(guest.ws, code(ROLE_JOINER, joinRoom("4", "2")));
  assert.deepEqual(answers(host.ws), [[1, 0x34, 0x32], [2]]);
  assert.deepEqual(answers(guest.ws), [[1], [2]]);
});

test("strangers and copies of a pass leave room for others", async () => {
  const limits = { connections: 16, handshakes: 16, perSource: 16, perPass: 2 };
  const h = createHarness(limits, passes());
  const enter = async (room, pass) => {
    const { ws } = await h.connect();
    await h.core.handleMessage(ws, data(ROLE_OFFERER, room, pass));
    return ws;
  };
  for (let room = 1; room <= 4; room += 1) assert.equal((await enter(room)).closed, null);
  assert.deepEqual(answers(await enter(5)), []);
  const [one, two] = [ours.issue("one", LATER), ours.issue("two", LATER)];
  const held = [await enter(5, one), await enter(6, one)];
  h.hibernateAndWake();
  wasRefused(await enter(7, one), PASS_REFUSED);
  assert.equal((await enter(7, two)).closed, null);
  h.gone(held[0]);
  assert.equal((await enter(8, one)).closed, null);
});

test("nobody gets past a limit while passes are checked", async () => {
  const limits = { offersPerSource: 2, perPass: 3 };
  const h = createHarness(limits, passes());
  const pass = ours.issue("one", LATER);
  const both = async (frames) => {
    const sockets = [];
    for (const _ of frames) sockets.push((await h.connect()).ws);
    await Promise.all(frames.map((frame, at) => h.core.handleMessage(sockets[at], frame)));
    return sockets.filter((ws) => !ws.closed);
  };
  const offer = withPass(
    registration(KIND_RENDEZVOUS, ROLE_RESERVE, 7, APP_A, reserveRoom("0", "0")),
    pass,
  );
  assert.equal((await both(Array(6).fill(offer))).length, 2);
  assert.equal((await both([1, 2, 3, 4].map((n) => data(ROLE_OFFERER, n, pass)))).length, 1);
  // Somebody who does not wait for the answer is not let in twice.
  const { ws } = await h.connect();
  const frame = data(ROLE_OFFERER, 9, ours.issue("two", LATER));
  await Promise.all([h.core.handleMessage(ws, frame), h.core.handleMessage(ws, frame)]);
  assert.equal(ws.closed?.code, 1002);
  assert.deepEqual([h.core.holderCounts.get(holder("two")), answers(ws)], [undefined, []]);
});

test("a pair ends with its last pass", async () => {
  const [short, long] = [ours.issue("one", START + 20), ours.issue("two", LATER)];
  for (const [guest, stays] of [[null, false], [long, true]]) {
    const h = createHarness({}, passes());
    const [a, b] = [await h.connect(), await h.connect()];
    await h.core.handleMessage(a.ws, data(ROLE_OFFERER, 1, short));
    await h.core.handleMessage(b.ws, data(ROLE_JOINER, 1, guest));
    h.advance(19_000);
    await h.core.handleMessage(a.ws, lnm1Frame(1, 2));
    h.hibernateAndWake();
    await h.core.handleAlarm();
    assert.equal(b.ws.closed, null);
    if (!stays) assert.equal(h.alarmMs, (START + 20) * 1000);
    h.advance(1000);
    await h.core.handleAlarm();
    assert.deepEqual([a.ws.closed === null, b.ws.closed === null], [stays, stays]);
  }
});

test("an account limits large messages, keeps small ones, and survives hibernation", async () => {
  const limits = { relayAllowance: 100_000, relayAllowancePerSecond: 64 };
  const h = createHarness(limits, passes());
  const pass = ours.issue("one", LATER);
  const pairs = [];
  for (const room of [1, 2]) {
    const [host, guest] = [await h.connect(), await h.connect()];
    await h.core.handleMessage(host.ws, data(ROLE_OFFERER, room, pass));
    await h.core.handleMessage(guest.ws, data(ROLE_JOINER, room));
    pairs.push([host.ws, guest.ws]);
  }
  let arrived = 0;
  for (const [host, guest] of pairs) {
    host.sent = [];
    // The guest has no pass, and what it sends counts all the same.
    for (let n = 0; n < 60; n += 1) await h.core.handleMessage(guest, lnm1Frame(1, 2, 2, 1000));
    arrived += host.sent.length;
  }
  assert.equal(arrived, 100);
  // What an instance forgets while it sleeps, every connection remembers.
  h.advance(5000);
  await h.core.handleMessage(pairs[0][0], lnm1Frame(2, 1, 2, 100));
  h.hibernateAndWake();
  const [host, guest] = pairs[0];
  host.sent = [];
  await h.core.handleMessage(guest, lnm1Frame(1, 2, 2, 1000));
  assert.equal(host.sent.length, 0);
  await h.core.handleMessage(guest, lnm1Frame(1, 2, 2, 100));
  assert.equal(host.sent.length, 1);
  assert.equal(h.logs.filter((log) => log.reason === "allowance").length > 0, true);
  // One that goes on and on has to leave.
  for (let n = 0; n < 1100; n += 1) await h.core.handleMessage(guest, lnm1Frame(1, 2, 2, 1000));
  assert.equal(guest.closed, null);
  for (let n = 0; n < 100; n += 1) await h.core.handleMessage(guest, lnm1Frame(1, 2, 2, 1000));
  assert.deepEqual([guest.closed?.code, host.closed?.code], [1008, 1008]);
  assert.equal(pairs[1][0].closed, null);
});

test("an address pays where nobody has a pass, and accounts do not pile up", async () => {
  const limits = { connections: 8, relayAllowance: 65_536, relayAllowancePerSecond: 65_536 };
  const h = createHarness(limits);
  for (let n = 0; n < 30; n += 1) {
    const [a, b] = [await h.connect(`192.0.2.${n}`), await h.connect(`198.51.100.${n}`)];
    await h.core.handleMessage(a.ws, data(ROLE_OFFERER, 1));
    await h.core.handleMessage(b.ws, data(ROLE_JOINER, 1));
    await h.core.handleMessage(a.ws, lnm1Frame(1, 2));
    assert.equal(h.core.purses.has(`source 192.0.2.${n}`), true);
    h.gone(a.ws);
    h.gone(b.ws);
    h.advance(1000);
    assert.ok(h.core.purses.size <= 9, String(h.core.purses.size));
  }
  // Without an allowance there are none.
  const free = createHarness();
  const [a, b] = [await free.connect(), await free.connect()];
  await free.core.handleMessage(a.ws, data(ROLE_OFFERER, 1));
  await free.core.handleMessage(b.ws, data(ROLE_JOINER, 1));
  await free.core.handleMessage(a.ws, lnm1Frame(1, 2));
  assert.equal(free.core.purses.size, 0);
});

test("devices keep each other while an account is empty", () => {
  let now = 0;
  const purse = new Purse({ relayAllowance: 100_000, relayAllowancePerSecond: 1000 }, now);
  while (purse.take(1200, now) === "forward");
  for (let second = 0; second < 86_400; second += 1) {
    now += 1000;
    if (second % 10 === 0) assert.equal(purse.take(100, now), "forward");
    assert.notEqual(purse.take(1200, now), "end");
  }
  let small = 0;
  while (purse.take(1, now) === "forward") small += 1;
  assert.ok(small <= 125_000 / 256);
  assert.equal(new Purse({ relayAllowance: 9, relayAllowancePerSecond: 1 }, 0).isFull(0), true);
});

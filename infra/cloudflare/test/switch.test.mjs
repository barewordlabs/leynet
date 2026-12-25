import assert from "node:assert/strict";
import test from "node:test";
import {
  DATA_WAIT_TIMEOUT_MS,
  EXCHANGE_TIMEOUT_MS,
  FORWARD_IDLE_TIMEOUT_MS,
  JOIN_WAIT_TIMEOUT_MS,
  KIND_DATA,
  KIND_RENDEZVOUS,
  LNR1_VERSION,
  MeetingSwitchCore,
  OPENING_TIMEOUT_MS,
  PARITY_ANY,
  PARITY_EVEN,
  PARITY_ODD,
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
  }
  serializeAttachment(value) {
    this.attachment = JSON.parse(JSON.stringify(value));
  }
  deserializeAttachment() {
    return this.attachment ? JSON.parse(JSON.stringify(this.attachment)) : null;
  }
  send(payload) {
    if (this.closed) throw new Error("socket closed");
    this.sent.push(payload instanceof Uint8Array ? new Uint8Array(payload) : payload);
  }
  close(code, reason) {
    if (!this.closed) {
      this.closed = { code, reason };
    }
  }
}

function createHarness(limits) {
  let nowMs = 1_700_000_000_000;
  let seq = 1;
  let alarmMs = null;
  const accepted = new Set();
  const logs = [];

  const adapter = {
    getWebSockets: () => [...accepted].filter((ws) => !ws.closed),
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

  let core = new MeetingSwitchCore(adapter, limits);

  return {
    get core() {
      return core;
    },
    get alarmMs() {
      return alarmMs;
    },
    logs,
    advance(ms) {
      nowMs += ms;
    },
    hibernateAndWake() {
      core = new MeetingSwitchCore(adapter, limits);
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

test("hibernation preserves admission state and matching clears both room labels", async () => {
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

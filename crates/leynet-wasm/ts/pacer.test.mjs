/**
 * One connection to a meeting point in simulated time. It counts like `Leg::receive`
 * in `crates/leynet-host/src/meeting/switch.rs`.
 */
import assert from "node:assert/strict";
import test, { after, before } from "node:test";

import { ECHO_BYTES, RelayPacer } from "../dist/pacer.js";

const KIB = 1024;
const LIMITS = [16 * KIB, 256 * KIB, 4096 * KIB];

/** The same numbers in every run. */
function randomNumbers(state) {
  return (below) => {
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    return (state >>> 8) % below;
  };
}

/** The clock and the timers that the pacer uses. The latest one is in charge. */
class Time {
  static current;
  now = 1000;
  #events = [];
  #count = 0;

  constructor() {
    Time.current = this;
  }

  at(time, run) {
    const event = { time: Math.max(time, this.now), order: this.#count++, run };
    let [low, high] = [0, this.#events.length];
    while (low < high) {
      const middle = (low + high) >> 1;
      if (this.#events[middle].time > event.time) low = middle + 1;
      else high = middle;
    }
    // The next one is the last in the list.
    this.#events.splice(low, 0, event);
    return event;
  }

  runUntil(end) {
    while (this.#events.length > 0 && this.#events.at(-1).time <= end) {
      const event = this.#events.pop();
      this.now = event.time;
      event.run?.();
    }
    this.now = end;
  }
}

const { clearTimeout, setTimeout } = globalThis;
before(() => {
  Object.defineProperty(performance, "now", { value: () => Time.current.now, configurable: true });
  globalThis.setTimeout = (run, ms) => Time.current.at(Time.current.now + ms, run);
  globalThis.clearTimeout = (event) => void (event.run = null);
});
after(() => {
  delete performance.now;
  Object.assign(globalThis, { clearTimeout, setTimeout });
});

/** During each stall, given as its start and end, nothing gets to the meeting point. */
class Connection {
  read = 0;
  overloads = 0;
  givenUp = 0;
  sent = [];
  #arrived = 0;
  #since = Number.NEGATIVE_INFINITY;
  #left = 0;

  constructor(time, limit, { trip = 0, stalls = [], echoes = true } = {}) {
    Object.assign(this, { time, limit, trip, stalls, echoes });
    const transmit = (message) => this.#carry(message);
    this.pacer = new RelayPacer(limit, transmit, () => (this.givenUp += 1));
  }

  #carry(message) {
    this.sent.push(message);
    let at = this.time.now + this.trip / 2;
    for (const [from, to] of this.stalls) if (at >= from && at < to) at = to;
    this.#arrived = Math.max(this.#arrived, at);
    this.time.at(this.#arrived, () => this.#receive(message));
  }

  #receive(message) {
    const { now } = this.time;
    if (now - this.#since >= 1000) [this.#since, this.#left] = [now, this.limit];
    this.#left -= Math.max(message.byteLength, 256);
    if (this.#left < 0) this.overloads += 1;
    if (message.byteLength !== ECHO_BYTES) this.read += message.byteLength;
    else if (this.echoes) this.time.at(now + this.trip / 2, () => this.pacer.echoed(message));
  }

  /** Offers this many times the limit until then, in small groups like a page does. */
  offer(times, until) {
    const update = new Uint8Array(1200);
    const every = 20;
    let owed = 0;
    const work = () => {
      owed += (this.limit * times * every) / 1000;
      for (; owed > 0; owed -= update.byteLength) this.pacer.send(update);
      if (this.time.now + every < until) this.time.at(this.time.now + every, work);
    };
    work();
  }
}

test("Nothing overloads the meeting point, whenever the network stands still", () => {
  const random = randomNumbers(1);
  let [runs, paced] = [0, 0];
  for (const [index, limit] of LIMITS.entries()) {
    for (const trip of [0, 2, 20, 100, 300, 1500]) {
      for (let round = 0; round < [20, 12, 1][index]; round++) {
        // The first one is often long, and others follow soon.
        const stalls = [[3000, 3050 + random(3000)]];
        while (stalls.at(-1)[1] < 7000) {
          const from = stalls.at(-1)[1] + random(1500);
          stalls.push([from, from + 50 + random(700)]);
        }
        const run = (echoes) => {
          const time = new Time();
          const connection = new Connection(time, limit, { trip, stalls, echoes });
          connection.offer(3, 16_000);
          time.runUntil(10_000);
          return connection;
        };
        const connection = run(true);
        const what = JSON.stringify({ limit, trip, stalls });
        assert.equal(connection.overloads, 0, what);
        // It does not wait for ever, either.
        const before = connection.read;
        connection.time.runUntil(15_000);
        const speed = (connection.read - before) / 5 / limit;
        assert.ok(speed > (trip < 1000 && index > 0 ? 0.5 : 0.25), `${speed} ${what}`);
        assert.deepEqual([connection.overloads, connection.givenUp], [0, 0], what);
        runs += 1;
        if (run(false).overloads > 0) paced += 1;
      }
    }
  }
  assert.ok(paced > runs / 2, `the pace alone fails in ${paced} of ${runs}`);
});

test("Echoes cost no speed", () => {
  for (const [index, limit] of LIMITS.entries()) {
    for (const trip of [0, 20, 100, 200]) {
      const [paced, proven] = [false, true].map((echoes) => {
        const time = new Time();
        const connection = new Connection(time, limit, { trip, echoes });
        connection.offer(3, 12_000);
        time.runUntil(11_000);
        assert.equal(connection.overloads, 0);
        return connection.read / 10 / limit;
      });
      const what = `${limit} ${trip}: ${proven} instead of ${paced}`;
      // The smallest limit has only a few messages a second to spend on this.
      assert.ok(paced > [0.62, 0.72, 0.74][index] && paced < 0.76, what);
      assert.ok(proven > paced * [0.75, 0.98, 0.98][index], what);
    }
  }
});

test("Idle time earns no burst, and a new connection starts from nothing", () => {
  const time = new Time();
  const limit = 256 * KIB;
  const connection = new Connection(time, limit, { trip: 40 });
  const { pacer, sent } = connection;
  const update = new Uint8Array(1200);
  pacer.send(update);
  assert.deepEqual(sent.splice(0).map((message) => message.byteLength), [1200, ECHO_BYTES]);
  time.runUntil(time.now + 30_000);
  for (let n = 0; n < 1000; n++) pacer.send(update);
  time.runUntil(time.now + 1000);
  assert.ok(connection.read > limit * 0.7 && connection.read < limit * 0.84);

  connection.stalls.push([time.now, time.now + 60_000]);
  time.runUntil(time.now + 3000);
  pacer.clear();
  const old = sent.splice(0).filter((message) => message.byteLength === ECHO_BYTES);
  time.runUntil(time.now + 20_000);
  assert.deepEqual([sent.length, connection.givenUp], [0, 0], "what waited is forgotten");
  pacer.send(update);
  assert.equal(sent.length, 2, "the next one goes at once, with a request for an echo");
  // The echoes of the old connection mean nothing to the new one.
  for (const echo of old) pacer.echoed(echo);
  for (let n = 0; n < 1000; n++) pacer.send(update);
  time.runUntil(time.now + 2000);
  assert.ok(sent.length > (1.4 * limit) / 1200, "there is only the pace so far");
});

test("After two connections that end before the first echo, nobody asks for one", () => {
  const time = new Time();
  const connection = new Connection(time, 256 * KIB, { trip: 40 });
  const { pacer, sent } = connection;
  /** Begins a new connection, with or without echoes, and returns whether it asks. */
  const asks = (echoes) => {
    pacer.clear();
    // One that never gets to send anything does not matter.
    pacer.clear();
    sent.length = 0;
    connection.echoes = echoes;
    for (let n = 0; n < 50; n++) pacer.send(new Uint8Array(1200));
    time.runUntil(time.now + 1000);
    return sent.some((message) => message.byteLength === ECHO_BYTES);
  };
  // One echo is enough to know that this meeting point sends them.
  for (const echoes of [false, true, false, false]) assert.equal(asks(echoes), true);
  for (const echoes of [true, false]) assert.equal(asks(echoes), false);
  assert.equal(connection.overloads, 0);
});

test("A meeting point that falls silent is given up after 15 seconds", () => {
  const time = new Time();
  const connection = new Connection(time, 256 * KIB, { trip: 40 });
  connection.offer(3, 60_000);
  time.runUntil(4000);
  connection.stalls.push([time.now, time.now + 60_000]);
  // It goes on until as much is on its way as may be read at once.
  time.runUntil(time.now + 14_900);
  assert.equal(connection.givenUp, 0);
  const { length } = connection.sent;
  const forged = Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8);
  for (const echo of [forged, new Uint8Array(8), connection.sent.find((m) => m.length === 8)]) {
    connection.pacer.echoed(echo);
  }
  assert.equal(connection.sent.length, length, "an echo that nobody waits for proves nothing");
  time.runUntil(time.now + 1500);
  assert.ok(connection.givenUp > 0);
});

test("A connection that ends asks for nothing any more", () => {
  const time = new Time();
  const sent = [];
  const pacer = new RelayPacer(4096 * KIB, (message) => sent.push(message.byteLength), () => {});
  const send = (count) => {
    for (let n = 0; n < count; n++) pacer.send(new Uint8Array(1000));
    time.runUntil(time.now + 5000);
  };
  send(1000);
  assert.ok(sent.includes(ECHO_BYTES));
  // A goodbye goes at once, and nobody is left to take an answer.
  for (let n = 0; n < 1000; n++) pacer.send(new Uint8Array(1000));
  pacer.finish();
  sent.length = 0;
  for (let n = 0; n < 5; n++) pacer.send(new Uint8Array(100));
  assert.deepEqual(sent, [100, 100, 100, 100, 100]);
  time.runUntil(time.now + 5000);
  assert.equal(sent.length, 5);
});

test("The question whether somebody is there gets its answer at once", () => {
  const time = new Time();
  const sent = [];
  const pacer = new RelayPacer(64 * KIB, (message) => sent.push(message), () => {});
  for (let n = 0; n < 1000; n++) pacer.send(new Uint8Array(1000));
  const before = sent.length;
  assert.ok(before < 100, "the rest waits");
  const question = new Uint8Array([...new TextEncoder().encode("LNQ1"), 0, 0, 0, 0]);
  pacer.echoed(question);
  assert.deepEqual(sent.slice(before), [question]);
  // It counts like any other message.
  time.runUntil(time.now + 999);
  const cost = sent.reduce((sum, { byteLength }) => sum + Math.max(byteLength, 256), 0);
  assert.ok(cost > 32 * KIB && cost <= 64 * KIB, `${cost}`);
});

/** Looks after a connection every 100 ms. Returns when it was given up. */
function silence({ answers, arrives = () => false, looks = 100, until = 60_000 }) {
  const time = new Time();
  const start = time.now;
  let [asked, over] = [[], null];
  const pacer = new RelayPacer(
    4096 * KIB,
    (message) => {
      if (message.byteLength !== ECHO_BYTES) return;
      asked.push(time.now - start);
      if (answers) time.at(time.now + 50, () => (pacer.heard(), pacer.echoed(message)));
    },
    () => (over ??= time.now - start),
  );
  pacer.heard();
  const look = () => {
    if (over !== null || time.now - start >= until) return;
    if (arrives(time.now - start)) pacer.heard();
    pacer.look();
    time.at(time.now + looks, look);
  };
  look();
  time.runUntil(start + until);
  return { over, asked };
}

test("A connection that dies without a word is found out after 15 seconds", () => {
  const dead = silence({ answers: false });
  assert.deepEqual(dead.asked, [10_000]);
  assert.equal(dead.over, 15_000);
  // One where nobody has anything to say goes on.
  const idle = silence({ answers: true });
  assert.equal(idle.over, null);
  assert.ok(idle.asked.length >= 5 && idle.asked.length <= 6);
  // Whoever hears something need not ask, and an older question is forgotten.
  const busy = silence({ answers: false, arrives: (now) => now < 30_000 });
  assert.deepEqual([busy.asked[0], busy.over], [39_900, 44_900]);
  const late = silence({ answers: false, arrives: (now) => now === 14_000 });
  assert.deepEqual(late.asked, [10_000, 24_000]);
  assert.equal(late.over, 29_000);
});

test("A page that hardly runs takes no connection for dead before it has read", () => {
  // Some browsers let the timers of a hidden page run once a minute.
  const rare = silence({ answers: false, looks: 60_000, until: 600_000 });
  assert.deepEqual([rare.asked[0], rare.over], [60_000, 240_000]);

  // After the computer has slept, a timer can come before the answer is read.
  const time = new Time();
  let [over, asked] = [false, 0];
  const pacer = new RelayPacer(4096 * KIB, () => (asked += 1), () => (over = true));
  pacer.heard();
  time.now += 9_990;
  pacer.look();
  assert.equal(asked, 0);
  time.now += 10;
  pacer.look();
  assert.equal(asked, 1);
  time.now += 3_600_000;
  pacer.look();
  assert.equal(over, false);
  pacer.heard();
  for (let n = 0; n < 5; n++) pacer.look();
  assert.equal(over, false);
  assert.equal(asked, 1);
});

test("An older meeting point that does not know the question is not asked", () => {
  const time = new Time();
  let asked = 0;
  const pacer = new RelayPacer(4096 * KIB, () => (asked += 1), () => {});
  for (let n = 0; n < 2; n++) {
    pacer.heard();
    time.now += 10_000;
    pacer.look();
    assert.equal(asked, n + 1);
    // It ends the connection because of that.
    pacer.clear();
  }
  for (let n = 0; n < 5; n++) {
    time.now += 20_000;
    pacer.look();
  }
  assert.equal(asked, 2);
});

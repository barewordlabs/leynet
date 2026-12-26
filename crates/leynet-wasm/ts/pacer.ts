/** How much one relay connection may send. For {@link LeyNetWebClient} only. */

/** A meeting point sends a message of this length straight back. */
export const ECHO_BYTES = 8;
/** `LNQ1`. With this it asks whether anybody is still there, and wants it back. */
const QUESTION = [0x4c, 0x4e, 0x51, 0x31, 0, 0, 0, 0];
/** What it counts for a message at least. */
const LEAST_BYTES = 256;
/** The time over which it counts. */
const PERIOD_MS = 1_000;
/** How late a timer may be without making the connection slower. */
const BURST_MS = 80;
/** Datagrams that wait for their turn. More get lost, and channels repeat them. */
const MAX_WAITING = 2048;
/** How many requests for an echo to remember. One echo covers all before it. */
const MAX_REQUESTS = 64;
/** After so long without reading anything, a meeting point ends a connection, too. */
const SILENCE_MS = 15_000;
/** After so many connections in a row that ended before the first echo, do not ask. */
const MAX_REFUSALS = 2;
/** After so long without a sound, ask for an echo. After so much more, it is over. */
const QUIET_MS = 10_000;
const DEAD_MS = 5_000;

function cost(message: Uint8Array): number {
  return Math.max(message.byteLength, LEAST_BYTES);
}

/**
 * Keeps one relay connection below the limit of the meeting point, which ends a
 * connection from which it reads more than that within a second.
 *
 * A steady pace alone does not ensure that. When the network stands still for a
 * moment, the meeting point then reads at once what was sent meanwhile. So this asks
 * it for an echo now and then. The connection keeps the order, and therefore the echo
 * proves that everything before it was read. The rest can still be read together with
 * whatever comes next, and so can what was read within the last second. All of that
 * together stays below the limit. Native applications do the same with pings
 * (`crates/leynet-host/src/host/pacer.rs`), which a browser cannot send.
 */
export class RelayPacer {
  private readonly waiting: Uint8Array[] = [];
  private readonly bytesPerMs: number;
  /** The most that the meeting point may have to count in one second. */
  private readonly most: number;
  /** Bytes from one request for an echo to the next. */
  private readonly interval: number;
  /** When the next datagram may go. Not by the clock on the wall, which can jump. */
  private due = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private wakeAt = 0;
  /** Bytes sent on this connection. The other counts are positions in these. */
  private sent = 0;
  /** The last request for an echo, and those that are still open. */
  private asked = 0;
  private requests: number[] = [];
  /** When it was proven that everything up to there had been read. */
  private readonly read: Array<{ readonly at: number; readonly sent: number }> = [];
  /** Everything up to here had been read a second ago. Zero until the first echo. */
  private past = 0;
  /** Since when nothing but an echo can make room. */
  private silentSince: number | null = null;
  /** When anything last arrived, and the question that was asked because of the silence. */
  private heardAt = 0;
  private question: { readonly at: number; looks: number } | null = null;
  /**
   * Connections in a row that ended before the first echo. An older meeting point does
   * not know them and ends a connection that asks. Then there is only the pace.
   */
  private refusals = 0;

  constructor(
    bytesPerSecond: number,
    private readonly transmit: (message: Uint8Array) => void,
    /** The meeting point does not react any more. */
    private readonly giveUp: () => void,
  ) {
    this.bytesPerMs = (bytesPerSecond * 0.75) / 1000;
    // It also counts what a browser answers to its pings.
    this.most = bytesPerSecond - Math.max(bytesPerSecond / 64, 1024);
    this.interval = Math.max(bytesPerSecond / 32, 2048);
  }

  /** Send this when its turn comes. */
  send(datagram: Uint8Array): void {
    if (this.waiting.length < MAX_WAITING) this.waiting.push(datagram);
    this.flush();
  }

  /** The meeting point has sent an echo, or its question. */
  echoed(message: Uint8Array): void {
    if (QUESTION.every((byte, at) => message[at] === byte)) {
      // The answer waits for nothing, or this connection would be taken for dead.
      this.pass(message, performance.now());
      return;
    }
    const sent = new DataView(message.buffer, message.byteOffset).getFloat64(0);
    const index = this.requests.indexOf(sent);
    if (index < 0) return;
    this.requests.splice(0, index + 1);
    this.read.push({ at: performance.now(), sent });
    this.silentSince = null;
    this.flush();
  }

  /** Anything has arrived on this connection. */
  heard(): void {
    this.heardAt = performance.now();
    this.question = null;
  }

  /**
   * Call this now and then. A connection can die without a word, for example with its
   * network, and nobody but this side can find out. Native applications ask at the same
   * times (`Leg::relay` in `crates/leynet-host/src/host/channels.rs`).
   */
  look(): void {
    const now = performance.now();
    if (this.question) {
      // After the computer has slept, the answer may be here and not read yet.
      this.question.looks += 1;
      if (this.question.looks > 2 && now - this.question.at >= DEAD_MS) this.giveUp();
    } else if (now - this.heardAt >= QUIET_MS && this.refusals < MAX_REFUSALS) {
      this.question = { at: now, looks: 0 };
      this.ask(now);
    }
  }

  /** Send what may go now. Timers of a hidden page are late, so call this on any news. */
  flush(): void {
    const now = performance.now();
    while (this.read.length > 0 && this.read[0]!.at + PERIOD_MS <= now) {
      this.past = this.read.shift()!.sent;
    }
    while (this.waiting.length > 0) {
      const room = this.roomFor(this.waiting[0]!);
      if (room === null) {
        this.silentSince ??= now;
        const end = this.silentSince + SILENCE_MS;
        return end > now ? this.wake(end, now) : this.giveUp();
      }
      const next = Math.max(this.due, room);
      if (next > now) return this.wake(next, now);
      this.pass(this.waiting.shift()!, now);
      if (this.asked === 0 || this.sent - this.asked >= this.interval) this.ask(now);
    }
  }

  /** Begin a new connection. What waits is forgotten, and what comes next goes at once. */
  clear(): void {
    if (this.echoes) this.refusals = 0;
    else if (this.asked > 0) this.refusals += 1;
    this.waiting.length = this.requests.length = this.read.length = 0;
    this.due = this.sent = this.asked = this.past = 0;
    this.silentSince = null;
    this.heard();
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
  }

  /**
   * Forget what waits, and only send what comes from now on. This connection is about
   * to end, and an answer that nobody takes could end it before the last messages have
   * gone on to the peer.
   */
  finish(): void {
    this.clear();
    this.refusals = MAX_REFUSALS;
  }

  /** Whether there was one on this connection. Before the first, there is only the pace. */
  private get echoes(): boolean {
    return this.past > 0 || this.read.length > 0;
  }

  /** When there is room for this, or null while only an echo can make it. */
  private roomFor(datagram: Uint8Array): number | null {
    // Everything up to here must have been read a second before.
    const needed = this.sent + cost(datagram) - this.most;
    if (!this.echoes || needed <= this.past) return 0;
    const proof = this.read.find(({ sent }) => sent >= needed);
    return proof ? proof.at + PERIOD_MS : null;
  }

  private pass(message: Uint8Array, now: number): void {
    const bytes = cost(message);
    this.due = Math.max(this.due, now - BURST_MS) + bytes / this.bytesPerMs;
    this.sent += bytes;
    this.transmit(message);
  }

  private ask(now: number): void {
    if (this.refusals >= MAX_REFUSALS) return;
    const request = new Uint8Array(ECHO_BYTES);
    this.asked = this.sent + cost(request);
    new DataView(request.buffer).setFloat64(0, this.asked);
    if (this.requests.length >= MAX_REQUESTS) {
      // Every second one is enough. The oldest stays, since its echo is next.
      this.requests = this.requests.filter((_, n) => n % 2 === 0);
    }
    this.requests.push(this.asked);
    this.pass(request, now);
  }

  private wake(at: number, now: number): void {
    if (this.timer !== null) {
      if (this.wakeAt <= at) return;
      clearTimeout(this.timer);
    }
    this.wakeAt = at;
    this.timer = setTimeout(() => {
      this.timer = null;
      this.flush();
    }, at - now);
  }
}

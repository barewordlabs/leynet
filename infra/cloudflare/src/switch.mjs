/**
 * Pure LNR1 / LNJ1 / LNM1 multi-app meeting-point switch state machine.
 *
 * Wire-compatible with `crates/leynet-host/src/meeting/switch.rs` and
 * `crates/leynet-core/src/rendezvous.rs`, designed for Cloudflare Durable
 * Objects Hibernatable WebSockets (every active socket's state survives
 * hibernation inside `ws.serializeAttachment()`).
 *
 * Security invariants:
 * - Frame inspection: only the 48-byte LNR1 registration frame with its pass, 4-step
 *   LNJ1 envelope lengths/magic/purpose byte, and 37-byte unencrypted LNM1
 *   outer header are inspected. Noise payloads and join secrets are opaque.
 * - Multi-app isolation: every `(app_domain, purpose)` receives its own
 *   100-slot rendezvous pool, and every `app_domain` isolates its data rooms.
 * - Attachments retain source buckets and pending room labels across
 *   hibernation. Matching clears labels. Never log these fields or payloads.
 */

import { PASS_LEN, readPass } from "./pass.mjs";

export const PATH = "/v1/meet";
export const DATAGRAM_MAX = 1690;
export const LNM1_HEADER_LEN = 37;
export const LNM1_MIN_LEN = LNM1_HEADER_LEN + 16; // 53 bytes
export const REGISTRATION_LEN = 48;
/** On a matched data leg, a message of this length goes straight back. */
export const ECHO_LEN = 8;
/** `LNQ1`. With this the switch asks a matched data leg whether its device is still there. */
export const QUESTION = Object.freeze([0x4c, 0x4e, 0x51, 0x31, 0, 0, 0, 0]);
export const LNR1_VERSION = 1;

export const KIND_DATA = 0;
export const KIND_RENDEZVOUS = 1;

export const ROLE_JOINER = 0;
export const ROLE_OFFERER = 1;
export const ROLE_RESERVE = 2;

export const PARITY_ANY = 0;
export const PARITY_ODD = 1;
export const PARITY_EVEN = 2;

export const OPENING_TIMEOUT_MS = 5_000;
export const DATA_WAIT_TIMEOUT_MS = 42_000;
export const JOIN_WAIT_TIMEOUT_MS = 182_000;
export const EXCHANGE_TIMEOUT_MS = 26_000;
export const FORWARD_IDLE_TIMEOUT_MS = 60_000;
export const FORWARD_PERSIST_INTERVAL_MS = 5_000;
/** A leg that says nothing for so long after the question has lost its device. */
export const ANSWER_TIMEOUT_MS = 3_000;
/**
 * What may wait in memory for all receivers together. An instance has 128 MB, and one
 * instance serves everybody. One receiver gets an eighth of what is left of it.
 */
export const MAX_QUEUED_BYTES = 48 * 1024 * 1024;
export const QUEUE_SHARE = 8;
/** What a message that waits takes in memory, beside its content. */
export const MESSAGE_OVERHEAD = 256;
/** The runtime cannot say that a queue became shorter, so look at all of them, but not often. */
export const QUEUE_CHECK_INTERVAL_MS = 100;
/** Sent with a reason instead of a confirmation if a connection has no valid pass. */
export const REFUSED = 3;
/** This needs a pass, and nobody has shown one. */
export const PASS_MISSING = 1;
/** The pass is not valid here, or not any more. */
export const PASS_REFUSED = 2;
/** What a message costs at least, and the longest one that can overdraw an account. */
export const LEAST_COST = 256;
/**
 * How much may be dropped beyond the allowance. Until a device notices that something got
 * lost, it has sent more already.
 */
export const PATIENCE = 1048576;
export const SOURCE_SWEEP_INTERVAL_MS = 5_000;
export const SOURCE_IDLE_RETENTION_MS = 60_000;

const EXCHANGE_LENGTHS = Object.freeze([4, 66, 98, 32]);
const ACK_REGISTERED = new Uint8Array([1]);
const ACK_MATCHED = new Uint8Array([2]);
const ACK_RESERVE_FULL = new Uint8Array([0, 0, 0]);
const TEXT_ENCODER = new TextEncoder();

export const LIMITS_DEFAULT = Object.freeze({
  connections: 1024,
  handshakes: 128,
  perSource: 128,
  attemptsPerMinute: 480,
  offersPerSource: 100,
  bytesPerSecond: 4 * 1024 * 1024,
  perPass: 64,
  relayAllowance: 0,
  relayAllowancePerSecond: 0,
});

/**
 * How much somebody may have forwarded: the account of one customer, or of one address.
 * Matches `Purse` in `crates/leynet-host/src/meeting/purse.rs`.
 */
export class Purse {
  constructor(limits, now, saved = null) {
    this.most = limits.relayAllowance;
    this.perSecond = limits.relayAllowancePerSecond;
    this.left = saved?.left ?? this.most;
    this.waste = saved?.waste ?? 0;
    this.at = saved?.at ?? now;
  }

  catchUp(now) {
    const back = (Math.max(0, now - this.at) / 1000) * this.perSecond;
    this.left = Math.min(this.most, this.left + back);
    this.waste = Math.max(0, this.waste - back);
    this.at = now;
  }

  /** "forward", "drop", or "end" for a device that goes on as if nothing were lost. */
  take(length, now) {
    this.catchUp(now);
    const cost = Math.max(length, LEAST_COST);
    const least = length <= LEAST_COST ? -this.most / 4 : 0;
    if (this.left - cost >= least) {
      this.left -= cost;
      return "forward";
    }
    this.waste += cost;
    return this.waste > this.most + PATIENCE ? "end" : "drop";
  }

  /** Whether a new one would be the same. */
  isFull(now) {
    this.catchUp(now);
    return this.left >= this.most && this.waste <= 0;
  }

  /** Takes the worse of two memories of the same account. */
  remember(saved, now) {
    const other = new Purse({}, now, saved);
    Object.assign(other, { most: this.most, perSecond: this.perSecond });
    other.catchUp(now);
    this.catchUp(now);
    this.left = Math.min(this.left, other.left);
    this.waste = Math.max(this.waste, other.waste);
  }

  save() {
    return { left: this.left, waste: this.waste, at: this.at };
  }
}

/**
 * Extract the exact raw path + query component from a request URL without
 * normalizing away an empty trailing `?` query delimiter.
 * Matches `req.uri().path_and_query()` in `crates/leynet-host/src/meeting/mod.rs`.
 */
export function rawPathAndQuery(rawUrl) {
  if (typeof rawUrl !== "string") return "";
  const schemeEnd = rawUrl.indexOf("://");
  if (schemeEnd === -1) return "";
  const pathStart = rawUrl.indexOf("/", schemeEnd + 3);
  if (pathStart === -1) return "/";
  const hashIdx = rawUrl.indexOf("#", pathStart);
  return hashIdx === -1 ? rawUrl.slice(pathStart) : rawUrl.slice(pathStart, hashIdx);
}

function isLoopbackHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.startsWith("http://")) return false;
  const hostStart = 7;
  const pathStart = rawUrl.indexOf("/", hostStart);
  const authority = pathStart === -1 ? rawUrl.slice(hostStart) : rawUrl.slice(hostStart, pathStart);
  const lower = authority.toLowerCase();
  return (
    lower === "localhost" ||
    lower.startsWith("localhost:") ||
    lower === "127.0.0.1" ||
    lower.startsWith("127.0.0.1:") ||
    lower === "[::1]" ||
    lower.startsWith("[::1]:")
  );
}

function isPlaintextCfVisitor(headerValue) {
  if (!headerValue) return false;
  try {
    const parsed = JSON.parse(headerValue);
    return typeof parsed?.scheme === "string" && parsed.scheme.toLowerCase() !== "https";
  } catch {
    return false;
  }
}

function normalizeCloseCode(code) {
  if (typeof code === "number" && (code === 1000 || (code >= 3000 && code <= 4999))) {
    return code;
  }
  return 1000;
}

/**
 * Validate an incoming HTTP request before WebSocket upgrade.
 * Rejects plaintext non-loopback requests, any path other than exact `/v1/meet` or
 * `/v1/meet/<door>`, any request with an `Origin` header (preventing cross-site
 * browser upgrades), and non-WebSocket upgrades. The door is a number, or null.
 */
export function validateUpgradeRequest(request) {
  if (!request || request.method !== "GET") {
    return { ok: false, status: 404, reason: "method" };
  }
  if (
    isPlaintextCfVisitor(request.headers.get("cf-visitor")) ||
    (!request.url.startsWith("https://") && !isLoopbackHttpUrl(request.url))
  ) {
    return { ok: false, status: 404, reason: "scheme" };
  }
  const door = /^\/v1\/meet(?:\/([0-9a-f]{2}))?$/.exec(rawPathAndQuery(request.url));
  if (!door || door[0] !== rawPathAndQuery(request.url)) {
    return { ok: false, status: 404, reason: "path" };
  }
  if (request.headers.has("origin")) {
    return { ok: false, status: 404, reason: "origin" };
  }
  const upgrade = request.headers.get("upgrade");
  if (!upgrade || upgrade.toLowerCase() !== "websocket") {
    return { ok: false, status: 404, reason: "upgrade" };
  }
  return {
    ok: true,
    status: 101,
    reason: null,
    door: door[1] === undefined ? null : parseInt(door[1], 16),
  };
}

/**
 * Normalize an IPv4 or IPv6 address into a canonical rate-limit source bucket:
 * - IPv4 -> canonical dotted quad
 * - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) -> canonical IPv4 dotted quad
 * - IPv6 -> canonical `/64` prefix (`xxxx:xxxx:xxxx:xxxx::/64`)
 * Matches `prefix()` in `crates/leynet-host/src/meeting/limits.rs`.
 */
export function normalizeSourceIp(rawIp) {
  if (typeof rawIp !== "string") return "unknown";
  const trimmed = rawIp.trim().split("%")[0].toLowerCase();
  if (!trimmed) return "unknown";

  if (!trimmed.includes(":")) {
    const v4 = parseIpv4(trimmed);
    return v4 ? v4.join(".") : "unknown";
  }

  const groups = parseIpv6(trimmed);
  if (!groups) return "unknown";

  // Canonicalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4.
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const a = (groups[6] >> 8) & 0xff;
    const b = groups[6] & 0xff;
    const c = (groups[7] >> 8) & 0xff;
    const d = groups[7] & 0xff;
    return `${a}.${b}.${c}.${d}`;
  }

  return (
    groups
      .slice(0, 4)
      .map((g) => g.toString(16).padStart(4, "0"))
      .join(":") + "::/64"
  );
}

function parseIpv4(text) {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const out = new Array(4);
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(parts[i])) return null;
    const n = Number(parts[i]);
    if (n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

function parseIpv6(text) {
  let working = text;
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4(working.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split("::");
  if (halves.length > 2) return null;

  const parseHalf = (segment) => {
    if (!segment) return [];
    const tokens = segment.split(":");
    const vals = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      vals.push(parseInt(tok, 16));
    }
    return vals;
  };

  const left = parseHalf(halves[0]);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseHalf(halves[1]);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function isAsciiDigit(b) {
  return b >= 0x30 && b <= 0x39;
}

/**
 * Decode a 3-byte `SelectorPolicy` (`[min_tens, max_tens, parity]`).
 * Matches `leynet_core::rendezvous::SelectorPolicy::decode_bytes`.
 */
export function decodeSelectorPolicy(minRaw, maxRaw, parityRaw) {
  const minTens = minRaw === 0 ? 0x30 : minRaw;
  const maxTens = maxRaw === 0 ? 0x39 : maxRaw;
  if (
    !isAsciiDigit(minTens) ||
    !isAsciiDigit(maxTens) ||
    minTens > maxTens ||
    parityRaw > PARITY_EVEN
  ) {
    return null;
  }
  return { minTens, maxTens, parity: parityRaw };
}

/**
 * Check whether ASCII selector digits `(a, b)` satisfy `policy`.
 * Matches `leynet_core::rendezvous::SelectorPolicy::matches`.
 */
export function selectorMatchesPolicy(policy, a, b) {
  if (!isAsciiDigit(a) || !isAsciiDigit(b)) return false;
  if (a < policy.minTens || a > policy.maxTens) return false;
  if (policy.parity === PARITY_ODD) return ((b - 0x30) & 1) === 1;
  if (policy.parity === PARITY_EVEN) return ((b - 0x30) & 1) === 0;
  return true;
}

/**
 * Validate a 48-byte binary `LNR1` registration frame.
 * Matches `leynet_core::rendezvous::Registration::decode`.
 */
export function validateRegistration(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== REGISTRATION_LEN) {
    return null;
  }
  // Magic "LNR1" = 0x4c 0x4e 0x52 0x31
  if (
    bytes[0] !== 0x4c ||
    bytes[1] !== 0x4e ||
    bytes[2] !== 0x52 ||
    bytes[3] !== 0x31 ||
    bytes[4] !== LNR1_VERSION
  ) {
    return null;
  }
  const kind = bytes[5];
  const role = bytes[6];
  const purpose = bytes[7];
  const appDomain = bytes.subarray(8, 16);
  const room = bytes.subarray(16, REGISTRATION_LEN);

  if (kind === KIND_DATA) {
    if (purpose !== 0 || role > ROLE_OFFERER) return null;
    let allZero = true;
    for (let i = 0; i < 32; i++) {
      if (room[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) return null;
    return {
      kind,
      role,
      purpose: 0,
      host: role !== ROLE_JOINER,
      offering: false,
      appDomain,
      room,
      policy: null,
    };
  }

  if (kind === KIND_RENDEZVOUS) {
    if (role > ROLE_RESERVE) return null;
    if (!isAsciiDigit(room[0]) || !isAsciiDigit(room[1])) return null;
    let policy = null;
    if (role === ROLE_RESERVE) {
      policy = decodeSelectorPolicy(room[2], room[3], room[4]);
      if (!policy || !selectorMatchesPolicy(policy, room[0], room[1])) {
        return null;
      }
      for (let i = 5; i < 32; i++) {
        if (room[i] !== 0) return null;
      }
    } else {
      for (let i = 2; i < 32; i++) {
        if (room[i] !== 0) return null;
      }
    }
    return {
      kind,
      role,
      purpose,
      host: role !== ROLE_JOINER,
      offering: role !== ROLE_JOINER,
      appDomain,
      room,
      policy,
    };
  }

  return null;
}

/**
 * Validate an outer `LNM1` Noise packet frame without decrypting its body.
 * Matches `leynet_core::mesh::framed`.
 */
export function isValidLnm1Frame(bytes) {
  if (!(bytes instanceof Uint8Array)) return false;
  if (bytes.byteLength < LNM1_MIN_LEN || bytes.byteLength > DATAGRAM_MAX) {
    return false;
  }
  // Magic "LNM1" = 0x4c 0x4e 0x4d 0x31
  if (
    bytes[0] !== 0x4c ||
    bytes[1] !== 0x4e ||
    bytes[2] !== 0x4d ||
    bytes[3] !== 0x31
  ) {
    return false;
  }
  if (bytes[36] > 2) return false;
  let sameId = true;
  for (let i = 0; i < 8; i++) {
    if (bytes[4 + i] !== bytes[12 + i]) {
      sameId = false;
      break;
    }
  }
  return !sameId;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function dataRoomKeyHex(appDomain8, room32) {
  return "00" + bytesToHex(appDomain8) + bytesToHex(room32);
}

export function rendezvousRoomKeyHex(purpose, appDomain8, a, b) {
  return (
    "01" +
    purpose.toString(16).padStart(2, "0") +
    bytesToHex(appDomain8) +
    a.toString(16).padStart(2, "0") +
    b.toString(16).padStart(2, "0")
  );
}

/**
 * Scan the 100-slot public selector space starting at `(startA, startB)` for
 * the first unoccupied slot satisfying `policy` inside `(appDomain8, purpose)`.
 * Matches `Switch::slot` (`ROLE_RESERVE`) in `crates/leynet-host/src/meeting/switch.rs`.
 */
export function selectReserveSlot(purpose, appDomain8, startA, startB, policy, occupiedKeys) {
  const first = (startA - 0x30) * 10 + (startB - 0x30);
  for (let offset = 0; offset < 100; offset++) {
    const n = (first + offset) % 100;
    const candA = 0x30 + Math.floor(n / 10);
    const candB = 0x30 + (n % 10);
    if (!selectorMatchesPolicy(policy, candA, candB)) continue;
    const key = rendezvousRoomKeyHex(purpose, appDomain8, candA, candB);
    if (!occupiedKeys.has(key)) {
      return { key, a: candA, b: candB };
    }
  }
  return null;
}

function isLnj1Magic(bytes) {
  return (
    bytes.byteLength === 4 &&
    bytes[0] === 0x4c &&
    bytes[1] === 0x4e &&
    bytes[2] === 0x4a &&
    bytes[3] === 0x31
  );
}

function toUint8Array(message) {
  if (message instanceof Uint8Array) return message;
  if (message instanceof ArrayBuffer) return new Uint8Array(message);
  if (ArrayBuffer.isView(message)) {
    return new Uint8Array(message.buffer, message.byteOffset, message.byteLength);
  }
  return null;
}

/**
 * Hibernation-safe core switch engine.
 */
export class MeetingSwitchCore {
  /** Without `passes` everybody can use it. */
  constructor(adapter, limits = LIMITS_DEFAULT, passes = null) {
    this.adapter = adapter;
    this.limits = { ...LIMITS_DEFAULT, ...limits };
    this.passes = passes;
    /** The connections of each customer, and how many wait without a pass. */
    this.holderCounts = new Map();
    this.strangers = 0;
    this.purses = new Map();
    this.pursesSweptMs = adapter.now();
    this.rehydrated = false;
    this.socketsById = new Map();
    this.stateByWs = new WeakMap();
    this.waitingByRoomKey = new Map();
    // What waited for each receiver when it was last looked at, and the sum.
    this.queues = new Map();
    this.queuedBytes = 0;
    this.queuesCheckedMs = 0;
    this.sourceCounts = new Map();
    this.totalOpening = 0;
    this.rateBuckets = new Map();
    this.lastSweepMs = adapter.now();
    this.nextAlarmMs = null;
  }

  ensureRehydrated() {
    if (this.rehydrated) return;
    this.socketsById.clear();
    this.waitingByRoomKey.clear();
    this.sourceCounts.clear();
    this.totalOpening = 0;
    this.holderCounts.clear();
    this.strangers = 0;
    const now = this.adapter.now();

    for (const ws of this.adapter.getWebSockets()) {
      this.countQueue(ws);
      // A connection that was closed here is listed until the device answers, and one
      // that lost its device answers never. Others may have taken its place.
      if (ws.readyState > 1) continue;
      const att = this.readAttachment(ws);
      if (!att || typeof att.id !== "string") {
        this.safeClose(ws, 1011, "state");
        continue;
      }
      this.socketsById.set(att.id, ws);
      this.stateByWs.set(ws, att);
      this.adjustSourceCount(
        att.sourceKey,
        1,
        att.phase === "opening" ? 1 : 0,
        att.offering ? 1 : 0,
      );
      if (att.holder) this.adjustHolderCount(att.holder, 1);
      if (att.payer && att.purse) this.purseOf(att.payer, now)?.remember(att.purse, now);
      if (att.phase === "waiting" && typeof att.roomKey === "string") {
        this.startWaiting(att.roomKey, ws, att);
      }
    }
    this.rehydrated = true;
  }

  startWaiting(key, ws, att) {
    this.waitingByRoomKey.set(key, ws);
    this.strangers += att.stranger ? 1 : 0;
  }

  stopWaiting(key, ws) {
    if (this.waitingByRoomKey.get(key) !== ws) return;
    this.waitingByRoomKey.delete(key);
    this.strangers -= this.getState(ws)?.stranger ? 1 : 0;
  }

  adjustHolderCount(holder, delta) {
    const count = (this.holderCounts.get(holder) ?? 0) + delta;
    if (count > 0) this.holderCounts.set(holder, count);
    else this.holderCounts.delete(holder);
  }

  /** The account of `payer`, or null without an allowance. */
  purseOf(payer, now) {
    if (this.limits.relayAllowance === 0) return null;
    let purse = this.purses.get(payer);
    if (!purse) {
      purse = new Purse(this.limits, now);
      this.purses.set(payer, purse);
    }
    return purse;
  }

  /** Whether there is room for the accounts of these. */
  hasPursesFor(payers, now) {
    const most = this.limits.connections;
    if (this.purses.size >= most && now - this.pursesSweptMs >= SOURCE_SWEEP_INTERVAL_MS) {
      this.pursesSweptMs = now;
      this.sweepPurses(now);
    }
    return this.purses.size < most * 8 || payers.every((payer) => this.purses.has(payer));
  }

  /** Those who have gone keep what they owe until they have it back. */
  sweepPurses(now) {
    const used = new Set();
    for (const ws of this.socketsById.values()) used.add(this.getState(ws)?.payer);
    for (const [payer, purse] of this.purses) {
      if (!used.has(payer) && purse.isFull(now)) this.purses.delete(payer);
    }
  }

  /** What becomes of a message: "forward", "drop" or "end". */
  toll(att, length, now) {
    const toll = (att.payer && this.purseOf(att.payer, now)?.take(length, now)) || "forward";
    if (toll !== "forward" && !att.overdrawn) {
      att.overdrawn = true;
      this.adapter.log("switch.limited", { reason: "allowance" });
    }
    return toll;
  }

  /** Tells a device why it cannot use this meeting point. */
  refuse(ws, reason) {
    this.adapter.log("switch.rejected", {
      reason: reason === PASS_MISSING ? "pass_missing" : "pass_refused",
    });
    this.safeSend(ws, new Uint8Array([REFUSED, reason]));
    this.teardown(ws, 1008, "pass");
  }

  getState(ws) {
    let att = this.stateByWs.get(ws);
    if (!att) {
      att = this.readAttachment(ws);
      if (att) {
        this.stateByWs.set(ws, att);
      }
    }
    return att;
  }

  readAttachment(ws) {
    try {
      const att = ws.deserializeAttachment();
      return att && typeof att === "object" ? att : null;
    } catch {
      return null;
    }
  }

  writeAttachment(ws, att, now) {
    att.persistedAtMs = now;
    att.purse = att.payer ? this.purses.get(att.payer)?.save() : undefined;
    try {
      ws.serializeAttachment(att);
    } catch {
      // Socket may already be closing.
    }
  }

  adjustSourceCount(sourceKey, activeDelta, openingDelta, offersDelta) {
    const cur = this.sourceCounts.get(sourceKey) ?? { active: 0, opening: 0, offers: 0 };
    const nextOpening = Math.max(0, cur.opening + openingDelta);
    this.totalOpening = Math.max(0, this.totalOpening + (nextOpening - cur.opening));
    cur.active = Math.max(0, cur.active + activeDelta);
    cur.opening = nextOpening;
    cur.offers = Math.max(0, cur.offers + offersDelta);
    if (cur.active === 0 && cur.opening === 0 && cur.offers === 0) {
      this.sourceCounts.delete(sourceKey);
    } else {
      this.sourceCounts.set(sourceKey, cur);
    }
  }

  sweepRateBuckets(now) {
    if (now - this.lastSweepMs < SOURCE_SWEEP_INTERVAL_MS) return;
    for (const [key, bucket] of this.rateBuckets) {
      const live = this.sourceCounts.get(key);
      if ((!live || live.active === 0) && now - bucket.lastMs >= SOURCE_IDLE_RETENTION_MS) {
        this.rateBuckets.delete(key);
      }
    }
    this.lastSweepMs = now;
  }

  admit(sourceKey, now) {
    this.ensureRehydrated();
    this.sweepRateBuckets(now);

    if (
      this.socketsById.size >= this.limits.connections ||
      this.totalOpening >= this.limits.handshakes ||
      (this.rateBuckets.size >= this.limits.connections * 8 && !this.rateBuckets.has(sourceKey))
    ) {
      return false;
    }

    const counts = this.sourceCounts.get(sourceKey) ?? { active: 0, opening: 0, offers: 0 };
    if (
      counts.active >= this.limits.perSource ||
      counts.opening >= Math.max(1, Math.floor(this.limits.handshakes / 2))
    ) {
      return false;
    }

    const maxTokens = this.limits.attemptsPerMinute;
    let bucket = this.rateBuckets.get(sourceKey);
    if (!bucket) {
      bucket = { tokens: maxTokens, lastMs: now };
      this.rateBuckets.set(sourceKey, bucket);
    } else {
      const elapsedSec = Math.max(0, (now - bucket.lastMs) / 1000);
      bucket.tokens = Math.min(maxTokens, bucket.tokens + (elapsedSec * maxTokens) / 60);
      bucket.lastMs = now;
    }

    if (bucket.tokens < 1) {
      return false;
    }
    bucket.tokens -= 1;
    return true;
  }

  async acceptSocket(ws, rawSourceIp) {
    const now = this.adapter.now();
    const sourceKey = normalizeSourceIp(rawSourceIp);
    if (!this.admit(sourceKey, now)) {
      this.adapter.log("switch.refused", { reason: "admission" });
      return false;
    }

    const id = this.adapter.newId();
    const att = {
      id,
      phase: "opening",
      sourceKey,
      offering: false,
      kind: null,
      purpose: 0,
      host: false,
      roomKey: null,
      peerId: null,
      step: 0,
      deadlineMs: now + OPENING_TIMEOUT_MS,
      lastActiveMs: now,
      rateWindowMs: now,
      rateBytesLeft: this.limits.bytesPerSecond,
      persistedAtMs: now,
    };

    this.adapter.acceptWebSocket(ws);
    this.stateByWs.set(ws, att);
    this.writeAttachment(ws, att, now);
    this.socketsById.set(id, ws);
    this.adjustSourceCount(sourceKey, 1, 1, 0);
    await this.scheduleAlarmIfEarlier(att.deadlineMs);
    return true;
  }

  async handleMessage(ws, message) {
    this.ensureRehydrated();
    const now = this.adapter.now();
    const att = this.getState(ws);
    if (!att || !this.socketsById.has(att.id)) {
      this.safeClose(ws, 1011, "unknown");
      return;
    }

    if (typeof message === "string") {
      this.adapter.log("switch.rejected", { reason: "text_frame", phase: att.phase });
      this.teardown(ws, 1003, "binary only");
      return;
    }

    const bytes = toUint8Array(message);
    if (!bytes || bytes.byteLength > DATAGRAM_MAX) {
      this.adapter.log("switch.rejected", { reason: "frame_size", phase: att.phase });
      this.teardown(ws, 1009, "frame too large");
      return;
    }

    if (now - att.rateWindowMs >= 1000) {
      att.rateWindowMs = now;
      att.rateBytesLeft = this.limits.bytesPerSecond;
    }
    const charge = Math.max(bytes.byteLength, 256);
    if (charge > att.rateBytesLeft) {
      this.adapter.log("switch.limited", { reason: "rate_limit", phase: att.phase });
      this.teardown(ws, 1008, "rate limit");
      return;
    }
    att.rateBytesLeft -= charge;

    switch (att.phase) {
      case "opening":
        await this.handleOpening(ws, att, bytes, now);
        break;
      case "waiting":
        this.adapter.log("switch.rejected", { reason: "early_message", kind: att.kind });
        this.teardown(ws, 1002, "unexpected message");
        break;
      case "exchanging":
        this.handleExchanging(ws, att, bytes, now);
        break;
      case "forwarding":
        this.handleForwarding(ws, att, bytes, now);
        break;
      default:
        this.teardown(ws, 1011, "invalid state");
        break;
    }
  }

  hasTooManyOffers(ws, att, reg) {
    const offers = this.sourceCounts.get(att.sourceKey)?.offers ?? 0;
    if (!reg.offering || offers < this.limits.offersPerSource) return false;
    this.adapter.log("switch.limited", { reason: "offers_per_source", kind: reg.kind });
    this.teardown(ws, 1008, "capacity");
    return true;
  }

  async handleOpening(ws, att, bytes, now) {
    if (att.checking) {
      this.adapter.log("switch.rejected", { reason: "early_message", kind: att.kind });
      this.teardown(ws, 1002, "unexpected message");
      return;
    }
    const reg = validateRegistration(bytes.subarray(0, REGISTRATION_LEN));
    const extra = bytes.byteLength - REGISTRATION_LEN;
    const pass = extra === PASS_LEN ? readPass(bytes.subarray(REGISTRATION_LEN)) : null;
    if (!reg || (extra !== 0 && !pass)) {
      this.adapter.log("switch.rejected", { reason: "invalid_registration" });
      this.teardown(ws, 1008, "denied");
      return;
    }

    if (this.hasTooManyOffers(ws, att, reg)) return;

    const roomLimit = Math.floor((this.limits.connections * 3) / 4);
    att.kind = reg.kind;
    att.purpose = reg.purpose;
    att.host = reg.host;
    att.lastActiveMs = now;
    att.rateWindowMs = now;
    att.rateBytesLeft = this.limits.bytesPerSecond;

    if (this.passes && pass) {
      att.checking = true;
      const fine = await this.passes.accepts(pass, now);
      // It can have gone in the meantime.
      if (!this.socketsById.has(att.id)) return;
      att.checking = false;
      // Others from the same address can have come in the meantime, too.
      if (this.hasTooManyOffers(ws, att, reg)) return;
      if (!fine || (this.holderCounts.get(pass.holder) ?? 0) >= this.limits.perPass) {
        this.refuse(ws, PASS_REFUSED);
        return;
      }
      att.holder = pass.holder;
      att.untilMs = pass.untilMs;
      this.adjustHolderCount(pass.holder, 1);
    } else if (this.passes && reg.offering) {
      // The other side of a data channel may have one. But nobody else can wait for a
      // code, so whoever offers it needs one.
      this.refuse(ws, PASS_MISSING);
      return;
    }
    att.stranger = Boolean(this.passes) && !att.holder;

    if (reg.kind === KIND_RENDEZVOUS && reg.role === ROLE_RESERVE) {
      const picked = selectReserveSlot(
        reg.purpose,
        reg.appDomain,
        reg.room[0],
        reg.room[1],
        reg.policy,
        this.waitingByRoomKey,
      );
      if (!picked) {
        this.safeSend(ws, ACK_RESERVE_FULL);
        this.adapter.log("switch.limited", {
          reason: "reserve_full",
          kind: reg.kind,
          purpose: reg.purpose,
        });
        this.teardown(ws, 1008, "full");
        return;
      }
      if (this.waitingByRoomKey.size >= roomLimit) {
        this.adapter.log("switch.limited", { reason: "room_capacity", kind: reg.kind });
        this.teardown(ws, 1008, "capacity");
        return;
      }

      this.adjustSourceCount(att.sourceKey, 0, -1, 1);
      att.offering = true;
      att.phase = "waiting";
      att.roomKey = picked.key;
      att.deadlineMs = now + JOIN_WAIT_TIMEOUT_MS;
      this.startWaiting(picked.key, ws, att);
      this.writeAttachment(ws, att, now);

      if (!this.safeSend(ws, new Uint8Array([1, picked.a, picked.b]))) {
        this.teardown(ws, 1011, "send failed");
        return;
      }
      await this.scheduleAlarmIfEarlier(att.deadlineMs);
      this.adapter.log("switch.reserved", { kind: reg.kind, purpose: reg.purpose });
      return;
    }

    const key =
      reg.kind === KIND_DATA
        ? dataRoomKeyHex(reg.appDomain, reg.room)
        : rendezvousRoomKeyHex(reg.purpose, reg.appDomain, reg.room[0], reg.room[1]);
    const waitingWs = this.waitingByRoomKey.get(key);

    if (waitingWs) {
      const waitingAtt = this.getState(waitingWs);
      if (!waitingAtt || waitingAtt.phase !== "waiting" || waitingAtt.roomKey !== key) {
        this.waitingByRoomKey.delete(key);
      } else if (waitingAtt.host === reg.host && reg.kind === KIND_DATA) {
        // Only the pair knows this label. A second registration from the same
        // side means that the device lost the first one, which can look alive
        // for a long time after a change of network.
        this.teardown(waitingWs, 1000, "replaced");
      } else if (waitingAtt.host === reg.host) {
        this.adapter.log("switch.rejected", { reason: "same_polarity", kind: reg.kind });
        this.teardown(ws, 1008, "denied");
        return;
      } else if (reg.kind === KIND_DATA && att.stranger && waitingAtt.stranger) {
        this.refuse(waitingWs, PASS_MISSING);
        this.refuse(ws, PASS_MISSING);
        return;
      } else {
        this.stopWaiting(key, waitingWs);
        this.adjustSourceCount(att.sourceKey, 0, -1, reg.offering ? 1 : 0);
        att.offering = reg.offering;

        const nextPhase = reg.kind === KIND_DATA ? "forwarding" : "exchanging";
        // One valid pass is enough for both.
        const untilMs = Math.max(att.untilMs ?? 0, waitingAtt.untilMs ?? 0) || null;
        const [own, others] = [att.holder, waitingAtt.holder];
        const deadlineMs =
          now + (reg.kind === KIND_DATA ? FORWARD_IDLE_TIMEOUT_MS : EXCHANGE_TIMEOUT_MS);

        for (const [one, other] of [
          [att, waitingAtt],
          [waitingAtt, att],
        ]) {
          one.phase = nextPhase;
          one.roomKey = null;
          one.pairKey = reg.kind === KIND_DATA ? key : null;
          one.peerId = other.id;
          one.step = 0;
          one.deadlineMs = deadlineMs;
          one.lastActiveMs = now;
          one.untilMs = untilMs;
        }
        const payer = (mine, theirs, source) =>
          (mine ?? theirs) ? `holder ${mine ?? theirs}` : `source ${source}`;
        if (reg.kind === KIND_DATA && this.limits.relayAllowance > 0) {
          att.payer = payer(own, others, att.sourceKey);
          waitingAtt.payer = payer(others, own, waitingAtt.sourceKey);
          if (!this.hasPursesFor([att.payer, waitingAtt.payer], now)) {
            this.adapter.log("switch.limited", { reason: "accounts" });
            this.teardown(ws, 1008, "capacity");
            return;
          }
        }

        this.writeAttachment(ws, att, now);
        this.writeAttachment(waitingWs, waitingAtt, now);

        const hostWs = att.host ? ws : waitingWs;
        const guestWs = att.host ? waitingWs : ws;

        if (
          !this.safeSend(ws, ACK_REGISTERED) ||
          !this.safeSend(hostWs, ACK_MATCHED) ||
          !this.safeSend(guestWs, ACK_MATCHED)
        ) {
          this.teardown(ws, 1011, "match send failed");
          return;
        }

        await this.scheduleAlarmIfEarlier(Math.min(deadlineMs, untilMs ?? deadlineMs));
        this.adapter.log("switch.matched", {
          kind: reg.kind,
          purpose: reg.purpose,
          phase: nextPhase,
        });
        if (reg.kind === KIND_DATA) await this.askOlder(ws, att, key, now);
        return;
      }
    }

    if (reg.kind === KIND_RENDEZVOUS && !reg.host) {
      this.adapter.log("switch.rejected", {
        reason: "join_no_host",
        kind: reg.kind,
        purpose: reg.purpose,
      });
      this.teardown(ws, 1008, "denied");
      return;
    }

    // Those without a pass cannot take the places of the others.
    const crowded = att.stranger && this.strangers >= Math.floor(this.limits.connections / 4);
    if (crowded || this.waitingByRoomKey.size >= roomLimit) {
      this.adapter.log("switch.limited", {
        reason: crowded ? "strangers" : "room_capacity",
        kind: reg.kind,
      });
      this.teardown(ws, 1008, "capacity");
      return;
    }

    this.adjustSourceCount(att.sourceKey, 0, -1, reg.offering ? 1 : 0);
    att.offering = reg.offering;
    att.phase = "waiting";
    att.roomKey = key;
    att.deadlineMs = now + (reg.kind === KIND_DATA ? DATA_WAIT_TIMEOUT_MS : JOIN_WAIT_TIMEOUT_MS);
    this.startWaiting(key, ws, att);
    this.writeAttachment(ws, att, now);

    if (!this.safeSend(ws, ACK_REGISTERED)) {
      this.teardown(ws, 1011, "send failed");
      return;
    }
    await this.scheduleAlarmIfEarlier(att.deadlineMs);
    if (reg.kind === KIND_DATA) await this.askOlder(ws, att, key, now);
  }

  /**
   * This device has just registered, and it was already half of a pair. Maybe it lost
   * that connection, which can look alive for a long time after a change of network,
   * while its peer still uses the other half. Or it runs twice. So ask the older one.
   */
  async askOlder(ws, att, key, now) {
    for (const older of [...this.socketsById.values()]) {
      const state = this.getState(older);
      if (older === ws || state?.pairKey !== key || state.host !== att.host) continue;
      if (!this.safeSend(older, new Uint8Array(QUESTION))) {
        this.teardown(older, 1011, "send failed");
        continue;
      }
      state.answerByMs ??= now + ANSWER_TIMEOUT_MS;
      this.writeAttachment(older, state, now);
      await this.scheduleAlarmIfEarlier(state.answerByMs);
    }
  }

  handleExchanging(ws, att, bytes, now) {
    const peerWs = att.peerId ? this.socketsById.get(att.peerId) : null;
    const peerAtt = peerWs ? this.getState(peerWs) : null;
    if (!peerWs || !peerAtt || peerAtt.phase !== "exchanging" || peerAtt.peerId !== att.id) {
      this.teardown(ws, 1011, "peer missing");
      return;
    }

    const step = att.step;
    if (step < 0 || step >= EXCHANGE_LENGTHS.length) {
      this.teardown(ws, 1002, "invalid step");
      return;
    }

    // Even steps (0, 2) are joiner -> offerer; odd steps (1, 3) are offerer -> joiner.
    const expectedFromHost = step % 2 === 1;
    const expectedLen = EXCHANGE_LENGTHS[step];
    if (
      att.host !== expectedFromHost ||
      bytes.byteLength !== expectedLen ||
      (step === 0 && !isLnj1Magic(bytes)) ||
      (step === 1 && bytes[0] !== att.purpose)
    ) {
      this.adapter.log("switch.rejected", {
        reason: "exchange_frame",
        step,
        purpose: att.purpose,
      });
      this.teardown(ws, 1002, "invalid exchange");
      return;
    }

    if (!this.safeSend(peerWs, bytes)) {
      this.teardown(ws, 1011, "peer send failed");
      return;
    }

    const nextStep = step + 1;
    att.step = nextStep;
    att.lastActiveMs = now;
    peerAtt.step = nextStep;
    peerAtt.lastActiveMs = now;

    if (nextStep >= EXCHANGE_LENGTHS.length) {
      this.adapter.log("switch.exchange_complete", { purpose: att.purpose });
      this.teardown(ws, 1000, "complete");
      return;
    }

    this.writeAttachment(ws, att, now);
    this.writeAttachment(peerWs, peerAtt, now);
  }

  handleForwarding(ws, att, bytes, now) {
    if (typeof att.answerByMs === "number") {
      att.answerByMs = null;
      this.writeAttachment(ws, att, now);
    }
    if (bytes.byteLength === ECHO_LEN) {
      // An answer must not go back, or it would go back and forth forever.
      if (QUESTION.every((byte, at) => bytes[at] === byte)) return;
      // An echo costs as much as any small message, but goes back in any case.
      if (this.toll(att, bytes.byteLength, now) === "end") {
        this.teardown(ws, 1008, "allowance");
        return;
      }
      // Browsers cannot send pings. Like one, this does not count as use. If it
      // fails, what this connection sent before its end still has to go on.
      if (this.hasRoom(ws, now)) this.safeSend(ws, bytes);
      return;
    }
    if (!isValidLnm1Frame(bytes)) {
      this.adapter.log("switch.rejected", { reason: "invalid_lnm1" });
      this.teardown(ws, 1002, "invalid frame");
      return;
    }

    const peerWs = att.peerId ? this.socketsById.get(att.peerId) : null;
    const peerAtt = peerWs ? this.getState(peerWs) : null;
    if (!peerWs || !peerAtt || peerAtt.phase !== "forwarding" || peerAtt.peerId !== att.id) {
      this.teardown(ws, 1011, "peer missing");
      return;
    }

    const toll = this.toll(att, bytes.byteLength, now);
    if (toll === "end") {
      this.teardown(ws, 1008, "allowance");
      return;
    }

    // Like any router, drop what a slow receiver has no room for. Channels send it
    // again and slow down.
    if (toll === "drop") {
      // The same for what nobody pays for.
    } else if (this.hasRoom(peerWs, now)) {
      if (!this.safeSend(peerWs, bytes)) {
        this.teardown(ws, 1011, "peer send failed");
        return;
      }
    } else if (!peerAtt.slow) {
      peerAtt.slow = true;
      this.adapter.log("switch.limited", { reason: "slow_receiver" });
    }

    att.lastActiveMs = now;
    att.deadlineMs = now + FORWARD_IDLE_TIMEOUT_MS;

    if (now - (att.persistedAtMs ?? 0) >= FORWARD_PERSIST_INTERVAL_MS) {
      this.writeAttachment(ws, att, now);
    }
  }

  /**
   * Whether more may wait in memory for this receiver. The more waits for all of them,
   * the less one gets, so that those who do not read cannot take everything.
   */
  hasRoom(ws, now) {
    const own = this.countQueue(ws);
    const fits = () => own <= (MAX_QUEUED_BYTES - this.queuedBytes) / QUEUE_SHARE;
    if (own === 0 || fits()) return true;
    if (now - this.queuesCheckedMs < QUEUE_CHECK_INTERVAL_MS) return false;
    this.queuesCheckedMs = now;
    for (const other of [...this.queues.keys()]) this.countQueue(other);
    return fits();
  }

  /** What waits for this receiver now, after `sent` bytes went into its queue. */
  countQueue(ws, sent = 0) {
    const waiting = ws.bufferedAmount ?? 0;
    if (waiting === 0) {
      this.forgetQueue(ws);
      return 0;
    }
    let queue = this.queues.get(ws);
    if (!queue) {
      queue = { cost: 0, bytes: waiting - sent, messages: 0, left: 0, next: null };
      this.queues.set(ws, queue);
    }
    queue.bytes += sent;
    if (sent > 0) queue.messages += 1;
    // The runtime counts bytes, but a small message takes more than that. So remember a
    // place in the queue. When everything up to it has left, take the current end.
    if (!queue.next || queue.bytes - waiting >= queue.next.bytes) {
      queue.left = queue.next?.messages ?? 0;
      queue.next = { bytes: queue.bytes, messages: queue.messages };
    }
    const cost = waiting + (queue.messages - queue.left) * MESSAGE_OVERHEAD;
    this.queuedBytes += cost - queue.cost;
    queue.cost = cost;
    return cost;
  }

  forgetQueue(ws) {
    this.queuedBytes -= this.queues.get(ws)?.cost ?? 0;
    this.queues.delete(ws);
  }

  handleClose(ws, code = 1000, reason = "peer closed") {
    this.ensureRehydrated();
    const safeCode = normalizeCloseCode(code);
    const safeReason =
      typeof reason === "string" && TEXT_ENCODER.encode(reason).byteLength <= 123
        ? reason
        : "peer closed";
    this.teardown(ws, safeCode, safeReason, true);
    // Only now is the memory free. The runtime keeps its count as it was.
    this.forgetQueue(ws);
  }

  handleError(ws) {
    this.ensureRehydrated();
    this.teardown(ws, 1011, "error", true);
    this.forgetQueue(ws);
  }

  async handleAlarm() {
    this.ensureRehydrated();
    this.nextAlarmMs = null;
    const now = this.adapter.now();
    const expired = [];

    for (const ws of this.socketsById.values()) {
      const att = this.getState(ws);
      const dead = typeof att?.answerByMs === "number" && att.answerByMs <= now;
      // Until it has met somebody, its own deadline is soon enough.
      const over = att?.peerId && typeof att.untilMs === "number" && att.untilMs <= now;
      if (!att || att.deadlineMs <= now || dead || over) {
        const reason = dead ? "replaced" : over ? "pass" : "timeout";
        expired.push({ ws, phase: att?.phase ?? "unknown", reason });
      }
    }

    for (const item of expired) {
      if (this.socketsById.size === 0) break;
      const att = this.getState(item.ws);
      if (att && this.socketsById.has(att.id)) {
        this.adapter.log("switch.timeout", { phase: item.phase });
        this.teardown(item.ws, 1000, item.reason);
      }
    }

    let nextDeadline = null;
    for (const ws of this.socketsById.values()) {
      const att = this.getState(ws);
      for (const due of [att?.deadlineMs, att?.answerByMs, att?.peerId ? att.untilMs : null]) {
        if (typeof due === "number" && (nextDeadline === null || due < nextDeadline)) {
          nextDeadline = due;
        }
      }
    }

    if (nextDeadline !== null) {
      const target = Math.max(nextDeadline, now + 1000);
      this.nextAlarmMs = target;
      await this.adapter.setAlarm(target);
    }
  }

  async scheduleAlarmIfEarlier(deadlineMs) {
    if (this.nextAlarmMs === null) {
      const existing = await this.adapter.getAlarm();
      if (typeof existing === "number") {
        this.nextAlarmMs = existing;
      }
    }
    if (this.nextAlarmMs === null || deadlineMs < this.nextAlarmMs) {
      this.nextAlarmMs = deadlineMs;
      await this.adapter.setAlarm(deadlineMs);
    }
  }

  teardown(ws, code, reason, closeSelf = true) {
    const att = this.getState(ws);
    if (!att) {
      if (closeSelf) this.safeClose(ws, code, reason);
      return;
    }

    const peerId = att.peerId;
    const alreadyRemoved = !this.socketsById.delete(att.id);
    this.stateByWs.delete(ws);
    if (!alreadyRemoved) {
      this.adjustSourceCount(
        att.sourceKey,
        -1,
        att.phase === "opening" ? -1 : 0,
        att.offering ? -1 : 0,
      );
      if (att.holder) this.adjustHolderCount(att.holder, -1);
      if (att.roomKey && this.waitingByRoomKey.get(att.roomKey) === ws) {
        this.waitingByRoomKey.delete(att.roomKey);
        this.strangers -= att.stranger ? 1 : 0;
      }
    }

    if (closeSelf) {
      this.safeClose(ws, code, reason);
    }

    if (peerId) {
      const peerWs = this.socketsById.get(peerId);
      if (peerWs) {
        const peerAtt = this.getState(peerWs);
        this.socketsById.delete(peerId);
        this.stateByWs.delete(peerWs);
        if (peerAtt) {
          this.adjustSourceCount(
            peerAtt.sourceKey,
            -1,
            peerAtt.phase === "opening" ? -1 : 0,
            peerAtt.offering ? -1 : 0,
          );
          if (peerAtt.holder) this.adjustHolderCount(peerAtt.holder, -1);
          if (peerAtt.roomKey && this.waitingByRoomKey.get(peerAtt.roomKey) === peerWs) {
            this.waitingByRoomKey.delete(peerAtt.roomKey);
            this.strangers -= peerAtt.stranger ? 1 : 0;
          }
        }
        this.safeClose(peerWs, code, reason);
      }
    }
  }

  safeSend(ws, payload) {
    try {
      ws.send(payload);
      this.countQueue(ws, payload.byteLength);
      return true;
    } catch {
      return false;
    }
  }

  safeClose(ws, code, reason) {
    try {
      ws.close(code, reason);
    } catch {
      // Already closed.
    }
  }
}

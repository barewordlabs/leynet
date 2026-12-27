/**
 * Passes for a meeting point (`LNP1`), section 7.6 of `specs/leynet-v1.md`.
 * Matches `crates/leynet-core/src/pass.rs` and `crates/leynet-host/src/meeting/pass.rs`.
 */

export const PASS_LEN = 92;
const SIGNED = 28;
const MAGIC = [0x4c, 0x4e, 0x50, 0x31]; // "LNP1"
const CONTEXT = new TextEncoder().encode("leynet/v1/meeting-pass\0");
/** The most keys that one meeting point knows. It may have to try all of them. */
const KEYS = 8;

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

function fromHex(text, length, what) {
  if (typeof text !== "string" || text.length !== 2 * length || !/^[0-9a-f]*$/.test(text)) {
    throw new Error(`${what} takes ${2 * length} lowercase hex digits`);
  }
  return Uint8Array.from({ length }, (_, at) => parseInt(text.slice(2 * at, 2 * at + 2), 16));
}

/** What a pass says, or null if this is none. Nobody has checked it then. */
export function readPass(bytes) {
  if (bytes.byteLength !== PASS_LEN || MAGIC.some((byte, at) => bytes[at] !== byte)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    holder: toHex(bytes.subarray(4, 20)),
    // Far more than any clock shows still counts as later.
    untilMs: Math.min(Number(view.getBigUint64(20)) * 1000, Number.MAX_SAFE_INTEGER),
    signed: Uint8Array.from([...CONTEXT, ...bytes.subarray(0, SIGNED)]),
    signature: bytes.slice(SIGNED),
  };
}

/** Which passes a meeting point accepts. */
export class Passes {
  constructor(keys, blocked = []) {
    if (keys.length < 1 || keys.length > KEYS) throw new Error(`use 1 to ${KEYS} pass keys`);
    this.keys = keys.map((key) => fromHex(key, 32, "a pass key"));
    this.blocked = new Set(blocked.map((holder) => toHex(fromHex(holder, 16, "a holder"))));
    this.imported = null;
  }

  async accepts(pass, nowMs) {
    if (nowMs >= pass.untilMs || this.blocked.has(pass.holder)) return false;
    // One key that is none must not take the others along.
    const load = (key) =>
      crypto.subtle.importKey("raw", key, "Ed25519", false, ["verify"]).catch(() => null);
    this.imported ??= Promise.all(this.keys.map(load));
    for (const key of await this.imported) {
      if (key && await crypto.subtle.verify("Ed25519", key, pass.signature, pass.signed)) return true;
    }
    return false;
  }
}

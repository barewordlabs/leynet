/**
 * How to get into a meeting point: its address, a pass if it asks for one, and why it
 * let nobody in. Sections 7.1, 7.2 and 7.6 of `specs/leynet-v1.md`.
 */

import { LeyNetWasmError, hexToBytes } from "./wasm.js";

const MEETING_PATH = "/v1/meet";
const PASS_BYTES = 92;
/** `LNP1`, at the start of every pass. */
const PASS_MAGIC = "4c4e5031";
const KIND_DATA = 0;
/** The first byte of the answer to a connection without a valid pass. */
const REFUSED = 3;
/** The code of `Denied` in `src/error.rs`. */
const DENIED = -5;

/** Why a meeting point does not let a client in. */
export type MeetingRefusal = "pass_missing" | "pass_refused";

/** What it means, for people. */
const REASONS: Record<MeetingRefusal, string> = {
  pass_missing: "the meeting point only connects devices if one of them has a pass",
  pass_refused: "the meeting point does not accept this client's pass",
};

export function refusalError(refusal: MeetingRefusal): LeyNetWasmError {
  return new LeyNetWasmError(DENIED, `${refusal}: ${REASONS[refusal]}`);
}

/** The refusal in an answer to a registration, or null if it is another answer. */
export function readRefusal(answer: Uint8Array): MeetingRefusal | null {
  if (answer.byteLength !== 2 || answer[0] !== REFUSED) return null;
  return answer[1] === 1 ? "pass_missing" : "pass_refused";
}

/** Reads a pass from its text. The error does not repeat it. */
export function readPass(text: string): Uint8Array {
  const pass = text.trim();
  if (
    pass.length !== 2 * PASS_BYTES ||
    !/^[0-9a-f]*$/i.test(pass) ||
    !pass.toLowerCase().startsWith(PASS_MAGIC)
  ) {
    throw new Error("meetingPass is not a pass for a meeting point");
  }
  return hexToBytes(pass);
}

/** Whether nobody on the way can read what goes there. */
function isPrivate(url: string): boolean {
  const { protocol, hostname } = new URL(url);
  return protocol === "wss:" || /^(localhost|127(\.\d+){3}|\[::1\])$/.test(hostname);
}

/** The first message to the meeting point at `url`. */
export function withPass(
  registration: Uint8Array,
  pass: Uint8Array | null,
  url: string,
): Uint8Array {
  if (!pass || !isPrivate(url)) return registration;
  const message = new Uint8Array(registration.byteLength + pass.byteLength);
  message.set(registration);
  message.set(pass, registration.byteLength);
  return message;
}

/**
 * One byte that both sides of a room share. A meeting point that runs as several
 * instances picks one by it.
 */
export function doorOf(registration: Uint8Array): number {
  const [kind, purpose] = [registration[5]!, registration[7]!];
  return kind === KIND_DATA ? registration[16]! : (registration[8]! + purpose) & 0xff;
}

/**
 * Convert a LeyNet meeting-point endpoint (`host` or private/loopback `ip:port`)
 * or explicit `ws://`/`wss://` URL into a `/v1/meet` WebSocket URL. A `door` is added to
 * a `wss` address, unless it has a path of its own.
 */
export function endpointToWebSocketUrl(endpoint: string, door?: number): string {
  const trimmed = endpoint.trim();
  const explicit = trimmed.startsWith("ws://") || trimmed.startsWith("wss://");
  const isSocketAddr =
    /^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(trimmed) || /^\[[0-9a-fA-F:]+\]:\d+$/.test(trimmed);
  const url = new URL(explicit ? trimmed : `${isSocketAddr ? "ws" : "wss"}://${trimmed}`);
  if (url.pathname === "/") url.pathname = MEETING_PATH;
  if (door !== undefined && url.protocol === "wss:" && url.pathname === MEETING_PATH) {
    url.pathname += `/${door.toString(16).padStart(2, "0")}`;
  }
  return url.toString();
}

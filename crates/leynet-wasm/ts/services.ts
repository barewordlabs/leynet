/**
 * High-level application protocols over `leynet-wasm` reliable `LNC1` channels:
 *
 * 1. Wire-compatible multiplexed streaming RPC (`RpcClient` / `RpcServer`)
 *    matching `crates/leynet-host/src/rpc.rs` framing (`REQUEST`, `CHUNK`,
 *    `END`, `FAIL`, `CANCEL`, `CREDIT` with per-call windowing).
 * 2. SHA-256 verified, resumable chunked blob/file transfer (`sendBlob` /
 *    `receiveBlob`) using standard WebCrypto `crypto.subtle` (browser + Node).
 */

import type { LeyNetWebClient } from "./client.js";
import type { InboundChannelMessage, MeshEvent } from "./protocol.js";
import { LeyNetWasmError, bytesToHex } from "./wasm.js";

const MAX_LNC1_MESSAGE = 65_536;
const RPC_HEADER_LEN = 9;
const MAX_RPC_PAYLOAD = MAX_LNC1_MESSAGE - RPC_HEADER_LEN;
const RPC_STREAM_ID = 1;

/** Wire opcodes matching `crates/leynet-host/src/rpc.rs`. */
export const RpcOpcode = {
  REQUEST: 1,
  CHUNK: 2,
  END: 3,
  FAIL: 4,
  CANCEL: 5,
  CREDIT: 6,
} as const;

const RPC_WINDOW = 16;
const RPC_REFILL = RPC_WINDOW / 2;
const RPC_MAX_ACTIVE_CALLS = 32;

/** How often to look for room while a channel's send queue is full. */
const PACING_STEP_MS = 8;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

export function encodeRpcFrame(op: number, callId: bigint, payload?: Uint8Array): Uint8Array {
  const bodyLen = payload ? payload.byteLength : 0;
  if (bodyLen > MAX_RPC_PAYLOAD) {
    throw new Error(`RPC payload (${bodyLen} bytes) exceeds maximum (${MAX_RPC_PAYLOAD})`);
  }
  if (callId <= 0n) {
    throw new Error("RPC callId must be positive");
  }
  const out = new Uint8Array(RPC_HEADER_LEN + bodyLen);
  out[0] = op & 0xff;
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setBigUint64(1, callId, false);
  if (payload && bodyLen > 0) {
    out.set(payload, RPC_HEADER_LEN);
  }
  return out;
}

export interface DecodedRpcFrame {
  op: number;
  callId: bigint;
  payload: Uint8Array;
}

export function decodeRpcFrame(bytes: Uint8Array): DecodedRpcFrame {
  if (bytes.byteLength < RPC_HEADER_LEN) {
    throw new Error("RPC frame shorter than 9-byte header");
  }
  const op = bytes[0]!;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const callId = view.getBigUint64(1, false);
  if (callId === 0n) {
    throw new Error("RPC frame has zero call ID");
  }
  if (op < RpcOpcode.REQUEST || op > RpcOpcode.CREDIT) {
    throw new Error(`unknown RPC opcode ${op}`);
  }
  if (op > RpcOpcode.CHUNK && bytes.byteLength !== RPC_HEADER_LEN) {
    throw new Error(`control RPC opcode ${op} must have empty payload`);
  }
  return {
    op,
    callId,
    payload: bytes.subarray(RPC_HEADER_LEN),
  };
}

function isFull(err: unknown): boolean {
  return err instanceof LeyNetWasmError && err.machineCode === "capacity";
}

function onChannel(peerId: string, scope: number, channelId: number) {
  return (msg: InboundChannelMessage) =>
    msg.peerId === peerId && msg.scope === scope && msg.channelId === channelId;
}

/**
 * Sends RPC frames in order and waits while the channel has no room. A full queue
 * is normal for large messages, so it delays a call instead of failing it.
 */
class FrameSender {
  private readonly waiting: Array<{
    readonly frame: Uint8Array;
    readonly sent: () => void;
    readonly failed: (err: Error) => void;
  }> = [];
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private readonly client: LeyNetWebClient,
    private readonly peerId: string,
    private readonly scope: number,
    private readonly channelId: number,
  ) {}

  /** Returns null when sent at once. Throws if the channel cannot carry it at all. */
  send(frame: Uint8Array): Promise<void> | null {
    if (this.waiting.length === 0 && this.trySend(frame)) return null;
    return new Promise<void>((sent, failed) => {
      this.waiting.push({ frame, sent, failed });
      this.schedule();
    });
  }

  /** Send a frame whose failure nobody waits for. */
  post(frame: Uint8Array): void {
    try {
      this.send(frame)?.catch(() => {});
    } catch {
      // The channel is gone, and so is whoever would read this.
    }
  }

  /** Give up on everything that is still waiting. */
  abandon(err: Error): void {
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
    for (const entry of this.waiting.splice(0)) {
      entry.failed(err);
    }
  }

  private trySend(frame: Uint8Array): boolean {
    try {
      this.client.sendMessage(this.peerId, this.scope, this.channelId, frame, {
        streamId: RPC_STREAM_ID,
      });
      return true;
    } catch (err) {
      if (isFull(err)) return false;
      throw err;
    }
  }

  private schedule(): void {
    this.timer ??= setTimeout(() => {
      this.timer = null;
      try {
        while (this.waiting.length > 0 && this.trySend(this.waiting[0]!.frame)) {
          this.waiting.shift()!.sent();
        }
      } catch (err) {
        this.abandon(err instanceof Error ? err : new Error(String(err)));
      }
      if (this.waiting.length > 0) this.schedule();
    }, PACING_STEP_MS);
  }
}

/** Async iterator over streaming reply chunks for a single {@link RpcClient.call}. */
export class RpcResponseStream implements AsyncIterable<Uint8Array> {
  private readonly queue: Array<{ chunk: Uint8Array | null; error?: Error }> = [];
  private readonly waiters: Array<{
    resolve: (val: Uint8Array | null) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout> | null;
  }> = [];
  private consumed = 0;
  private finished = false;
  private readonly deadlineMs: number;

  constructor(
    private readonly callId: bigint,
    timeoutMs: number,
    private readonly sendControl: (op: number, callId: bigint) => void,
    private readonly onDone: (callId: bigint) => void,
  ) {
    this.deadlineMs = Date.now() + timeoutMs;
  }

  /** @internal */
  pushChunk(data: Uint8Array): void {
    if (this.finished) return;
    if (this.queue.length > RPC_WINDOW + 1) {
      this.pushFailure(new Error("RPC peer exceeded reply flow-control window"));
      return;
    }
    const waiter = this.waiters.shift();
    if (waiter) {
      if (waiter.timer !== null) clearTimeout(waiter.timer);
      waiter.resolve(data);
    } else {
      this.queue.push({ chunk: data });
    }
  }

  /** @internal */
  pushEnd(): void {
    if (this.finished) return;
    this.finished = true;
    this.onDone(this.callId);
    const waiter = this.waiters.shift();
    if (waiter) {
      if (waiter.timer !== null) clearTimeout(waiter.timer);
      waiter.resolve(null);
      this.drainWaitersWithNull();
    } else {
      this.queue.push({ chunk: null });
    }
  }

  /** @internal */
  pushFailure(err: Error): void {
    if (this.finished) return;
    this.finished = true;
    this.onDone(this.callId);
    const waiter = this.waiters.shift();
    if (waiter) {
      if (waiter.timer !== null) clearTimeout(waiter.timer);
      waiter.reject(err);
      while (this.waiters.length > 0) {
        const w = this.waiters.shift()!;
        if (w.timer !== null) clearTimeout(w.timer);
        w.reject(err);
      }
    } else {
      this.queue.push({ chunk: null, error: err });
    }
  }

  private drainWaitersWithNull(): void {
    while (this.waiters.length > 0) {
      const w = this.waiters.shift()!;
      if (w.timer !== null) clearTimeout(w.timer);
      w.resolve(null);
    }
  }

  /** Read the next reply chunk, or `null` at clean end-of-stream. */
  async next(): Promise<Uint8Array | null> {
    if (this.consumed >= RPC_REFILL && !this.finished) {
      this.consumed = 0;
      this.sendControl(RpcOpcode.CREDIT, this.callId);
    }
    const queued = this.queue.shift();
    if (queued !== undefined) {
      if (queued.error) throw queued.error;
      if (queued.chunk !== null) this.consumed += 1;
      return queued.chunk;
    }
    if (this.finished) {
      return null;
    }
    const remaining = this.deadlineMs - Date.now();
    if (remaining <= 0) {
      this.cancel();
      throw new Error("RPC call timed out");
    }
    const chunk = await new Promise<Uint8Array | null>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.findIndex((w) => w.timer === timer);
        if (idx >= 0) this.waiters.splice(idx, 1);
        this.cancel();
        reject(new Error("RPC call timed out"));
      }, remaining);
      this.waiters.push({ resolve, reject, timer });
    });
    if (chunk !== null) {
      this.consumed += 1;
    }
    return chunk;
  }

  /** Cancel this in-flight RPC call and send `CANCEL` to the server. */
  cancel(): void {
    if (this.finished) return;
    this.finished = true;
    this.onDone(this.callId);
    try {
      this.sendControl(RpcOpcode.CANCEL, this.callId);
    } catch {
      // Ignore send errors on closed channels.
    }
    const err = new Error("RPC call cancelled");
    while (this.waiters.length > 0) {
      const w = this.waiters.shift()!;
      if (w.timer !== null) clearTimeout(w.timer);
      w.reject(err);
    }
  }

  /** Collect every reply chunk until end-of-stream. */
  async collect(): Promise<Uint8Array[]> {
    const out: Uint8Array[] = [];
    for await (const chunk of this) {
      out.push(chunk);
    }
    return out;
  }

  async *[Symbol.asyncIterator](): AsyncIterableIterator<Uint8Array> {
    try {
      while (true) {
        const chunk = await this.next();
        if (chunk === null) return;
        yield chunk;
      }
    } finally {
      this.cancel();
    }
  }
}

/**
 * Multiplexed streaming RPC client over an open `LNC1` channel on {@link LeyNetWebClient}.
 * Wire-identical to `crates/leynet-host/src/rpc.rs`.
 */
export class RpcClient {
  private nextCallId = 1n;
  private readonly active = new Map<bigint, RpcResponseStream>();
  private readonly sender: FrameSender;
  private readonly unsub: () => void;
  private readonly unsubEvents: () => void;
  private closed = false;

  constructor(
    client: LeyNetWebClient,
    readonly peerId: string,
    readonly scope: number,
    readonly channelId: number,
  ) {
    this.sender = new FrameSender(client, peerId, scope, channelId);
    this.unsub = client.onMessage((msg: InboundChannelMessage) => {
      let frame: DecodedRpcFrame;
      try {
        frame = decodeRpcFrame(msg.payload);
      } catch {
        return;
      }
      const stream = this.active.get(frame.callId);
      if (!stream) return;
      switch (frame.op) {
        case RpcOpcode.CHUNK:
          stream.pushChunk(frame.payload);
          break;
        case RpcOpcode.END:
          stream.pushEnd();
          break;
        case RpcOpcode.FAIL:
          stream.pushFailure(new Error("remote RPC handler failed"));
          break;
        default:
          break;
      }
    }, onChannel(peerId, scope, channelId));
    this.unsubEvents = client.onEvent((event: MeshEvent) => {
      const reason = channelTeardownReason(event, this.peerId, this.scope, this.channelId);
      if (!reason) return;
      this.failActive(new Error(`RPC channel terminated: ${reason}`));
    });
  }

  private failActive(err: Error): void {
    this.sender.abandon(err);
    for (const stream of [...this.active.values()]) {
      stream.pushFailure(err);
    }
    this.active.clear();
  }

  /** Invoke a streaming RPC request on the peer and return its {@link RpcResponseStream}. */
  call(request: Uint8Array | string, timeoutMs = 15_000): RpcResponseStream {
    if (this.closed) {
      throw new Error("RpcClient is closed");
    }
    if (this.active.size >= RPC_MAX_ACTIVE_CALLS) {
      throw new Error(`RPC active call limit (${RPC_MAX_ACTIVE_CALLS}) exceeded`);
    }
    const payload = typeof request === "string" ? TEXT_ENCODER.encode(request) : request;
    const callId = this.nextCallId++;
    const stream = new RpcResponseStream(
      callId,
      timeoutMs,
      (op, id) => {
        if (!this.closed) this.sender.post(encodeRpcFrame(op, id));
      },
      (id) => {
        this.active.delete(id);
      },
    );
    const frame = encodeRpcFrame(RpcOpcode.REQUEST, callId, payload);
    // The reply can arrive before `send` returns.
    this.active.set(callId, stream);
    try {
      this.sender.send(frame)?.catch((err: Error) => stream.pushFailure(err));
    } catch (err) {
      this.active.delete(callId);
      throw err;
    }
    return stream;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsub();
    this.unsubEvents();
    this.failActive(new Error("RpcClient closed"));
  }
}

/** Single incoming RPC request passed to an {@link RpcServer} handler. */
export class RpcIncomingCall {
  private credit = RPC_WINDOW;
  private readonly creditWaiters: Array<() => void> = [];
  private _cancelled = false;
  private completed = false;

  constructor(
    readonly peerId: string,
    readonly callId: bigint,
    readonly body: Uint8Array,
    private readonly sender: FrameSender,
    private readonly onFinish: (callId: bigint) => void,
  ) {}

  get cancelled(): boolean {
    return this._cancelled;
  }

  /** @internal */
  grantCredit(): void {
    this.credit += RPC_REFILL;
    while (this.credit > 0 && this.creditWaiters.length > 0) {
      const wake = this.creditWaiters.shift()!;
      wake();
    }
  }

  /** @internal */
  markCancelled(): void {
    this._cancelled = true;
    while (this.creditWaiters.length > 0) {
      const wake = this.creditWaiters.shift()!;
      wake();
    }
  }

  /** Send one streaming reply chunk, honoring per-call flow-control credits. */
  async chunk(data: Uint8Array | string): Promise<void> {
    if (this.completed) {
      throw new Error("RPC call already completed");
    }
    while (this.credit <= 0 && !this._cancelled && !this.completed) {
      await new Promise<void>((resolve) => this.creditWaiters.push(resolve));
    }
    if (this._cancelled) {
      throw new Error("RPC call cancelled by client");
    }
    if (this.completed) {
      throw new Error("RPC call already completed");
    }
    this.credit -= 1;
    const payload = typeof data === "string" ? TEXT_ENCODER.encode(data) : data;
    await this.sender.send(encodeRpcFrame(RpcOpcode.CHUNK, this.callId, payload));
  }

  /** Complete the call cleanly with `END`. */
  finish(): void {
    if (this.completed) return;
    this.completed = true;
    while (this.creditWaiters.length > 0) {
      const wake = this.creditWaiters.shift()!;
      wake();
    }
    this.onFinish(this.callId);
    if (!this._cancelled) {
      this.sender.post(encodeRpcFrame(RpcOpcode.END, this.callId));
    }
  }

  /** Convenience helper: send a single chunk and immediately finish. */
  async respond(data: Uint8Array | string): Promise<void> {
    await this.chunk(data);
    this.finish();
  }

  /** Abort the call with `FAIL`. */
  fail(): void {
    if (this.completed) return;
    this.completed = true;
    while (this.creditWaiters.length > 0) {
      const wake = this.creditWaiters.shift()!;
      wake();
    }
    this.onFinish(this.callId);
    if (!this._cancelled) {
      this.sender.post(encodeRpcFrame(RpcOpcode.FAIL, this.callId));
    }
  }
}

export type RpcRequestHandler = (call: RpcIncomingCall) => void | Promise<void>;

/**
 * Multiplexed streaming RPC server bound to an open `LNC1` channel on {@link LeyNetWebClient}.
 * Wire-identical to `crates/leynet-host/src/rpc.rs`.
 */
export class RpcServer {
  private readonly active = new Map<bigint, RpcIncomingCall>();
  private readonly sender: FrameSender;
  private readonly unsub: () => void;
  private readonly unsubEvents: () => void;
  private closed = false;

  constructor(
    client: LeyNetWebClient,
    readonly peerId: string,
    readonly scope: number,
    readonly channelId: number,
    private readonly handler: RpcRequestHandler,
  ) {
    this.sender = new FrameSender(client, peerId, scope, channelId);
    this.unsub = client.onMessage((msg: InboundChannelMessage) => {
      let frame: DecodedRpcFrame;
      try {
        frame = decodeRpcFrame(msg.payload);
      } catch {
        return;
      }
      switch (frame.op) {
        case RpcOpcode.REQUEST: {
          if (this.active.size >= RPC_MAX_ACTIVE_CALLS || this.active.has(frame.callId)) {
            this.sender.post(encodeRpcFrame(RpcOpcode.FAIL, frame.callId));
            return;
          }
          const call = new RpcIncomingCall(
            this.peerId,
            frame.callId,
            frame.payload,
            this.sender,
            (id) => this.active.delete(id),
          );
          this.active.set(frame.callId, call);
          void Promise.resolve()
            .then(() => this.handler(call))
            .then(
              () => {
                // If the handler returned cleanly without finishing or failing, finish.
                call.finish();
              },
              () => {
                call.fail();
              },
            );
          break;
        }
        case RpcOpcode.CREDIT: {
          this.active.get(frame.callId)?.grantCredit();
          break;
        }
        case RpcOpcode.CANCEL: {
          const call = this.active.get(frame.callId);
          if (call) {
            this.active.delete(frame.callId);
            call.markCancelled();
          }
          break;
        }
        default:
          break;
      }
    }, onChannel(peerId, scope, channelId));
    this.unsubEvents = client.onEvent((event: MeshEvent) => {
      if (channelTeardownReason(event, this.peerId, this.scope, this.channelId)) {
        this.cancelActive();
      }
    });
  }

  private cancelActive(): void {
    for (const call of this.active.values()) {
      call.markCancelled();
    }
    this.active.clear();
    this.sender.abandon(new Error("RPC call cancelled by client"));
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsub();
    this.unsubEvents();
    this.cancelActive();
  }
}

function channelTeardownReason(
  event: MeshEvent,
  peerId: string,
  scope: number,
  channelId: number,
): string | null {
  if (
    event.peer_id !== peerId ||
    event.scope !== scope ||
    event.channel_id !== channelId
  ) {
    return null;
  }
  switch (event.type) {
    case "channel_closed":
      return "closed";
    case "channel_reset":
      return "path_reset";
    case "channel_remote_error":
      return event.detail || `remote_error(${event.code})`;
    case "channel_stalled":
      return "stalled";
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// SHA-256 verified, resumable chunked blob/file transfer over LNC1
// ---------------------------------------------------------------------------

const BLOB_CTRL_TAG = 0x00;
const BLOB_DATA_TAG = 0x01;
const BLOB_DATA_HEADER_LEN = 9; // [tag=1][offset: u64 BE]
const DEFAULT_BLOB_CHUNK_SIZE = 32_768;
const MAX_BLOB_CHUNK_SIZE = 60_000;
const MAX_BLOB_CTRL_BYTES = 2_048;

export interface BlobTransferProgress {
  bytes: number;
  total: number;
  resumedFrom: number;
}

export interface BlobSendOptions {
  /** Logical transfer identifier (matched on both ends, default `"blob"`). */
  transferId?: string;
  /** Chunk size in bytes (`1..=60000`, default `32768`). */
  chunkSize?: number;
  /** Overall timeout in milliseconds (default `30_000`). */
  timeoutMs?: number;
  /** Optional progress callback. */
  onProgress?: (progress: BlobTransferProgress) => void;
}

export interface BlobReceiveOptions {
  /** Maximum accepted payload size in bytes (fail closed before allocating). */
  maxBytes: number;
  /** Optional expected transfer identifier. */
  transferId?: string;
  /** Optional already-verified prefix bytes to resume from. */
  existingPrefix?: Uint8Array;
  /** Overall timeout in milliseconds (default `30_000`). */
  timeoutMs?: number;
  /** Optional progress callback. */
  onProgress?: (progress: BlobTransferProgress) => void;
}

export interface BlobTransferReceipt {
  transferId: string;
  bytes: number;
  resumedFrom: number;
  sha256Hex: string;
}

export interface ReceivedBlob extends BlobTransferReceipt {
  data: Uint8Array;
}

async function sha256Hex(data: Uint8Array): Promise<string> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy.buffer);
  return bytesToHex(new Uint8Array(digest));
}

function encodeBlobControl(obj: Record<string, unknown>): Uint8Array {
  const json = TEXT_ENCODER.encode(JSON.stringify(obj));
  if (json.byteLength > MAX_BLOB_CTRL_BYTES) {
    throw new Error("blob transfer control message exceeds limit");
  }
  const out = new Uint8Array(1 + json.byteLength);
  out[0] = BLOB_CTRL_TAG;
  out.set(json, 1);
  return out;
}

function decodeBlobControl(payload: Uint8Array): Record<string, unknown> | null {
  if (
    payload.byteLength < 2 ||
    payload.byteLength > 1 + MAX_BLOB_CTRL_BYTES ||
    payload[0] !== BLOB_CTRL_TAG
  ) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(TEXT_DECODER.decode(payload.subarray(1)));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function encodeBlobData(offset: number, chunk: Uint8Array): Uint8Array {
  const out = new Uint8Array(BLOB_DATA_HEADER_LEN + chunk.byteLength);
  out[0] = BLOB_DATA_TAG;
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setBigUint64(1, BigInt(offset), false);
  out.set(chunk, BLOB_DATA_HEADER_LEN);
  return out;
}

function decodeBlobData(payload: Uint8Array): { offset: number; chunk: Uint8Array } | null {
  if (payload.byteLength < BLOB_DATA_HEADER_LEN || payload[0] !== BLOB_DATA_TAG) {
    return null;
  }
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const offsetBig = view.getBigUint64(1, false);
  if (offsetBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    return null;
  }
  return {
    offset: Number(offsetBig),
    chunk: payload.subarray(BLOB_DATA_HEADER_LEN),
  };
}

const BLOB_QUEUED_FRAME_WATERMARK = 64;

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function subscribeChannelQueue(
  client: LeyNetWebClient,
  peerId: string,
  scope: number,
  channelId: number,
): {
  next: (timeoutMs: number) => Promise<InboundChannelMessage>;
  tryShift: () => InboundChannelMessage | null;
  terminalError: () => Error | null;
  close: () => void;
} {
  const buffered: InboundChannelMessage[] = [];
  const waiters: Array<{
    resolve: (msg: InboundChannelMessage) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];
  let closed = false;
  let terminalErr: Error | null = null;

  const failWaiters = (err: Error) => {
    while (waiters.length > 0) {
      const w = waiters.shift()!;
      clearTimeout(w.timer);
      w.reject(err);
    }
  };

  const push = (msg: InboundChannelMessage) => {
    const waiter = waiters.shift();
    if (waiter) {
      clearTimeout(waiter.timer);
      waiter.resolve(msg);
    } else {
      buffered.push(msg);
    }
  };

  const unsub = client.onMessage(push, onChannel(peerId, scope, channelId));
  const unsubEvents = client.onEvent((event: MeshEvent) => {
    const reason = channelTeardownReason(event, peerId, scope, channelId);
    if (!reason || terminalErr) return;
    terminalErr = new Error(`blob transfer channel terminated: ${reason}`);
    failWaiters(terminalErr);
  });
  // Dispatch any messages already buffered inside WASM through the client so
  // messages for other channels are delivered to their own subscribers intact.
  client.flushInbound();

  return {
    next(timeoutMs: number): Promise<InboundChannelMessage> {
      const ready = buffered.shift();
      if (ready) {
        return Promise.resolve(ready);
      }
      if (terminalErr) {
        return Promise.reject(terminalErr);
      }
      if (closed) {
        return Promise.reject(new Error("blob transfer channel queue closed"));
      }
      return new Promise<InboundChannelMessage>((resolve, reject) => {
        const timer = setTimeout(() => {
          const idx = waiters.findIndex((w) => w.timer === timer);
          if (idx >= 0) waiters.splice(idx, 1);
          reject(new Error("blob transfer timed out"));
        }, Math.max(1, timeoutMs));
        waiters.push({ resolve, reject, timer });
      });
    },
    tryShift(): InboundChannelMessage | null {
      return buffered.shift() ?? null;
    },
    terminalError(): Error | null {
      return terminalErr;
    },
    close(): void {
      if (closed) return;
      closed = true;
      unsub();
      unsubEvents();
      failWaiters(new Error("blob transfer closed"));
    },
  };
}

/**
 * Send `data` over an open `LNC1` channel with resumable offset negotiation and
 * end-to-end SHA-256 verification.
 */
export async function sendBlob(
  client: LeyNetWebClient,
  peerId: string,
  scope: number,
  channelId: number,
  data: Uint8Array,
  options: BlobSendOptions = {},
): Promise<BlobTransferReceipt> {
  const transferId = options.transferId ?? "blob";
  const chunkSize = options.chunkSize ?? DEFAULT_BLOB_CHUNK_SIZE;
  const timeoutMs = options.timeoutMs ?? 30_000;
  if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > MAX_BLOB_CHUNK_SIZE) {
    throw new Error(`chunkSize must be 1..=${MAX_BLOB_CHUNK_SIZE}`);
  }
  const digest = await sha256Hex(data);
  const deadline = Date.now() + timeoutMs;
  const queue = subscribeChannelQueue(client, peerId, scope, channelId);

  const nextCtrl = async (): Promise<Record<string, unknown>> => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error("blob transfer timed out");
    const msg = await queue.next(remaining);
    const ctrl = decodeBlobControl(msg.payload);
    if (!ctrl) throw new Error("malformed blob transfer control reply");
    return ctrl;
  };

  try {
    // 1) Offer metadata with full SHA-256 digest.
    client.sendMessage(
      peerId,
      scope,
      channelId,
      encodeBlobControl({
        op: "offer",
        id: transferId,
        size: data.byteLength,
        sha256: digest,
        chunkSize,
      }),
      { streamId: RPC_STREAM_ID },
    );

    // 2) Wait for receiver resume offset or refusal.
    const reply = await nextCtrl();
    if (reply["op"] === "err") {
      throw new Error(`receiver refused blob transfer: ${String(reply["reason"] ?? "denied")}`);
    }
    if (reply["op"] !== "resume" || reply["id"] !== transferId) {
      throw new Error("unexpected reply to blob transfer offer");
    }
    const resumeOffset = Number(reply["offset"] ?? -1);
    if (
      !Number.isInteger(resumeOffset) ||
      resumeOffset < 0 ||
      resumeOffset > data.byteLength
    ) {
      throw new Error("receiver supplied invalid resume offset");
    }

    // 3) Stream remaining chunks from `resumeOffset`, pacing against LNC1
    // outbound queue capacity so multi-megabyte transfers never overflow.
    const checkEarlyControl = () => {
      const term = queue.terminalError();
      if (term) throw term;
      const early = queue.tryShift();
      if (!early) return;
      const ctrl = decodeBlobControl(early.payload);
      if (ctrl && ctrl["op"] === "err") {
        throw new Error(`blob transfer failed on receiver: ${String(ctrl["reason"] ?? "error")}`);
      }
      throw new Error("unexpected control message during blob upload");
    };

    let offset = resumeOffset;
    options.onProgress?.({ bytes: offset, total: data.byteLength, resumedFrom: resumeOffset });
    while (offset < data.byteLength) {
      checkEarlyControl();
      if (Date.now() >= deadline) throw new Error("blob transfer timed out");
      const end = Math.min(offset + chunkSize, data.byteLength);
      const frame = encodeBlobData(offset, data.subarray(offset, end));
      let framesQueued = 0;
      for (;;) {
        checkEarlyControl();
        const remaining = deadline - Date.now();
        if (remaining <= 0) throw new Error("blob transfer timed out");
        try {
          const { summary } = client.sendMessageWithSummary(peerId, scope, channelId, frame, {
            streamId: RPC_STREAM_ID,
          });
          framesQueued = summary.frames_queued;
          break;
        } catch (err) {
          if (isFull(err)) {
            client.pumpTick();
            await sleepMs(Math.min(PACING_STEP_MS, remaining));
            continue;
          }
          throw err;
        }
      }
      offset = end;
      options.onProgress?.({ bytes: offset, total: data.byteLength, resumedFrom: resumeOffset });
      if (framesQueued >= BLOB_QUEUED_FRAME_WATERMARK && offset < data.byteLength) {
        const remaining = deadline - Date.now();
        if (remaining > 0) {
          await sleepMs(Math.min(PACING_STEP_MS, remaining));
        }
      }
    }

    // 4) Wait for receiver's verified SHA-256 completion receipt.
    const done = await nextCtrl();
    if (done["op"] === "err") {
      throw new Error(`blob transfer failed on receiver: ${String(done["reason"] ?? "error")}`);
    }
    if (
      done["op"] !== "ok" ||
      done["id"] !== transferId ||
      done["sha256"] !== digest ||
      done["bytes"] !== data.byteLength
    ) {
      throw new Error("receiver blob transfer receipt mismatch");
    }

    return {
      transferId,
      bytes: data.byteLength,
      resumedFrom: resumeOffset,
      sha256Hex: digest,
    };
  } finally {
    queue.close();
  }
}

/**
 * Receive a verified, optionally resumable blob over an open `LNC1` channel.
 * Fails closed on `size > maxBytes`, mismatched offsets, or SHA-256 mismatch.
 */
export async function receiveBlob(
  client: LeyNetWebClient,
  peerId: string,
  scope: number,
  channelId: number,
  options: BlobReceiveOptions,
): Promise<ReceivedBlob> {
  if (!Number.isInteger(options.maxBytes) || options.maxBytes < 0) {
    throw new Error("maxBytes must be a non-negative integer");
  }
  const timeoutMs = options.timeoutMs ?? 30_000;
  const deadline = Date.now() + timeoutMs;
  const queue = subscribeChannelQueue(client, peerId, scope, channelId);

  function failRemote(id: string, reason: string): never {
    try {
      client.sendMessage(
        peerId,
        scope,
        channelId,
        encodeBlobControl({ op: "err", id, reason }),
        { streamId: RPC_STREAM_ID },
      );
    } catch {
      // Ignore send failure when closing.
    }
    throw new Error(reason);
  }

  try {
    // 1) Await offer and validate bounds BEFORE allocating output buffer.
    const offerMsg = await queue.next(Math.max(1, deadline - Date.now()));
    const offer = decodeBlobControl(offerMsg.payload);
    if (!offer || offer["op"] !== "offer") {
      throw new Error("expected blob transfer offer");
    }
    const transferId = typeof offer["id"] === "string" ? offer["id"] : "";
    const totalSize = Number(offer["size"]);
    const expectedSha = typeof offer["sha256"] === "string" ? offer["sha256"] : "";
    const chunkSize = Number(offer["chunkSize"]);

    if (options.transferId !== undefined && transferId !== options.transferId) {
      failRemote(transferId, "transfer ID mismatch");
    }
    if (!Number.isInteger(totalSize) || totalSize < 0 || totalSize > options.maxBytes) {
      failRemote(transferId, `blob size ${totalSize} exceeds maxBytes ${options.maxBytes}`);
    }
    if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
      failRemote(transferId, "invalid offer SHA-256 digest");
    }
    if (!Number.isInteger(chunkSize) || chunkSize < 1 || chunkSize > MAX_BLOB_CHUNK_SIZE) {
      failRemote(transferId, "invalid offer chunkSize");
    }

    // 2) Allocate strictly validated buffer and seed any verified prefix.
    const output = new Uint8Array(totalSize);
    let received = 0;
    if (options.existingPrefix && options.existingPrefix.byteLength > 0) {
      if (options.existingPrefix.byteLength > totalSize) {
        failRemote(transferId, "existingPrefix exceeds offered blob size");
      }
      output.set(options.existingPrefix, 0);
      received = options.existingPrefix.byteLength;
    }
    const resumedFrom = received;

    client.sendMessage(
      peerId,
      scope,
      channelId,
      encodeBlobControl({ op: "resume", id: transferId, offset: resumedFrom }),
      { streamId: RPC_STREAM_ID },
    );
    options.onProgress?.({ bytes: received, total: totalSize, resumedFrom });

    // 3) Receive chunks sequentially with exact offset validation.
    while (received < totalSize) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        failRemote(transferId, "blob transfer timed out");
      }
      const msg = await queue.next(remaining);
      const frame = decodeBlobData(msg.payload);
      if (!frame) {
        failRemote(transferId, "malformed blob data frame");
      }
      if (frame.offset !== received) {
        failRemote(transferId, `unexpected chunk offset ${frame.offset} (expected ${received})`);
      }
      if (frame.chunk.byteLength === 0 || frame.chunk.byteLength > chunkSize) {
        failRemote(transferId, "invalid blob chunk length");
      }
      if (received + frame.chunk.byteLength > totalSize) {
        failRemote(transferId, "blob chunk exceeds offered size");
      }
      output.set(frame.chunk, received);
      received += frame.chunk.byteLength;
      options.onProgress?.({ bytes: received, total: totalSize, resumedFrom });
    }

    // 4) Verify full SHA-256 digest before accepting and emitting receipt.
    const actualSha = await sha256Hex(output);
    if (actualSha !== expectedSha) {
      failRemote(transferId, "SHA-256 digest verification failed");
    }

    client.sendMessage(
      peerId,
      scope,
      channelId,
      encodeBlobControl({ op: "ok", id: transferId, bytes: totalSize, sha256: actualSha }),
      { streamId: RPC_STREAM_ID },
    );

    return {
      transferId,
      bytes: totalSize,
      resumedFrom,
      sha256Hex: actualSha,
      data: output,
    };
  } finally {
    queue.close();
  }
}

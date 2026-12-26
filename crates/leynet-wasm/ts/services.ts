/**
 * High-level application protocols over `leynet-wasm` channels:
 *
 * 1. Multiplexed streaming RPC (`RpcClient` / `RpcServer`) with the records of
 *    `crates/leynet-host/src/rpc.rs` (`REQUEST`, `CHUNK`, `END`, `FAIL`,
 *    `CANCEL`, `CREDIT` with per-call windowing).
 * 2. SHA-256 verified, resumable file transfer (`sendFile` / `receiveFile`) with
 *    the records of `crates/leynet-host/src/transfer.rs`.
 * 3. Protocols that only these clients speak: `sendBlob` / `receiveBlob`,
 *    `DatagramChannel` and `WebRTCSignaling`.
 *
 * With native applications, and more simply with other clients, use 1 and 2
 * through `client.peer(id)` (`named.ts`). It opens the named channels that the
 * native application API uses, which have scope 0 here.
 *
 * The functions of this file also run on a raw `LNC1` channel with a scope and an
 * ID. Then the other end has to be such a client as well, or native code that runs
 * its own `LNC1` session.
 */

import type { LeyNetWebClient, RtcDataChannelLike, WebRTCDataChannelCarrier } from "./client.js";
import type { InboundChannelMessage, MeshEvent } from "./protocol.js";
import {
  LeyNetWasmError,
  WasmSha256,
  bytesToHex,
  hexToBytes,
  sha256Bytes as wasmSha256Bytes,
  sha256Hex as wasmSha256Hex,
} from "./wasm.js";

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
/** The same for a named channel, which also says so as soon as messages arrive. */
const NAMED_STEP_MS = 100;
/** The longest time that a timer can wait. */
export const MAX_TIMER_MS = 0x7fff_ffff;

/**
 * @internal Like `setTimeout`, but a time that no timer can wait means never. With
 * one like that, `setTimeout` calls back at once.
 */
export function startTimer(
  callback: () => void,
  ms: number,
): ReturnType<typeof setTimeout> | undefined {
  return ms > MAX_TIMER_MS ? undefined : setTimeout(callback, ms);
}

/** @internal Show an application handler's error without stopping the other handlers. */
export function reportHandlerError(err: unknown): void {
  const report = (globalThis as { reportError?: (err: unknown) => void }).reportError;
  if (typeof report === "function") {
    report.call(globalThis, err);
  } else {
    console.error("A LeyNet handler failed:", err);
  }
}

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

/**
 * How long a message has to wait before the next attempt. The channel can be full,
 * or a named one is not ready, for example because the peer is away. Zero if this
 * error does not pass.
 */
function waitingTimeMs(err: unknown, scope: number): number {
  if (!(err instanceof LeyNetWasmError)) return 0;
  if (err.machineCode === "capacity") return scope === 0 ? NAMED_STEP_MS : PACING_STEP_MS;
  return scope === 0 && err.machineCode === "unavailable" ? NAMED_STEP_MS : 0;
}

/**
 * Take the messages of one channel. A named channel exists for one purpose, so
 * nobody else gets them, and this also takes what arrived on it before.
 */
function subscribe(
  client: LeyNetWebClient,
  peerId: string,
  scope: number,
  channelId: number,
  handler: (msg: InboundChannelMessage) => void,
): () => void {
  if (scope === 0) return client.readNamedChannel(channelId, handler);
  return client.onMessage(
    handler,
    (msg) => msg.peerId === peerId && msg.scope === scope && msg.channelId === channelId,
  );
}

/**
 * Sends messages in order and waits while the channel has no room. A full queue
 * is normal for large messages, so it delays a call instead of failing it. With
 * `keep`, only so many wait. The oldest then get lost, as updates may.
 *
 * @internal
 */
export class FrameSender {
  private readonly waiting: Array<{
    readonly frame: Uint8Array;
    readonly streamId: number;
    readonly deadlineMs: number;
    readonly sent: (number: number) => void;
    readonly failed: (err: Error) => void;
  }> = [];
  private pauseMs = PACING_STEP_MS;
  private draining = false;

  constructor(
    private readonly client: LeyNetWebClient,
    private readonly peerId: string,
    private readonly scope: number,
    private readonly channelId: number,
    private readonly keep = Number.POSITIVE_INFINITY,
  ) {}

  /**
   * Returns null when sent at once. Throws if the channel cannot carry it at all.
   * Otherwise resolves when it is sent, with {@link LeyNetWebClient.messagesSent}.
   * Rejects if it could not leave before `deadlineMs`, and then it never does.
   */
  send(
    frame: Uint8Array,
    streamId = RPC_STREAM_ID,
    deadlineMs = Number.POSITIVE_INFINITY,
  ): Promise<number> | null {
    if (this.waiting.length === 0 && this.trySend(frame, streamId)) return null;
    return new Promise<number>((sent, failed) => {
      this.waiting.push({ frame, streamId, deadlineMs, sent, failed });
      if (this.waiting.length > this.keep) this.waiting.shift()!.sent(0);
      if (!this.draining) void this.drain();
    });
  }

  /** Take back a frame that still waits. Returns false if it has left. */
  withdraw(frame: Uint8Array): boolean {
    const index = this.waiting.findIndex((entry) => entry.frame === frame);
    if (index < 0) return false;
    this.waiting.splice(index, 1)[0]!.sent(0);
    return true;
  }

  /** Send a control frame. If the channel ended, the peer heard that instead. */
  post(frame: Uint8Array): void {
    try {
      this.send(frame)?.catch(() => {});
    } catch {
      // Nobody is left to tell.
    }
  }

  /** The channel or this protocol ended, so the waiting frames never go out. */
  abandon(err: Error): void {
    for (const entry of this.waiting.splice(0)) entry.failed(err);
  }

  private trySend(frame: Uint8Array, streamId: number): boolean {
    try {
      this.client.sendMessage(this.peerId, this.scope, this.channelId, frame, { streamId });
      return true;
    } catch (err) {
      this.pauseMs = waitingTimeMs(err, this.scope);
      if (this.pauseMs > 0) return false;
      throw err;
    }
  }

  private async drain(): Promise<void> {
    this.draining = true;
    while (this.waiting.length > 0) {
      await this.client.pause(this.scope, this.channelId, this.pauseMs);
      for (let next = this.waiting.shift(); next; next = this.waiting.shift()) {
        try {
          if (Date.now() >= next.deadlineMs) throw new Error("timed out before it was sent");
          if (!this.trySend(next.frame, next.streamId)) {
            this.waiting.unshift(next);
            break;
          }
          next.sent(this.client.messagesSent(this.channelId));
        } catch (err) {
          next.failed(err instanceof Error ? err : new Error(String(err)));
        }
      }
    }
    this.draining = false;
  }
}

/** Async iterator over streaming reply chunks for a single {@link RpcClient.call}. */
export class RpcResponseStream implements AsyncIterable<Uint8Array> {
  private readonly queue: Array<{ chunk: Uint8Array | null; error?: Error }> = [];
  private readonly waiters: Array<{
    resolve: (val: Uint8Array | null) => void;
    reject: (err: Error) => void;
  }> = [];
  private consumed = 0;
  private finished = false;
  private readonly deadlineMs: number;
  private readonly timer: ReturnType<typeof setTimeout> | undefined;

  constructor(
    private readonly callId: bigint,
    timeoutMs: number,
    private readonly sendControl: (op: number, callId: bigint) => void,
    private readonly onDone: (callId: bigint) => void,
  ) {
    this.deadlineMs = Date.now() + timeoutMs;
    // Also for a reply that nobody reads. The server holds back the rest of it.
    this.timer = startTimer(() => this.abort(new Error("RPC call timed out")), timeoutMs);
  }

  private finish(): void {
    this.finished = true;
    clearTimeout(this.timer);
    this.onDone(this.callId);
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
      waiter.resolve(data);
    } else {
      this.queue.push({ chunk: data });
    }
  }

  /** @internal */
  pushEnd(): void {
    if (this.finished) return;
    this.finish();
    if (this.waiters.length === 0) this.queue.push({ chunk: null });
    for (const waiter of this.waiters.splice(0)) waiter.resolve(null);
  }

  /** @internal */
  pushFailure(err: Error): void {
    if (this.finished) return;
    this.finish();
    if (this.waiters.length === 0) this.queue.push({ chunk: null, error: err });
    for (const waiter of this.waiters.splice(0)) waiter.reject(err);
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
    if (Date.now() >= this.deadlineMs) {
      this.cancel();
      throw new Error("RPC call timed out");
    }
    const chunk = await new Promise<Uint8Array | null>((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
    if (chunk !== null) {
      this.consumed += 1;
    }
    return chunk;
  }

  /** Cancel this in-flight RPC call and send `CANCEL` to the server. */
  cancel(): void {
    if (this.finished) return;
    this.finish();
    this.tellServer();
    const err = new Error("RPC call cancelled");
    for (const waiter of this.waiters.splice(0)) waiter.reject(err);
  }

  private tellServer(): void {
    try {
      this.sendControl(RpcOpcode.CANCEL, this.callId);
    } catch {
      // Ignore send errors on closed channels.
    }
  }

  /**
   * @internal Nobody reads the rest, and the server has to hear that, or it would hold
   * it back forever. After {@link cancel} the stream just ends. After this, reading on
   * fails, so that nobody takes the part that arrived for everything.
   */
  abort(err: Error): void {
    if (this.finished) return;
    this.tellServer();
    this.pushFailure(err);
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
 * How long calls on a named channel may hear nothing before a sign of life asks
 * whether the peer still knows them. Twice as long each time.
 */
const SILENCE_MS = 2_000;
const LONGEST_SILENCE_MS = 30_000;
/** No call has this ID, and a server ignores that it is cancelled. */
const NO_CALL = 0xffff_ffff_ffff_ffffn;

/**
 * Where a client begins to count its calls. Replies to an earlier client on the same
 * channel may still be on their way, so no two may use the same numbers.
 */
function firstCallId(): bigint {
  const [high, low] = crypto.getRandomValues(new Uint32Array(2));
  return ((BigInt(high! >>> 1) << 32n) | BigInt(low!)) + 1n;
}

/**
 * Multiplexed streaming RPC client over an open `LNC1` channel on {@link LeyNetWebClient}.
 */
export class RpcClient {
  private nextCallId = firstCallId();
  private silence = SILENCE_MS;
  private silenceTimer: ReturnType<typeof setTimeout> | null = null;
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
    this.unsub = subscribe(client, peerId, scope, channelId, (msg: InboundChannelMessage) => {
      this.silence = SILENCE_MS;
      this.watchSilence();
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
    });
    this.unsubEvents = client.onEvent((event: MeshEvent) => {
      const reason = channelTeardownReason(event, this.peerId, this.scope, this.channelId);
      if (!reason) return;
      this.failActive(new Error(`RPC channel terminated: ${reason}`));
    });
  }

  /**
   * A native device can lose calls without a goodbye, for example when it starts
   * again. When it hears from a call that it does not know, it says so.
   */
  private watchSilence(): void {
    if (this.silenceTimer !== null) clearTimeout(this.silenceTimer);
    this.silenceTimer = null;
    if (this.scope !== 0 || this.active.size === 0) return;
    this.silenceTimer = setTimeout(() => {
      this.silence = Math.min(this.silence * 2, LONGEST_SILENCE_MS);
      this.sender.post(encodeRpcFrame(RpcOpcode.CANCEL, NO_CALL));
      this.watchSilence();
    }, this.silence);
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
    const frame = encodeRpcFrame(RpcOpcode.REQUEST, callId, payload);
    const deadlineMs = Date.now() + timeoutMs;
    const stream = new RpcResponseStream(
      callId,
      timeoutMs,
      (op, id) => {
        if (this.closed) return;
        // The peer never hears of a call that is over before it was sent.
        if (op === RpcOpcode.CANCEL && this.sender.withdraw(frame)) return;
        this.sender.post(encodeRpcFrame(op, id));
      },
      (id) => {
        this.active.delete(id);
        if (this.active.size === 0) this.watchSilence();
      },
    );
    if (this.active.size === 0) this.silence = SILENCE_MS;
    // The reply can arrive before `send` returns.
    this.active.set(callId, stream);
    this.watchSilence();
    try {
      const waiting = this.sender.send(frame, RPC_STREAM_ID, deadlineMs);
      waiting?.catch((err: Error) => stream.pushFailure(err));
    } catch (err) {
      stream.pushFailure(err as Error);
      throw err;
    }
    return stream;
  }

  /** End all calls that are still running, and tell the peer. */
  close(): void {
    if (this.closed) return;
    const err = new Error("RpcClient closed");
    for (const stream of [...this.active.values()]) stream.abort(err);
    this.closed = true;
    this.unsub();
    this.unsubEvents();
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
    this.credit = Math.min(this.credit + RPC_REFILL, RPC_WINDOW);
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
    this.unsub = subscribe(client, peerId, scope, channelId, (msg: InboundChannelMessage) => {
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
    });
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

  /** Stop answering. Calls that are still running fail for the client. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsub();
    this.unsubEvents();
    for (const call of [...this.active.values()]) {
      call.fail();
      // A handler that still works on it finds out as well.
      call.markCancelled();
    }
  }
}

/** @internal Why this event ends a channel, or null if it does not. */
export function channelTeardownReason(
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
    case "channel_failed":
      return event.error;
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

function sha256Hex(client: LeyNetWebClient, data: Uint8Array): string {
  return wasmSha256Hex(client.wasm, data);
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

/** @internal What a slow reader may keep waiting before the peer has to wait as well. */
export const READ_AHEAD_BYTES = 2 * 1024 * 1024;
/** The smallest message takes as much of the window as one that fills a frame. */
const FRAME_BYTES = 1_200;

/** @internal What arrives on one channel, in order. */
export interface ChannelQueue {
  next(timeoutMs: number): Promise<InboundChannelMessage>;
  tryShift(): InboundChannelMessage | null;
  terminalError(): Error | null;
  close(): void;
}

/**
 * With `readAhead`, the peer waits while more bytes than that are unread. With
 * `keep`, only so many messages wait, and the oldest get lost. What arrived can be
 * read after the end.
 *
 * @internal
 */
export function subscribeChannelQueue(
  client: LeyNetWebClient,
  peerId: string,
  scope: number,
  channelId: number,
  { readAhead = Number.POSITIVE_INFINITY, keep = Number.POSITIVE_INFINITY } = {},
): ChannelQueue {
  const buffered: InboundChannelMessage[] = [];
  const waiters: Array<{
    resolve: (msg: InboundChannelMessage) => void;
    reject: (err: Error) => void;
    timer?: ReturnType<typeof setTimeout>;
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

  let unread = 0;
  let reported = 0;
  const count = (bytes: number) => {
    unread += bytes;
    const excess = Math.max(0, unread - readAhead);
    if (excess === reported) return;
    reported = excess;
    try {
      client.setChannelUnread(peerId, scope, channelId, excess);
    } catch {
      // The channel is gone, and nothing more arrives.
    }
  };

  const cost = (msg: InboundChannelMessage) => Math.max(msg.payload.byteLength, FRAME_BYTES);
  const push = (msg: InboundChannelMessage) => {
    const waiter = waiters.shift();
    if (waiter) {
      clearTimeout(waiter.timer);
      waiter.resolve(msg);
    } else {
      buffered.push(msg);
      count(cost(msg));
      if (buffered.length > keep) take();
    }
  };
  const take = (): InboundChannelMessage | undefined => {
    const msg = buffered.shift();
    if (msg) count(-cost(msg));
    return msg;
  };

  const unsub = subscribe(client, peerId, scope, channelId, push);
  const unsubEvents = client.onEvent((event: MeshEvent) => {
    const reason = channelTeardownReason(event, peerId, scope, channelId);
    if (!reason || terminalErr) return;
    terminalErr = new Error(`transfer channel terminated: ${reason}`);
    failWaiters(terminalErr);
  });
  // Dispatch any messages already buffered inside WASM through the client so
  // messages for other channels are delivered to their own subscribers intact.
  client.flushInbound();

  return {
    next(timeoutMs: number): Promise<InboundChannelMessage> {
      const ready = take();
      if (ready) {
        return Promise.resolve(ready);
      }
      if (terminalErr) {
        return Promise.reject(terminalErr);
      }
      if (closed) {
        return Promise.reject(new Error("channel is closed"));
      }
      return new Promise<InboundChannelMessage>((resolve, reject) => {
        const waiter: (typeof waiters)[number] = { resolve, reject };
        waiters.push(waiter);
        if (timeoutMs === Number.POSITIVE_INFINITY) return;
        waiter.timer = setTimeout(() => {
          const idx = waiters.indexOf(waiter);
          if (idx >= 0) waiters.splice(idx, 1);
          reject(new Error("timed out waiting for the peer"));
        }, Math.min(Math.max(1, timeoutMs), MAX_TIMER_MS));
      });
    },
    tryShift(): InboundChannelMessage | null {
      return take() ?? null;
    },
    terminalError(): Error | null {
      return terminalErr;
    },
    close(): void {
      if (closed) return;
      closed = true;
      unsub();
      unsubEvents();
      count(-unread);
      failWaiters(new Error("transfer closed"));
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
  const digest = sha256Hex(client, data);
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
          const pauseMs = waitingTimeMs(err, scope);
          if (pauseMs === 0) throw err;
          client.pumpTick();
          await client.pause(scope, channelId, Math.min(pauseMs, remaining));
        }
      }
      offset = end;
      options.onProgress?.({ bytes: offset, total: data.byteLength, resumedFrom: resumeOffset });
      if (framesQueued >= BLOB_QUEUED_FRAME_WATERMARK && offset < data.byteLength) {
        const remaining = deadline - Date.now();
        if (remaining > 0) {
          await client.pause(scope, channelId, Math.min(PACING_STEP_MS, remaining));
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
    const actualSha = sha256Hex(client, output);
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

// ---------------------------------------------------------------------------
// Streaming file transfer (`specs/leynet-v1.md` §"File transfer records")
// ---------------------------------------------------------------------------

const LFT_MAGIC_OFFER = new Uint8Array([0x4c, 0x46, 0x54, 0x31]); // LFT1
const LFT_MAGIC_OFFSET = new Uint8Array([0x4c, 0x46, 0x4f, 0x31]); // LFO1
const LFT_MAGIC_PREFIX = new Uint8Array([0x4c, 0x46, 0x50, 0x31]); // LFP1
const LFT_MAGIC_AGREE = new Uint8Array([0x4c, 0x46, 0x41, 0x31]); // LFA1
const LFT_MAGIC_END = new Uint8Array([0x4c, 0x46, 0x45, 0x31]); // LFE1
const LFT_MAGIC_RECEIPT = new Uint8Array([0x4c, 0x46, 0x52, 0x31]); // LFR1
const LFT_CHUNK_BYTES = MAX_LNC1_MESSAGE; // 65,536 bytes exact wire chunk size

/** Byte stream source accepted by {@link sendFile} for O(1)-RAM streaming. */
export interface FileStreamSource {
  /** Exact total file size in bytes. */
  readonly size: number;
  /** Optional pre-computed 32-byte or 64-hex-char SHA-256 digest of the full file. */
  readonly sha256?: Uint8Array | string;
  /** Open a byte stream starting at `offset` (`0 <= offset <= size`). */
  openStream(offset: number): AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>;
}

export type FileSendSource = Uint8Array | FileStreamSource;

/** Time that a file may take by default: 30 s, and more for 8 KiB per second. */
function transferTimeMs(bytes: number): number {
  return 30_000 + Math.ceil((bytes * 1000) / 8192);
}

/** Time for a sender that first reads a file of up to this size, as native ones do. */
function readingTimeMs(bytes: number): number {
  return 120_000 + Math.min(Math.ceil(bytes / 16_777), 86_400_000);
}

export interface FileTransferProgress {
  readonly bytes: number;
  readonly total: number;
  readonly resumedFrom: number;
}

export interface FileSendOptions {
  /** Overall transfer timeout in milliseconds. By default a large file gets more time. */
  timeoutMs?: number;
  /** Grace period waiting for receiver close after `LFR1` (default `500` ms). */
  closeGraceMs?: number;
  /** Optional progress callback reporting sent bytes. */
  onProgress?: (progress: FileTransferProgress) => void;
}

/** Existing prefix specification for resumable {@link receiveFile} transfers. */
export type FileReceivePrefix =
  | Uint8Array
  | {
      readonly length: number;
      openStream(): AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>;
    };

export interface FileReceiveOptions {
  /** Maximum accepted file size in bytes (enforced fail-closed before allocation/writing). */
  maxBytes: number;
  /** Optional already-staged prefix to verify and resume from. */
  existingPrefix?: FileReceivePrefix;
  /** Optional streaming chunk sink; when provided, avoids buffering the file in memory. */
  onChunk?: (chunk: Uint8Array, offset: number) => void | Promise<void>;
  /** Optional WHATWG `WritableStream<Uint8Array>` sink for O(1)-RAM streaming. */
  writable?: WritableStream<Uint8Array>;
  /** Overall transfer timeout in milliseconds. By default a large file gets more time. */
  timeoutMs?: number;
  /** Optional progress callback reporting received bytes. */
  onProgress?: (progress: FileTransferProgress) => void;
}

export interface FileTransferReceipt {
  readonly bytes: number;
  readonly resumedFrom: number;
  readonly sha256: Uint8Array;
  readonly sha256Hex: string;
}

export interface ReceivedFile extends FileTransferReceipt {
  /** Present when neither `onChunk` nor `writable` is supplied; omitted in streaming mode. */
  readonly data?: Uint8Array;
}

function bytesEqualConstantTime(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function normalizeDigest32(value: Uint8Array | string): Uint8Array {
  const raw = typeof value === "string" ? hexToBytes(value) : value;
  if (raw.byteLength !== 32) {
    throw new Error("SHA-256 digest must be exactly 32 bytes");
  }
  return raw;
}

function encodeLftRecord(magic: Uint8Array, ...parts: Uint8Array[]): Uint8Array {
  let total = magic.byteLength;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  out.set(magic, 0);
  let off = magic.byteLength;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function encodeU64Be(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`invalid u64 length: ${value}`);
  }
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(value), false);
  return buf;
}

function decodeU64Be(bytes: Uint8Array): number {
  if (bytes.byteLength !== 8) {
    throw new Error("expected 8-byte u64");
  }
  const big = new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, false);
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("file size exceeds JavaScript safe integer range");
  }
  return Number(big);
}

function expectLftRecord(payload: Uint8Array, magic: Uint8Array, bodyLen: number): Uint8Array {
  if (payload.byteLength !== magic.byteLength + bodyLen) {
    throw new Error(
      `unexpected LFT record length ${payload.byteLength} (expected ${magic.byteLength + bodyLen})`,
    );
  }
  for (let i = 0; i < magic.byteLength; i++) {
    if (payload[i] !== magic[i]) {
      throw new Error("unexpected LFT record magic");
    }
  }
  return payload.subarray(magic.byteLength);
}

async function* iterateStream(
  source: AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>,
): AsyncIterableIterator<Uint8Array> {
  if (typeof (source as ReadableStream<Uint8Array>).getReader === "function") {
    const reader = (source as ReadableStream<Uint8Array>).getReader();
    let ended = false;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        ended = done;
        if (done) return;
        if (value && value.byteLength > 0) {
          yield value instanceof Uint8Array ? value : new Uint8Array(value);
        }
      }
    } finally {
      // Whoever stops early does not need the rest. This closes the file or the
      // connection behind it.
      if (!ended) reader.cancel().catch(() => {});
      reader.releaseLock();
    }
  } else {
    for await (const chunk of source as AsyncIterable<Uint8Array>) {
      if (chunk.byteLength > 0) {
        yield chunk;
      }
    }
  }
}

async function hashStreamPrefix(
  client: LeyNetWebClient,
  stream: AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>,
  exactBytes: number,
  onPiece?: (piece: Uint8Array, offset: number) => void,
): Promise<Uint8Array> {
  const hasher = new WasmSha256(client.wasm);
  let seen = 0;
  try {
    for await (const chunk of iterateStream(stream)) {
      if (seen >= exactBytes) break;
      const take = Math.min(chunk.byteLength, exactBytes - seen);
      const slice = take === chunk.byteLength ? chunk : chunk.subarray(0, take);
      hasher.update(slice);
      onPiece?.(slice, seen);
      seen += take;
      if (seen >= exactBytes) break;
    }
    if (seen !== exactBytes) {
      throw new Error(`stream ended early at ${seen} bytes (expected ${exactBytes})`);
    }
    return hasher.digest();
  } finally {
    hasher.destroy();
  }
}

async function sendPacedMessage(
  client: LeyNetWebClient,
  peerId: string,
  scope: number,
  channelId: number,
  payload: Uint8Array,
  deadline: number,
  checkAbort: () => void,
): Promise<number> {
  for (;;) {
    checkAbort();
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error("file transfer timed out");
    }
    try {
      const { summary } = client.sendMessageWithSummary(peerId, scope, channelId, payload, {
        streamId: RPC_STREAM_ID,
      });
      return summary.frames_queued;
    } catch (err) {
      const pauseMs = waitingTimeMs(err, scope);
      if (pauseMs === 0) throw err;
      client.pumpTick();
      await client.pause(scope, channelId, Math.min(pauseMs, remaining));
    }
  }
}

/**
 * Send a file to a peer that calls {@link receiveFile}.
 *
 * Accepts either an in-memory `Uint8Array` or a streaming {@link FileStreamSource}
 * (`ReadableStream` / `AsyncIterable`) for O(1)-RAM transfers of arbitrary size.
 */
export async function sendFile(
  client: LeyNetWebClient,
  peerId: string,
  scope: number,
  channelId: number,
  source: FileSendSource,
  options: FileSendOptions = {},
  /** @internal */
  records?: ChannelQueue,
): Promise<FileTransferReceipt> {
  const closeGraceMs = options.closeGraceMs ?? 500;

  const totalSize = source instanceof Uint8Array ? source.byteLength : source.size;
  if (!Number.isSafeInteger(totalSize) || totalSize < 0) {
    throw new Error("file size must be a non-negative safe integer");
  }
  const deadline = Date.now() + (options.timeoutMs ?? transferTimeMs(totalSize));

  let sha256: Uint8Array;
  if (source instanceof Uint8Array) {
    sha256 = wasmSha256Bytes(client.wasm, source);
  } else if (source.sha256 !== undefined) {
    sha256 = normalizeDigest32(source.sha256);
  } else {
    sha256 = await hashStreamPrefix(client, source.openStream(0), totalSize);
  }

  const queue = records ?? subscribeChannelQueue(client, peerId, scope, channelId);
  const checkAbort = () => {
    const term = queue.terminalError();
    if (term) throw term;
  };

  try {
    // 1) Offer: LFT1 || bytes (u64 BE) || sha256 (32 B).
    await sendPacedMessage(
      client,
      peerId,
      scope,
      channelId,
      encodeLftRecord(LFT_MAGIC_OFFER, encodeU64Be(totalSize), sha256),
      deadline,
      checkAbort,
    );

    // 2) Receiver offset: LFO1 || resumedFrom (u64 BE).
    const offMsg = await queue.next(Math.max(1, deadline - Date.now()));
    const resumedFrom = decodeU64Be(expectLftRecord(offMsg.payload, LFT_MAGIC_OFFSET, 8));
    if (resumedFrom > totalSize) {
      throw new Error(`receiver requested resume offset ${resumedFrom} beyond size ${totalSize}`);
    }

    // 3) Prefix digest: LFP1 || sha256(0..resumedFrom).
    const prefixSha =
      source instanceof Uint8Array
        ? wasmSha256Bytes(client.wasm, source.subarray(0, resumedFrom))
        : resumedFrom === 0
          ? wasmSha256Bytes(client.wasm, new Uint8Array(0))
          : await hashStreamPrefix(client, source.openStream(0), resumedFrom);
    await sendPacedMessage(
      client,
      peerId,
      scope,
      channelId,
      encodeLftRecord(LFT_MAGIC_PREFIX, prefixSha),
      deadline,
      checkAbort,
    );

    // 4) Receiver agreement: LFA1.
    const agreeMsg = await queue.next(Math.max(1, deadline - Date.now()));
    expectLftRecord(agreeMsg.payload, LFT_MAGIC_AGREE, 0);

    // 5) Stream remaining bytes in exact min(65,536, remaining) raw messages.
    let offset = resumedFrom;
    options.onProgress?.({ bytes: offset, total: totalSize, resumedFrom });

    if (source instanceof Uint8Array) {
      while (offset < totalSize) {
        const end = Math.min(offset + LFT_CHUNK_BYTES, totalSize);
        const queued = await sendPacedMessage(
          client,
          peerId,
          scope,
          channelId,
          source.subarray(offset, end),
          deadline,
          checkAbort,
        );
        offset = end;
        options.onProgress?.({ bytes: offset, total: totalSize, resumedFrom });
        if (queued >= BLOB_QUEUED_FRAME_WATERMARK && offset < totalSize) {
          const remaining = deadline - Date.now();
          if (remaining > 0) {
            await client.pause(scope, channelId, Math.min(PACING_STEP_MS, remaining));
          }
        }
      }
    } else if (offset < totalSize) {
      let remainingToSend = totalSize - offset;
      const chunkBuf = new Uint8Array(Math.min(LFT_CHUNK_BYTES, remainingToSend));
      let filled = 0;

      for await (const piece of iterateStream(source.openStream(resumedFrom))) {
        let pos = 0;
        while (pos < piece.byteLength && remainingToSend > 0) {
          const targetLen = Math.min(LFT_CHUNK_BYTES, remainingToSend);
          const need = targetLen - filled;
          const take = Math.min(need, piece.byteLength - pos);
          chunkBuf.set(piece.subarray(pos, pos + take), filled);
          filled += take;
          pos += take;

          if (filled === targetLen) {
            const frame = targetLen === chunkBuf.byteLength ? chunkBuf : chunkBuf.subarray(0, targetLen);
            const queued = await sendPacedMessage(
              client,
              peerId,
              scope,
              channelId,
              frame,
              deadline,
              checkAbort,
            );
            offset += targetLen;
            remainingToSend -= targetLen;
            filled = 0;
            options.onProgress?.({ bytes: offset, total: totalSize, resumedFrom });
            if (queued >= BLOB_QUEUED_FRAME_WATERMARK && remainingToSend > 0) {
              const remMs = deadline - Date.now();
              if (remMs > 0) {
                await client.pause(scope, channelId, Math.min(PACING_STEP_MS, remMs));
              }
            }
          }
        }
        if (remainingToSend === 0) break;
      }
      if (remainingToSend !== 0 || filled !== 0) {
        throw new Error(`file stream ended early at ${offset} bytes (expected ${totalSize})`);
      }
    }

    // 6) End digest: LFE1 || sha256.
    await sendPacedMessage(
      client,
      peerId,
      scope,
      channelId,
      encodeLftRecord(LFT_MAGIC_END, sha256),
      deadline,
      checkAbort,
    );

    // 7) Verified receipt: LFR1 || sha256.
    const receiptMsg = await queue.next(Math.max(1, deadline - Date.now()));
    const receiptSha = expectLftRecord(receiptMsg.payload, LFT_MAGIC_RECEIPT, 32);
    if (!bytesEqualConstantTime(receiptSha, sha256)) {
      throw new Error("receiver LFR1 SHA-256 receipt mismatch");
    }

    // Hold briefly so our ACK for LFR1 flushes cleanly before callers close the channel.
    if (closeGraceMs > 0 && !queue.terminalError()) {
      client.pumpTick();
      await Promise.race([
        queue.next(closeGraceMs).catch(() => null),
        sleepMs(closeGraceMs),
      ]);
    }

    return {
      bytes: totalSize,
      resumedFrom,
      sha256: sha256.slice(),
      sha256Hex: bytesToHex(sha256),
    };
  } finally {
    queue.close();
  }
}

/**
 * Receive a file from {@link sendFile}.
 *
 * Supply `onChunk` or `writable` for O(1)-RAM streaming without buffering the
 * file in memory; omit both to receive the verified bytes in `result.data`.
 */
export async function receiveFile(
  client: LeyNetWebClient,
  peerId: string,
  scope: number,
  channelId: number,
  options: FileReceiveOptions,
  /** @internal */
  records?: ChannelQueue,
): Promise<ReceivedFile> {
  if (!Number.isSafeInteger(options.maxBytes) || options.maxBytes < 0) {
    throw new Error("maxBytes must be a non-negative safe integer");
  }
  if (options.onChunk && options.writable) {
    throw new Error("specify at most one of onChunk or writable");
  }
  let deadline = Date.now() + (options.timeoutMs ?? readingTimeMs(options.maxBytes));
  const queue =
    records ??
    subscribeChannelQueue(client, peerId, scope, channelId, { readAhead: READ_AHEAD_BYTES });
  const fullHasher = new WasmSha256(client.wasm);
  let writer: WritableStreamDefaultWriter<Uint8Array> | null = null;
  let writerClosed = false;

  const checkAbort = () => {
    const term = queue.terminalError();
    if (term) throw term;
  };

  try {
    // 1) Await offer and validate total size BEFORE allocating or opening sinks.
    const offerMsg = await queue.next(Math.max(1, deadline - Date.now()));
    const offerBody = expectLftRecord(offerMsg.payload, LFT_MAGIC_OFFER, 40);
    const totalSize = decodeU64Be(offerBody.subarray(0, 8));
    const expectedSha = offerBody.subarray(8, 40).slice();
    if (totalSize > options.maxBytes) {
      throw new Error(`file size ${totalSize} exceeds maxBytes ${options.maxBytes}`);
    }
    if (options.timeoutMs === undefined) {
      deadline = Date.now() + transferTimeMs(totalSize);
    }

    // 2) Say how much is here already: LFO1 || resumedFrom (u64 BE). Reading that
    // can take minutes, and the sender does not wait so long for this answer.
    const { existingPrefix } = options;
    const kept = existingPrefix instanceof Uint8Array ? existingPrefix.byteLength : existingPrefix?.length;
    const resumedFrom = kept ?? 0;
    if (!Number.isSafeInteger(resumedFrom) || resumedFrom < 0) {
      throw new Error("existingPrefix length must be a non-negative safe integer");
    }
    if (resumedFrom > totalSize) {
      throw new Error("existingPrefix exceeds offered file size");
    }
    const streamingSink = Boolean(options.onChunk || options.writable);
    const output = streamingSink ? null : new Uint8Array(totalSize);
    await sendPacedMessage(
      client,
      peerId,
      scope,
      channelId,
      encodeLftRecord(LFT_MAGIC_OFFSET, encodeU64Be(resumedFrom)),
      deadline,
      checkAbort,
    );

    let localPrefixSha: Uint8Array;
    if (existingPrefix && !(existingPrefix instanceof Uint8Array) && resumedFrom > 0) {
      const stream = existingPrefix.openStream();
      localPrefixSha = await hashStreamPrefix(client, stream, resumedFrom, (piece, offset) => {
        fullHasher.update(piece);
        output?.set(piece, offset);
      });
    } else {
      const prefix = existingPrefix instanceof Uint8Array ? existingPrefix : new Uint8Array(0);
      localPrefixSha = wasmSha256Bytes(client.wasm, prefix);
      fullHasher.update(prefix);
      output?.set(prefix, 0);
    }

    // 3) Verify sender's prefix digest (LFP1) before agreeing (LFA1).
    const prefixMsg = await queue.next(Math.max(1, deadline - Date.now()));
    const senderPrefixSha = expectLftRecord(prefixMsg.payload, LFT_MAGIC_PREFIX, 32);
    if (!bytesEqualConstantTime(senderPrefixSha, localPrefixSha)) {
      throw new Error("LFP1 prefix SHA-256 mismatch");
    }

    await sendPacedMessage(client, peerId, scope, channelId, LFT_MAGIC_AGREE, deadline, checkAbort);

    if (options.writable) {
      writer = options.writable.getWriter();
    }

    // 4) Receive exact min(65,536, remaining) raw chunks.
    let received = resumedFrom;
    options.onProgress?.({ bytes: received, total: totalSize, resumedFrom });

    while (received < totalSize) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error("file transfer timed out");
      }
      const msg = await queue.next(remaining);
      const expectedLen = Math.min(LFT_CHUNK_BYTES, totalSize - received);
      if (msg.payload.byteLength !== expectedLen) {
        throw new Error(
          `invalid LFT chunk length ${msg.payload.byteLength} (expected ${expectedLen})`,
        );
      }
      fullHasher.update(msg.payload);
      if (writer) {
        await writer.write(msg.payload);
      } else if (options.onChunk) {
        await options.onChunk(msg.payload, received);
      } else if (output) {
        output.set(msg.payload, received);
      }
      received += expectedLen;
      options.onProgress?.({ bytes: received, total: totalSize, resumedFrom });
    }

    // 5) Verify LFE1 + computed full SHA-256 BEFORE closing sink & emitting LFR1.
    const endMsg = await queue.next(Math.max(1, deadline - Date.now()));
    const endSha = expectLftRecord(endMsg.payload, LFT_MAGIC_END, 32);
    const actualSha = fullHasher.digest();
    if (
      !bytesEqualConstantTime(endSha, expectedSha) ||
      !bytesEqualConstantTime(actualSha, expectedSha)
    ) {
      throw new Error("LFT1 SHA-256 verification failed");
    }

    if (writer) {
      await writer.close();
      writerClosed = true;
    }

    // 6) Publish verified LFR1 receipt.
    await sendPacedMessage(
      client,
      peerId,
      scope,
      channelId,
      encodeLftRecord(LFT_MAGIC_RECEIPT, actualSha),
      deadline,
      checkAbort,
    );

    const receipt: ReceivedFile = {
      bytes: totalSize,
      resumedFrom,
      sha256: actualSha,
      sha256Hex: bytesToHex(actualSha),
      ...(output ? { data: output } : {}),
    };
    return receipt;
  } catch (err) {
    if (writer && !writerClosed) {
      await writer.abort(err).catch(() => {});
    }
    throw err;
  } finally {
    fullHasher.destroy();
    if (writer) {
      try {
        writer.releaseLock();
      } catch {
        // Ignore lock release errors after abort/close.
      }
    }
    queue.close();
  }
}

// ---------------------------------------------------------------------------
// Datagram records (`specs/leynet-v1.md` §"Datagrams"), here on a reliable channel
// ---------------------------------------------------------------------------

const LND1_MAGIC = new Uint8Array([0x4c, 0x4e, 0x44, 0x31]); // LND1
export const LND1_HEADER_LEN = 20;
export const LND1_MAX_PAYLOAD = 1_200;

export interface DecodedDatagram {
  readonly seq: bigint;
  readonly expiresAtMs: bigint;
  readonly payload: Uint8Array;
}

/** Encode one `LND1` datagram record (`specs/leynet-v1.md`). */
export function encodeDatagram(
  seq: bigint,
  payload: Uint8Array,
  expiresAtMs: bigint | number = 0n,
): Uint8Array {
  if (seq <= 0n || seq > 0xffff_ffff_ffff_ffffn) {
    throw new Error("LND1 sequence must be a positive u64");
  }
  const expiry = typeof expiresAtMs === "bigint" ? expiresAtMs : BigInt(Math.trunc(expiresAtMs));
  if (expiry < 0n || expiry > 0xffff_ffff_ffff_ffffn) {
    throw new Error("LND1 expiresAtMs must be a valid u64");
  }
  if (payload.byteLength > LND1_MAX_PAYLOAD) {
    throw new Error(
      `LND1 datagram payload (${payload.byteLength} bytes) exceeds maximum (${LND1_MAX_PAYLOAD})`,
    );
  }
  const out = new Uint8Array(LND1_HEADER_LEN + payload.byteLength);
  out.set(LND1_MAGIC, 0);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setBigUint64(4, seq, false);
  view.setBigUint64(12, expiry, false);
  out.set(payload, LND1_HEADER_LEN);
  return out;
}

/** Decode and strictly validate one `LND1` datagram record. */
export function decodeDatagram(bytes: Uint8Array): DecodedDatagram {
  if (bytes.byteLength < LND1_HEADER_LEN || bytes.byteLength > LND1_HEADER_LEN + LND1_MAX_PAYLOAD) {
    throw new Error(`LND1 datagram length ${bytes.byteLength} out of bounds`);
  }
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== LND1_MAGIC[i]) {
      throw new Error("invalid LND1 datagram magic");
    }
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const seq = view.getBigUint64(4, false);
  if (seq === 0n) {
    throw new Error("LND1 datagram has zero sequence");
  }
  const expiresAtMs = view.getBigUint64(12, false);
  return {
    seq,
    expiresAtMs,
    payload: bytes.subarray(LND1_HEADER_LEN),
  };
}

export type DatagramMode = "datagram" | "sequenced" | "latest";

export interface DatagramChannelOptions {
  /** Delivery semantics matching Purposes 4 (`datagram`), 5 (`sequenced`), 6 (`latest`). */
  mode?: DatagramMode;
  /** Default lifetime in milliseconds (`0` disables expiry). */
  defaultTtlMs?: number;
  /** Maximum unread datagrams queued before dropping oldest (ignored in `latest` mode). */
  maxQueue?: number;
  /** Clock provider (defaults to `Date.now`). */
  nowMs?: () => number;
}

/**
 * `LND1` datagram / sequenced / latest-only session layered over a LeyNet channel.
 * Enforces `<= 1,200` byte payloads, UTC expiration discard, monotonic sequence
 * filtering (`sequenced`/`latest`), and latest-only coalescing (`latest`). The
 * channel below is reliable, so a lost packet still delays those behind it.
 */
export class DatagramChannel {
  private readonly mode: DatagramMode;
  private readonly defaultTtlMs: number;
  private readonly maxQueue: number;
  private readonly nowMs: () => number;
  private nextSeq = 1n;
  private highestSeq = 0n;
  private readonly queue: DecodedDatagram[] = [];
  private readonly listeners = new Set<(dgram: DecodedDatagram) => void>();
  private readonly waiters: Array<{
    resolve: (d: DecodedDatagram) => void;
    reject: (e: Error) => void;
    timer: ReturnType<typeof setTimeout> | undefined;
  }> = [];
  private readonly unsubMsg: () => void;
  private readonly unsubEvents: () => void;
  private closed = false;
  private terminalErr: Error | null = null;

  constructor(
    private readonly client: LeyNetWebClient,
    readonly peerId: string,
    readonly scope: number,
    readonly channelId: number,
    options: DatagramChannelOptions = {},
  ) {
    this.mode = options.mode ?? "datagram";
    this.defaultTtlMs = options.defaultTtlMs ?? 0;
    this.maxQueue = Math.max(1, options.maxQueue ?? 64);
    this.nowMs = options.nowMs ?? (() => Date.now());

    this.unsubMsg = subscribe(client, peerId, scope, channelId, (msg) => {
      let decoded: DecodedDatagram;
      try {
        decoded = decodeDatagram(msg.payload);
      } catch {
        return;
      }
      const now = BigInt(Math.trunc(this.nowMs()));
      if (decoded.expiresAtMs > 0n && now > decoded.expiresAtMs) {
        return;
      }
      if (this.mode !== "datagram") {
        if (decoded.seq <= this.highestSeq) {
          return;
        }
        this.highestSeq = decoded.seq;
      }
      for (const listener of this.listeners) {
        try {
          listener(decoded);
        } catch (err) {
          reportHandlerError(err);
        }
      }
      const waiter = this.waiters.shift();
      if (waiter) {
        clearTimeout(waiter.timer);
        waiter.resolve(decoded);
        return;
      }
      if (this.mode === "latest") {
        this.queue.length = 0;
        this.queue.push(decoded);
      } else {
        this.queue.push(decoded);
        while (this.queue.length > this.maxQueue) {
          this.queue.shift();
        }
      }
    });

    this.unsubEvents = client.onEvent((event) => {
      const reason = channelTeardownReason(event, this.peerId, this.scope, this.channelId);
      if (!reason || this.terminalErr) return;
      this.terminalErr = new Error(`datagram channel terminated: ${reason}`);
      this.failWaiters(this.terminalErr);
    });
  }

  /** Send one `LND1` datagram (`<= 1,200` bytes) and return its assigned sequence number. */
  send(payload: Uint8Array | string, ttlMs = this.defaultTtlMs): bigint {
    if (this.closed) {
      throw new Error("DatagramChannel is closed");
    }
    if (!Number.isFinite(ttlMs) || ttlMs < 0) {
      throw new Error("LND1 ttlMs must be a finite non-negative number");
    }
    const bytes = typeof payload === "string" ? TEXT_ENCODER.encode(payload) : payload;
    const seq = this.nextSeq++;
    const expiresAtMs = ttlMs > 0 ? BigInt(Math.trunc(this.nowMs() + ttlMs)) : 0n;
    const frame = encodeDatagram(seq, bytes, expiresAtMs);
    this.client.sendMessage(this.peerId, this.scope, this.channelId, frame, {
      streamId: RPC_STREAM_ID,
    });
    return seq;
  }

  onDatagram(listener: (dgram: DecodedDatagram) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** Receive the next non-expired datagram (or the newest one in `latest` mode). */
  next(timeoutMs = 15_000): Promise<DecodedDatagram> {
    const now = BigInt(Math.trunc(this.nowMs()));
    while (this.queue.length > 0) {
      const next = this.queue.shift()!;
      if (next.expiresAtMs === 0n || now <= next.expiresAtMs) {
        return Promise.resolve(next);
      }
    }
    if (this.terminalErr) {
      return Promise.reject(this.terminalErr);
    }
    if (this.closed) {
      return Promise.reject(new Error("DatagramChannel is closed"));
    }
    return new Promise<DecodedDatagram>((resolve, reject) => {
      const timer = startTimer(() => {
        const idx = this.waiters.findIndex((w) => w.timer === timer);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new Error("timed out waiting for LND1 datagram"));
      }, Math.max(1, timeoutMs));
      this.waiters.push({ resolve, reject, timer });
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsubMsg();
    this.unsubEvents();
    this.queue.length = 0;
    this.listeners.clear();
    this.failWaiters(new Error("DatagramChannel closed"));
  }

  private failWaiters(err: Error): void {
    while (this.waiters.length > 0) {
      const w = this.waiters.shift()!;
      clearTimeout(w.timer);
      w.reject(err);
    }
  }
}

// ---------------------------------------------------------------------------
// Authenticated glare-safe WebRTC SDP/ICE signaling over LNC1
// ---------------------------------------------------------------------------

/** Structural subset of standard `RTCSessionDescriptionInit`. */
export interface RtcSessionDescriptionLike {
  /** The standard `RTCSdpType`. A browser's `RTCPeerConnection` does not take any other string. */
  readonly type: "offer" | "answer" | "pranswer" | "rollback";
  readonly sdp?: string;
}

/** Structural subset of standard `RTCIceCandidateInit`. */
export interface RtcIceCandidateLike {
  readonly candidate?: string;
  readonly sdpMid?: string | null;
  readonly sdpMLineIndex?: number | null;
}

/** Minimal structural subset of `RTCPeerConnection` (browser, Node, or mock). */
export interface RtcPeerConnectionLike {
  readonly signalingState?: string;
  createDataChannel(
    label: string,
    init?: { ordered?: boolean; maxRetransmits?: number },
  ): RtcDataChannelLike;
  createOffer(): Promise<RtcSessionDescriptionLike>;
  createAnswer(): Promise<RtcSessionDescriptionLike>;
  setLocalDescription(desc?: RtcSessionDescriptionLike): Promise<void>;
  setRemoteDescription(desc: RtcSessionDescriptionLike): Promise<void>;
  addIceCandidate(candidate: RtcIceCandidateLike | null): Promise<void>;
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener(type: string, listener: (event: unknown) => void): void;
  close(): void;
}

export interface WebRTCSignalingOptions {
  /** Peer connection to negotiate over the authenticated `LNC1` channel. */
  peerConnection: RtcPeerConnectionLike;
  /** Carrier to automatically attach the negotiated `"leynet"` `RTCDataChannel` to. */
  carrier: WebRTCDataChannelCarrier;
  /**
   * DataChannel label (default `"leynet"`), the same on both sides. Channels with
   * another label on this connection stay yours.
   */
  channelLabel?: string;
  /** Whether to create an unordered, zero-retransmit channel matching UDP (default `false`). */
  ordered?: boolean;
}

const MAX_SIGNALING_JSON_BYTES = 32_768;

/**
 * Authenticated WebRTC SDP/ICE signaling over an open `LNC1` channel.
 *
 * Uses LeyNet's deterministic peer-ID ordering (`polite = client.id > peerId`)
 * to resolve offer glare without external signaling servers, then automatically
 * attaches the resulting `RTCDataChannel` to {@link WebRTCDataChannelCarrier}
 * so encrypted `LNM1` traffic upgrades off `/v1/meet` to direct P2P WebRTC.
 *
 * The side that is not {@link polite} opens the channel and makes the offer. On
 * the other side, create this before the offer can arrive.
 */
export class WebRTCSignaling {
  readonly polite: boolean;
  private readonly pc: RtcPeerConnectionLike;
  private readonly carrier: WebRTCDataChannelCarrier;
  private readonly label: string;
  private readonly ordered: boolean;
  private readonly sender: FrameSender;
  private readonly unsubMsg: () => void;
  private readonly unsubEvents: () => void;
  private makingOffer = false;
  private ignoreOffer = false;
  private hasRemoteDescription = false;
  private readonly pendingIce: RtcIceCandidateLike[] = [];
  private signalChain: Promise<void> = Promise.resolve();
  private readyChannel: RtcDataChannelLike | null = null;
  private readyResolve: ((ch: RtcDataChannelLike) => void) | null = null;
  private readyReject: ((err: Error) => void) | null = null;
  private readonly readyPromise: Promise<RtcDataChannelLike>;
  private closed = false;

  private readonly onIceCandidateBound: (ev: unknown) => void;
  private readonly onDataChannelBound: (ev: unknown) => void;

  constructor(
    client: LeyNetWebClient,
    readonly peerId: string,
    readonly scope: number,
    readonly channelId: number,
    options: WebRTCSignalingOptions,
  ) {
    this.polite = client.id > peerId;
    this.pc = options.peerConnection;
    this.carrier = options.carrier;
    this.label = options.channelLabel ?? "leynet";
    this.ordered = options.ordered ?? false;
    this.sender = new FrameSender(client, peerId, scope, channelId);

    this.readyPromise = new Promise<RtcDataChannelLike>((resolve, reject) => {
      this.readyResolve = resolve;
      this.readyReject = reject;
    });
    // Prevent Node unhandledRejection crashes if closed before waitReady() is awaited.
    this.readyPromise.catch(() => {});

    this.onIceCandidateBound = (ev: unknown) => {
      if (this.closed) return;
      const cand = (ev as { candidate?: RtcIceCandidateLike | { toJSON?: () => RtcIceCandidateLike } | null })
        ?.candidate;
      if (!cand) return;
      const serialized =
        typeof (cand as { toJSON?: () => RtcIceCandidateLike }).toJSON === "function"
          ? (cand as { toJSON: () => RtcIceCandidateLike }).toJSON()
          : (cand as RtcIceCandidateLike);
      this.sendSignal({ type: "ice", candidate: serialized });
    };

    this.onDataChannelBound = (ev: unknown) => {
      const ch = (ev as { channel?: RtcDataChannelLike })?.channel;
      // The application can have channels of its own on this connection.
      if (ch && (ch.label ?? this.label) === this.label) this.bindDataChannel(ch);
    };

    this.pc.addEventListener("icecandidate", this.onIceCandidateBound);
    this.pc.addEventListener("datachannel", this.onDataChannelBound);

    this.unsubMsg = subscribe(client, peerId, scope, channelId, (msg) => {
      if (this.closed || msg.payload.byteLength > MAX_SIGNALING_JSON_BYTES) return;
      let signal: Record<string, unknown>;
      try {
        const parsed: unknown = JSON.parse(TEXT_DECODER.decode(msg.payload));
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return;
        signal = parsed as Record<string, unknown>;
      } catch {
        return;
      }
      // Serialize SDP/ICE transitions so ICE candidates arriving in the same
      // batch never race ahead of `setRemoteDescription`.
      this.signalChain = this.signalChain.then(() => this.handleSignal(signal));
    });

    this.unsubEvents = client.onEvent((event) => {
      const reason = channelTeardownReason(event, this.peerId, this.scope, this.channelId);
      if (reason && !this.readyChannel) {
        this.failReady(new Error(`WebRTC signaling channel terminated: ${reason}`));
      }
    });
  }

  /** Initiate SDP negotiation (called by the impolite/offerer peer, or both for glare-safe setup). */
  async start(): Promise<void> {
    if (this.closed) {
      throw new Error("WebRTCSignaling is closed");
    }
    if (!this.polite) {
      const ch = this.pc.createDataChannel(this.label, {
        ordered: this.ordered,
        ...(this.ordered ? {} : { maxRetransmits: 0 }),
      });
      this.bindDataChannel(ch);
      this.makingOffer = true;
      try {
        const offer = await this.pc.createOffer();
        await this.pc.setLocalDescription(offer);
        this.sendSignal({ type: "sdp", description: offer });
      } finally {
        this.makingOffer = false;
      }
    }
  }

  /** Wait until the direct `RTCDataChannel` is open and attached to {@link WebRTCDataChannelCarrier}. */
  waitReady(timeoutMs = 15_000): Promise<RtcDataChannelLike> {
    if (this.readyChannel) return Promise.resolve(this.readyChannel);
    return new Promise<RtcDataChannelLike>((resolve, reject) => {
      const timer = startTimer(() => {
        reject(new Error("timed out waiting for direct WebRTC data channel"));
      }, Math.max(1, timeoutMs));
      this.readyPromise.then(
        (ch) => {
          clearTimeout(timer);
          resolve(ch);
        },
        (err) => {
          clearTimeout(timer);
          reject(err);
        },
      );
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsubMsg();
    this.unsubEvents();
    this.pc.removeEventListener("icecandidate", this.onIceCandidateBound);
    this.pc.removeEventListener("datachannel", this.onDataChannelBound);
    this.sender.abandon(new Error("WebRTCSignaling closed"));
    if (!this.readyChannel) {
      this.failReady(new Error("WebRTCSignaling closed"));
    }
  }

  private bindDataChannel(ch: RtcDataChannelLike): void {
    const attach = () => {
      if (this.closed || this.readyChannel) return;
      this.readyChannel = ch;
      this.carrier.attachPeer(this.peerId, ch);
      if (this.readyResolve) {
        const resolve = this.readyResolve;
        this.readyResolve = null;
        this.readyReject = null;
        resolve(ch);
      }
    };
    if (ch.readyState === "open") {
      attach();
    } else {
      const onOpen = () => {
        ch.removeEventListener("open", onOpen);
        attach();
      };
      ch.addEventListener("open", onOpen);
    }
  }

  private sendSignal(obj: Record<string, unknown>): void {
    const encoded = TEXT_ENCODER.encode(JSON.stringify(obj));
    if (encoded.byteLength > MAX_SIGNALING_JSON_BYTES) return;
    this.sender.post(encoded);
  }

  private async handleSignal(signal: Record<string, unknown>): Promise<void> {
    if (this.closed) return;
    try {
      if (signal["type"] === "sdp") {
        const desc = signal["description"] as RtcSessionDescriptionLike | null | undefined;
        // The other side sends only these two.
        if (desc?.type !== "offer" && desc?.type !== "answer") return;
        const offerCollision =
          desc.type === "offer" &&
          (this.makingOffer ||
            (this.pc.signalingState !== undefined && this.pc.signalingState !== "stable"));
        this.ignoreOffer = !this.polite && offerCollision;
        if (this.ignoreOffer) return;

        await this.pc.setRemoteDescription(desc);
        this.hasRemoteDescription = true;
        if (desc.type === "offer") {
          const answer = await this.pc.createAnswer();
          await this.pc.setLocalDescription(answer);
          this.sendSignal({ type: "sdp", description: answer });
        }
        while (this.pendingIce.length > 0 && !this.closed) {
          const queued = this.pendingIce.shift()!;
          try {
            await this.pc.addIceCandidate(queued);
          } catch {
            if (!this.ignoreOffer) throw new Error("failed to add remote ICE candidate");
          }
        }
      } else if (signal["type"] === "ice") {
        const cand = signal["candidate"] as RtcIceCandidateLike | undefined;
        if (!cand) return;
        if (!this.hasRemoteDescription) {
          if (this.pendingIce.length < 64) {
            this.pendingIce.push(cand);
          }
          return;
        }
        try {
          await this.pc.addIceCandidate(cand);
        } catch {
          if (!this.ignoreOffer) throw new Error("failed to add remote ICE candidate");
        }
      }
    } catch (err) {
      if (!this.readyChannel) {
        this.failReady(err instanceof Error ? err : new Error(String(err)));
      }
    }
  }

  private failReady(err: Error): void {
    if (this.readyReject) {
      const reject = this.readyReject;
      this.readyResolve = null;
      this.readyReject = null;
      reject(err);
    }
  }
}

/**
 * Named channels, the way in which native LeyNet applications talk: messages,
 * files, services and updates under a name that both sides choose.
 *
 * | Here | Native (`leynet_host::LeyNet`) |
 * |---|---|
 * | `peer.channel(name)` | `peer.channel(name).open()`, or `network.listen(name)` |
 * | `peer.channel(name, { kind: "latest" })` | `peer.channel(name).unreliable().latest_only()` |
 * | `peer.channel(name, { kind: "stream", stream })` | `peer.open_stream(name, stream)` |
 * | `peer.sendFile(name, …)` / `peer.receiveFile(name, …)` | `receive_file` / `send_file` |
 * | `peer.serviceClient(name)` / `peer.serve(name, …)` | `serve` / `service_client` |
 *
 * The wire format is in `specs/leynet-v1.md`, "Named application channels".
 */

import type { LeyNetWebClient } from "./client.js";
import type { InboundChannelMessage, NamedChannelKind } from "./protocol.js";
import {
  ChannelQueue,
  FileReceiveOptions,
  FileSendOptions,
  FileSendSource,
  FileTransferReceipt,
  FrameSender,
  MAX_TIMER_MS,
  READ_AHEAD_BYTES,
  ReceivedFile,
  RpcClient,
  RpcRequestHandler,
  RpcResponseStream,
  RpcServer,
  channelTeardownReason,
  receiveFile,
  sendFile,
  subscribeChannelQueue,
} from "./services.js";
import { LeyNetWasmError } from "./wasm.js";

const TEXT_ENCODER = new TextEncoder();

/** The scope of every named channel. */
const NAMED = 0;
/** How long to look for the peer's end of a name. */
const OPEN_TIMEOUT_MS = 30_000;
/** How long to wait for the end of a file transfer that has succeeded. */
const FAREWELL_MS = 2_000;
/** Updates that wait for a slow reader, and for a peer that is away. */
const UNREAD_UPDATES = 64;
const UNSENT_UPDATES = 16;

/** Options for {@link Peer.channel}. */
export interface NamedChannelOptions {
  /**
   * How messages are delivered (default `"messages"`). The peer has to choose the
   * same.
   *
   * - `"messages"`: every message arrives, once and in order.
   * - `"service"`: the same, for requests and replies (`peer.service(name)`).
   * - `"stream"`: the same, for one of several streams that do not hold each other up.
   * - `"datagram"`: updates of up to 1,200 bytes that can get lost or change places.
   * - `"sequenced"`: an update never arrives after a newer one.
   * - `"latest"`: only the newest update waits, on both sides.
   */
  kind?: Exclude<NamedChannelKind, "file" | "rpc">;
  /** Number of the stream, with kind `"stream"`. */
  stream?: number;
  /** Lifetime of the updates that this side sends, up to one day. Needs clocks that agree. */
  ttlMs?: number;
  /** Wait as long as it takes until the peer opens the name, without looking for it. */
  passive?: boolean;
  /** Time to open the channel (default 30 s, or no limit with `passive`). */
  timeoutMs?: number;
}

function isUnreliable(kind: NamedChannelKind): boolean {
  return kind === "datagram" || kind === "sequenced" || kind === "latest";
}

function unavailable(reason: string): LeyNetWasmError {
  return new LeyNetWasmError(-8, `unavailable: ${reason}`);
}

/** What this resolves to, or undefined if that takes longer than `ms`. */
async function atMost<T>(ms: number, work: Promise<T>): Promise<T | undefined> {
  if (ms > MAX_TIMER_MS) return work;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<undefined>((resolve) => {
    timer = setTimeout(resolve, ms);
  });
  try {
    return await Promise.race([work, limit]);
  } finally {
    clearTimeout(timer);
  }
}

/** Resolves when a new channel is ready. Closes it if that takes too long. */
async function whenReady(
  client: LeyNetWebClient,
  peerId: string,
  channelId: number,
  timeoutMs: number,
): Promise<void> {
  const ready = new Promise<true>((resolve, reject) => {
    const stop = client.onEvent((event) => {
      if (event.peer_id !== peerId || event.scope !== NAMED || event.channel_id !== channelId) {
        return;
      }
      const reason = channelTeardownReason(event, peerId, NAMED, channelId);
      if (event.type === "channel_opened") resolve(true);
      else if (reason) reject(unavailable(`the channel did not open: ${reason}`));
      else return;
      stop();
    });
  });
  // Look for the peer at once, not with the next tick.
  client.pumpTick();
  if (!(await atMost(timeoutMs, ready))) {
    client.closeChannel(peerId, NAMED, channelId);
    throw unavailable("the peer did not open this name in time");
  }
}

/** An open named channel. Get one from {@link Peer.channel}. */
export class NamedChannel implements AsyncIterable<InboundChannelMessage> {
  /** With {@link channelId} the address of this channel in the client's own calls. */
  readonly scope = NAMED;
  private readonly inbox: ChannelQueue;
  private readonly sender: FrameSender;
  private ended: Error | null = null;
  /** The end was a goodbye, from here or from the peer. */
  private closed = false;

  /** @internal */
  constructor(
    private readonly client: LeyNetWebClient,
    readonly peerId: string,
    readonly name: string,
    readonly kind: NamedChannelKind,
    readonly channelId: number,
    ttlMs: number,
  ) {
    const latest = kind === "latest";
    const [received, unsent] = isUnreliable(kind)
      ? // An update with a time limit is not worth sending later.
        [{ keep: latest ? 1 : UNREAD_UPDATES }, ttlMs > 0 ? 0 : latest ? 1 : UNSENT_UPDATES]
      : [{ readAhead: READ_AHEAD_BYTES }, undefined];
    this.inbox = subscribeChannelQueue(client, peerId, NAMED, channelId, received);
    this.sender = new FrameSender(client, peerId, NAMED, channelId, unsent);
    const stopEvents = client.onEvent((event) => {
      const reason = channelTeardownReason(event, peerId, NAMED, channelId);
      if (!reason) return;
      stopEvents();
      this.closed = reason === "closed";
      this.ended = new LeyNetWasmError(-6, `state: the channel "${name}" has ended: ${reason}`);
      this.sender.abandon(this.ended);
      this.inbox.close();
    });
  }

  /**
   * Send up to 65,536 bytes. Resolves once the peer's device has them, and waits
   * while the peer is away. Messages arrive in the order of these calls, so several
   * can be on their way at once.
   * Rejects with `delivery_uncertain` if the channel ends first: then the message
   * may have arrived or not.
   *
   * An update holds up to 1,200 bytes and can get lost. This resolves once it is on
   * its way, or once newer ones have taken its place while the peer was away.
   */
  async send(payload: Uint8Array | string, options: { streamId?: number } = {}): Promise<void> {
    if (this.ended) throw this.ended;
    const data = typeof payload === "string" ? TEXT_ENCODER.encode(payload) : payload;
    const waiting = this.sender.send(data, options.streamId);
    if (isUnreliable(this.kind)) {
      await waiting;
      return;
    }
    const number = waiting ? await waiting : this.client.messagesSent(this.channelId);
    await this.client.delivered(this.channelId, number);
  }

  /**
   * The next message, in order. Rejects after `timeoutMs`, and once the channel
   * has ended and everything that arrived before is read. The peer waits while
   * more than 2 MiB are unread.
   */
  async receive(timeoutMs = 30_000): Promise<InboundChannelMessage> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      let msg: InboundChannelMessage;
      try {
        msg = await this.inbox.next(deadline - Date.now());
      } catch (err) {
        throw this.ended ?? err;
      }
      if (msg.expiresAtMs === 0 || msg.expiresAtMs > Date.now()) return msg;
    }
  }

  /** Every message until one side closes the channel. Throws if it breaks. */
  async *[Symbol.asyncIterator](): AsyncIterableIterator<InboundChannelMessage> {
    for (;;) {
      let msg: InboundChannelMessage;
      try {
        msg = await this.receive(Number.POSITIVE_INFINITY);
      } catch (err) {
        if (this.closed) return;
        throw err;
      }
      yield msg;
    }
  }

  /** Say goodbye. What was not confirmed yet may not arrive, so await `send` first. */
  close(): void {
    if (!this.ended) this.client.closeChannel(this.peerId, NAMED, this.channelId);
  }
}

/** Calls a service that the peer offers. Get one from {@link Peer.serviceClient}. */
export class ServiceClient {
  private session: Promise<RpcClient> | null = null;
  private channelId: number | null = null;
  private readonly stopEvents: () => void;
  private closed = false;

  /** @internal */
  constructor(
    private readonly client: LeyNetWebClient,
    readonly peerId: string,
    readonly name: string,
  ) {
    this.stopEvents = client.onEvent((event) => {
      const { channelId } = this;
      if (channelId === null || !channelTeardownReason(event, peerId, NAMED, channelId)) return;
      // The calls in it fail. The next one opens another channel.
      this.forget();
    });
  }

  /**
   * Call the service and read the reply in pieces. A call that fails after it was
   * sent may still have taken effect, so it is never repeated by itself.
   */
  async call(request: Uint8Array | string, timeoutMs = 15_000): Promise<RpcResponseStream> {
    const deadline = Date.now() + timeoutMs;
    const rpc = await this.connect(timeoutMs);
    return rpc.call(request, Math.max(1, deadline - Date.now()));
  }

  /** @internal */
  async connect(timeoutMs: number): Promise<RpcClient> {
    if (this.closed) throw new Error("ServiceClient is closed");
    this.session ??= this.begin();
    const rpc = await atMost(timeoutMs, this.session);
    if (!rpc) throw unavailable("the peer did not open this service in time");
    return rpc;
  }

  private begin(): Promise<RpcClient> {
    const session = this.open().catch((err: unknown) => {
      // The next attempt can have begun before this one hears that it failed.
      if (this.session === session) this.session = null;
      throw err;
    });
    return session;
  }

  private async open(): Promise<RpcClient> {
    const { client, peerId, name } = this;
    const channelId = client.openNamedChannel({ peerId, name, kind: "rpc" });
    this.channelId = channelId;
    const rpc = new RpcClient(client, peerId, NAMED, channelId);
    try {
      await whenReady(client, peerId, channelId, OPEN_TIMEOUT_MS);
      return rpc;
    } catch (err) {
      rpc.close();
      throw err;
    }
  }

  private forget(): void {
    const { session } = this;
    this.session = null;
    this.channelId = null;
    session?.then(
      (rpc) => rpc.close(),
      () => {},
    );
  }

  /** End every call and close the channel. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.stopEvents();
    const { channelId } = this;
    this.forget();
    if (channelId !== null) this.client.closeChannel(this.peerId, NAMED, channelId);
  }
}

/** Answers the calls of one peer, also after it comes back. See {@link Peer.serve}. */
export class ServiceServer {
  private current: { readonly rpc: RpcServer; readonly channelId: number };
  private readonly stopEvents: () => void;
  private closed = false;

  /** @internal */
  constructor(
    private readonly client: LeyNetWebClient,
    readonly peerId: string,
    readonly name: string,
    private readonly handler: RpcRequestHandler,
  ) {
    this.current = this.listen();
    this.stopEvents = client.onEvent((event) => {
      if (!channelTeardownReason(event, peerId, NAMED, this.current.channelId)) return;
      this.current.rpc.close();
      try {
        this.current = this.listen();
      } catch {
        // The contact or the client itself is gone.
        this.closed = true;
        this.stopEvents();
      }
    });
  }

  private listen(): { readonly rpc: RpcServer; readonly channelId: number } {
    const { client, peerId, name } = this;
    const channelId = client.openNamedChannel({ peerId, name, kind: "rpc", passive: true });
    return { rpc: new RpcServer(client, peerId, NAMED, channelId, this.handler), channelId };
  }

  /** Stop answering. Calls that are still running are cancelled. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.stopEvents();
    this.current.rpc.close();
    this.client.closeChannel(this.peerId, NAMED, this.current.channelId);
  }
}

/**
 * A contact, and everything that its application offers by name. Get one from
 * {@link LeyNetWebClient.peer}. Every call waits for the peer, for 30 s by default.
 */
export class Peer {
  /** @internal */
  constructor(
    private readonly client: LeyNetWebClient,
    /** The peer's ID as 16 hexadecimal digits. */
    readonly id: string,
  ) {}

  /**
   * Open a channel under this name, and wait until the peer has opened it too. Both
   * sides need the same name and kind. A name can be open once for each peer and
   * kind.
   *
   * The channel stays open when the connection changes. It ends when the peer closes
   * it, or if a message was on its way at that moment.
   */
  async channel(name: string, options: NamedChannelOptions = {}): Promise<NamedChannel> {
    const { kind = "messages", passive = false } = options;
    const { client, id: peerId } = this;
    const channelId = client.openNamedChannel({
      peerId,
      name,
      kind,
      passive,
      stream: options.stream,
      ttlMs: options.ttlMs,
    });
    // Listens from the start, because a message can follow at once.
    const channel = new NamedChannel(client, peerId, name, kind, channelId, options.ttlMs ?? 0);
    const timeoutMs = options.timeoutMs ?? (passive ? Number.POSITIVE_INFINITY : OPEN_TIMEOUT_MS);
    try {
      await whenReady(client, peerId, channelId, timeoutMs);
      return channel;
    } catch (err) {
      channel.close();
      throw err;
    }
  }

  /**
   * Send a file to a peer that receives one under this name (`receive_file`).
   * Resolves once the peer has verified and stored it. After an interruption call
   * it again, and only what is missing is sent.
   */
  sendFile(
    name: string,
    source: FileSendSource,
    options: FileSendOptions = {},
  ): Promise<FileTransferReceipt> {
    const { client, id: peerId } = this;
    const settings = { closeGraceMs: FAREWELL_MS, ...options };
    return this.transfer(name, (channelId, records) =>
      sendFile(client, peerId, NAMED, channelId, source, settings, records),
    );
  }

  /**
   * Receive a file that the peer sends under this name (`send_file`). To continue
   * after an interruption, pass what you kept as `existingPrefix`.
   */
  receiveFile(name: string, options: FileReceiveOptions): Promise<ReceivedFile> {
    const { client, id: peerId } = this;
    return this.transfer(name, async (channelId, records) => {
      const file = await receiveFile(client, peerId, NAMED, channelId, options, records);
      // The sender waits for our receipt. The file is complete even without it.
      await atMost(FAREWELL_MS, client.delivered(channelId)).catch(() => {});
      return file;
    });
  }

  private async transfer<T>(
    name: string,
    run: (channelId: number, records: ChannelQueue) => Promise<T>,
  ): Promise<T> {
    const { client, id: peerId } = this;
    const channelId = client.openNamedChannel({ peerId, name, kind: "file" });
    // Listens from the start, because the peer can begin before we know that it is ready.
    const records = subscribeChannelQueue(client, peerId, NAMED, channelId, {
      readAhead: READ_AHEAD_BYTES,
    });
    try {
      await whenReady(client, peerId, channelId, OPEN_TIMEOUT_MS);
      return await run(channelId, records);
    } finally {
      records.close();
      client.closeChannel(peerId, NAMED, channelId);
    }
  }

  /**
   * Connect to a service that the peer serves under this name (`serve`,
   * `listen_service`). Reconnects by itself when you call it again later.
   */
  async serviceClient(name: string): Promise<ServiceClient> {
    const service = new ServiceClient(this.client, this.id, name);
    try {
      await service.connect(OPEN_TIMEOUT_MS);
      return service;
    } catch (err) {
      service.close();
      throw err;
    }
  }

  /**
   * Answer the peer's calls to this name (`service_client`) until you close it. For
   * each pair of devices, one side serves a name and the other calls it.
   */
  serve(name: string, handler: RpcRequestHandler): ServiceServer {
    return new ServiceServer(this.client, this.id, name, handler);
  }
}

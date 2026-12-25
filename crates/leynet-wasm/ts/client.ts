/**
 * High-level {@link LeyNetWebClient} driving `/v1/meet` WebSocket SPAKE2 pairing,
 * bilateral `LNR1` relay forwarding with automatic reconnect & keepalives,
 * reliable ordered `LNC1` channels, and pluggable direct transports such as
 * {@link WebRTCDataChannelCarrier}.
 */

import {
  AccessMode,
  ChannelProfileOptions,
  ContactInput,
  InboundChannelMessage,
  LeyNetMesh,
  MeshEvent,
  MeshStatus,
  PairingJoiner,
  PairingOfferer,
  PairingResult,
  SelectorParity,
  SendMessageSummary,
  formatPairCode,
  generateIdentity,
  parsePairCode,
} from "./protocol.js";
import { LeyNetWasm, LeyNetWasmError } from "./wasm.js";
import {
  BlobReceiveOptions,
  BlobSendOptions,
  BlobTransferReceipt,
  DatagramChannel,
  DatagramChannelOptions,
  FileReceiveOptions,
  FileSendOptions,
  FileSendSource,
  FileTransferReceipt,
  ReceivedBlob,
  ReceivedFile,
  RpcClient,
  RpcRequestHandler,
  RpcServer,
  WebRTCSignaling,
  WebRTCSignalingOptions,
  receiveBlob as receiveBlobTransfer,
  receiveFile as receiveFileTransfer,
  sendBlob as sendBlobTransfer,
  sendFile as sendFileTransfer,
} from "./services.js";

const LNM1_MIN_LEN = 53;
const LNM1_MAX_LEN = 1690;
const TEXT_ENCODER = new TextEncoder();

/** Minimal WHATWG WebSocket shape accepted by {@link LeyNetWebClient}. */
export interface WebSocketLike {
  readonly readyState: number;
  binaryType: string;
  send(data: Uint8Array | ArrayBuffer): void;
  close(code?: number, reason?: string): void;
  addEventListener(
    type: "open" | "message" | "close" | "error",
    listener: (event: unknown) => void,
  ): void;
  removeEventListener(
    type: "open" | "message" | "close" | "error",
    listener: (event: unknown) => void,
  ): void;
}

/** Factory creating a WebSocket connection for a `/v1/meet` URL. */
export type WebSocketFactory = (url: string) => WebSocketLike;

/** Minimal structural interface matching browser and Node `RTCDataChannel`s. */
export interface RtcDataChannelLike {
  readonly readyState: string;
  binaryType?: string;
  send(data: Uint8Array | ArrayBuffer): void;
  close(): void;
  addEventListener(
    type: "message" | "open" | "close" | "error",
    listener: (event: unknown) => void,
  ): void;
  removeEventListener(
    type: "message" | "open" | "close" | "error",
    listener: (event: unknown) => void,
  ): void;
}

/** Pluggable encrypted-datagram transport carrier (e.g. WebRTC `RTCDataChannel`). */
export interface DatagramCarrier {
  readonly name: string;
  /** Whether a direct path to `peerId` is currently open and ready for datagrams. */
  isReady(peerId: string): boolean;
  /** Transmit one complete encrypted `LNM1` datagram to `peerId`. Returns `true` if sent. */
  send(peerId: string, datagram: Uint8Array): boolean;
  /** Subscribe to inbound encrypted `LNM1` datagrams; returns an unsubscribe callback. */
  onDatagram(handler: (peerId: string, datagram: Uint8Array) => void): () => void;
  /** Optional cleanup hook called when {@link LeyNetWebClient.close} runs. */
  close?(): void;
}

function isValidLnm1Frame(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= LNM1_MIN_LEN &&
    bytes.byteLength <= LNM1_MAX_LEN &&
    bytes[0] === 0x4c &&
    bytes[1] === 0x4e &&
    bytes[2] === 0x4d &&
    bytes[3] === 0x31 &&
    (bytes[36] ?? 255) <= 2
  );
}

async function eventDataToBytes(data: unknown): Promise<Uint8Array | null> {
  if (data instanceof Uint8Array) {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (
    typeof Blob !== "undefined" &&
    data instanceof Blob &&
    typeof data.arrayBuffer === "function"
  ) {
    return new Uint8Array(await data.arrayBuffer());
  }
  return null;
}

/**
 * Pluggable direct peer carrier over WebRTC `RTCDataChannel`.
 *
 * Only complete encrypted `LNM1` datagrams (`53..=1690` bytes) pass through
 * this carrier; all authentication, replay protection, and `LNC1` reliability
 * remain inside `leynet-wasm`.
 */
export class WebRTCDataChannelCarrier implements DatagramCarrier {
  readonly name = "webrtc-datachannel";
  private readonly channels = new Map<
    string,
    {
      channel: RtcDataChannelLike;
      onMessage: (event: unknown) => void;
      onClose: () => void;
    }
  >();
  private readonly handlers = new Set<(peerId: string, datagram: Uint8Array) => void>();

  /** Attach an `RTCDataChannel` carrying encrypted `LNM1` frames for `peerId`. */
  attachPeer(peerId: string, channel: RtcDataChannelLike): void {
    this.detachPeer(peerId);
    try {
      channel.binaryType = "arraybuffer";
    } catch {
      // Some mock/custom channels expose read-only binaryType.
    }

    const onMessage = (event: unknown) => {
      const raw = (event as { data?: unknown })?.data;
      void eventDataToBytes(raw).then((bytes) => {
        if (!bytes || !isValidLnm1Frame(bytes)) {
          return;
        }
        for (const handler of this.handlers) {
          handler(peerId, bytes);
        }
      });
    };

    const onClose = () => {
      const current = this.channels.get(peerId);
      if (current && current.channel === channel) {
        this.detachPeer(peerId);
      }
    };

    channel.addEventListener("message", onMessage);
    channel.addEventListener("close", onClose);
    this.channels.set(peerId, { channel, onMessage, onClose });
  }

  /** Detach the `RTCDataChannel` associated with `peerId` without necessarily closing it. */
  detachPeer(peerId: string, closeChannel = false): void {
    const entry = this.channels.get(peerId);
    if (!entry) return;
    this.channels.delete(peerId);
    entry.channel.removeEventListener("message", entry.onMessage);
    entry.channel.removeEventListener("close", entry.onClose);
    if (closeChannel) {
      try {
        entry.channel.close();
      } catch {
        // Ignore close errors during teardown.
      }
    }
  }

  isReady(peerId: string): boolean {
    const entry = this.channels.get(peerId);
    return entry !== undefined && entry.channel.readyState === "open";
  }

  send(peerId: string, datagram: Uint8Array): boolean {
    const entry = this.channels.get(peerId);
    if (!entry || entry.channel.readyState !== "open" || !isValidLnm1Frame(datagram)) {
      return false;
    }
    try {
      entry.channel.send(datagram);
      return true;
    } catch {
      return false;
    }
  }

  onDatagram(handler: (peerId: string, datagram: Uint8Array) => void): () => void {
    this.handlers.add(handler);
    return () => {
      this.handlers.delete(handler);
    };
  }

  close(): void {
    for (const peerId of [...this.channels.keys()]) {
      this.detachPeer(peerId, true);
    }
    this.handlers.clear();
  }
}

/**
 * Convert a LeyNet meeting-point endpoint (`host` or private/loopback `ip:port`)
 * or explicit `ws://`/`wss://` URL into a `/v1/meet` WebSocket URL.
 */
export function endpointToWebSocketUrl(endpoint: string): string {
  const trimmed = endpoint.trim();
  if (trimmed.startsWith("ws://") || trimmed.startsWith("wss://")) {
    const parsed = new URL(trimmed);
    if (parsed.pathname === "/" || parsed.pathname === "") {
      parsed.pathname = "/v1/meet";
    }
    return parsed.toString();
  }
  const isSocketAddr =
    /^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(trimmed) || /^\[[0-9a-fA-F:]+\]:\d+$/.test(trimmed);
  const scheme = isSocketAddr ? "ws" : "wss";
  return `${scheme}://${trimmed}/v1/meet`;
}

/** Options for {@link LeyNetWebClient.create}. */
export interface LeyNetWebClientOptions {
  /** Pre-instantiated `leynet-wasm` module bridge. */
  wasm: LeyNetWasm;
  /** Optional existing 64-char hex X25519 secret (generates a fresh identity if omitted). */
  secretHex?: string;
  /** Application namespace (hashed to 8-byte `app_domain`). */
  appNamespace?: string;
  /** Explicit 16-char hex 8-byte `app_domain`. */
  appDomainHex?: string;
  /** Optional default `/v1/meet` meeting-point endpoint (`host` or private/loopback `ip:port`). */
  meetingEndpoint?: string;
  /** Initial pinned contacts. */
  contacts?: ContactInput[];
  /** Default `LNC1` channel profile for auto-accepted inbound channels. */
  defaultChannelProfile?: ChannelProfileOptions;
  /** Periodic protocol tick interval in milliseconds (default `100ms`). */
  tickIntervalMs?: number;
  /** Initial WebSocket relay reconnect backoff in milliseconds (default `250ms`). */
  reconnectBaseMs?: number;
  /** Maximum WebSocket relay reconnect backoff in milliseconds (default `5000ms`). */
  reconnectMaxMs?: number;
  /** Optional custom WebSocket factory (defaults to `globalThis.WebSocket`). */
  webSocketFactory?: WebSocketFactory;
}

/** Options for {@link LeyNetWebClient.offerPairing}. */
export interface OfferPairingOptions {
  /** Meeting-point endpoint override (defaults to `client.meetingEndpoint`). */
  meetingEndpoint?: string;
  /** Opaque application pairing purpose byte (`0..=255`, default `0`). */
  purpose?: number;
  /** Optional selector bounds (`minTens`, `maxTens`, `parity`). */
  minTens?: string;
  maxTens?: string;
  parity?: SelectorParity;
  /** Automatically add verified peer to mesh roster before confirming (default `true`). */
  autoAddContact?: boolean;
  /** Contact display name used when `autoAddContact` is enabled. */
  contactName?: string;
  /** Contact base access mode (default `"full"`). */
  access?: AccessMode;
  /** Optional `AppScope` tags to grant to the newly paired peer immediately. */
  grantScopes?: number[];
  /** Optional application approval hook called BEFORE sending the offerer confirmation proof. */
  onApprove?: (result: PairingResult) => boolean | Promise<boolean>;
  /** Overall offer timeout in milliseconds (default `180_000`). */
  timeoutMs?: number;
}

/** Active pairing offer handle returned by {@link LeyNetWebClient.offerPairing}. */
export interface ActivePairingOffer {
  /** Canonical `lyn1/<endpoint>/<8digits>` invitation code. */
  readonly pairCode: string;
  /** Canonical `leynet://pair/<hex>` deep link. */
  readonly deepLink: string;
  /** Raw 8 ASCII digits (switch-reserved 2-digit prefix + 6 secret digits). */
  readonly digits: string;
  /** Resolves once a joiner completes SPAKE2 pairing and receives confirmation. */
  waitForJoiner(): Promise<PairingResult>;
  /** Cancel the active offer and close its `/v1/meet` reservation socket. */
  cancel(): void;
}

/** Options for {@link LeyNetWebClient.joinPairing}. */
export interface JoinPairingOptions {
  /** Opaque application pairing purpose byte (`0..=255`, default `0`). */
  purpose?: number;
  /** Automatically add verified peer to mesh roster (default `true`). */
  autoAddContact?: boolean;
  /** Contact display name used when `autoAddContact` is enabled. */
  contactName?: string;
  /** Contact base access mode (default `"full"`). */
  access?: AccessMode;
  /** Optional `AppScope` tags to grant to the newly paired peer immediately. */
  grantScopes?: number[];
  /** Join timeout in milliseconds (default `30_000`). */
  timeoutMs?: number;
}

interface RelayLeg {
  peerId: string;
  endpoint: string;
  ws: WebSocketLike | null;
  phase: "connecting" | "opening" | "waiting" | "forwarding" | "closed";
  preForwardQueue: Uint8Array[];
  reconnectAttempts: number;
  reconnectTimer: ReturnType<typeof setTimeout> | null;
  stopped: boolean;
}

const MAX_PRE_FORWARD_QUEUE = 16;
/** Bounds on messages kept for {@link LeyNetWebClient.nextMessage}. The oldest go first. */
const MAX_UNREAD_MESSAGES = 1024;
const MAX_UNREAD_BYTES = 16 * 1024 * 1024;

const WS_OPEN = 1;

function defaultWebSocketFactory(url: string): WebSocketLike {
  if (typeof globalThis.WebSocket !== "function") {
    throw new Error("globalThis.WebSocket is unavailable; pass webSocketFactory");
  }
  return new globalThis.WebSocket(url) as unknown as WebSocketLike;
}

/** Show an application handler's error without stopping the other handlers. */
function reportHandlerError(err: unknown): void {
  const report = (globalThis as { reportError?: (err: unknown) => void }).reportError;
  if (typeof report === "function") {
    report.call(globalThis, err);
  } else {
    console.error("A LeyNet handler failed:", err);
  }
}

type MessageFilter = (msg: InboundChannelMessage) => boolean;

/**
 * High-level browser & Node.js client for LeyNet over WebAssembly.
 *
 * Combines:
 * - SPAKE2 one-time code pairing over `/v1/meet` (`offerPairing` / `joinPairing`)
 * - Bilateral `/v1/meet` WebSocket relay forwarding with auto-reconnect & keepalives
 * - Pluggable direct `DatagramCarrier`s (e.g. {@link WebRTCDataChannelCarrier})
 * - Authenticated Noise KK sessions (`LNM1`) and reliable ordered `LNC1` channels
 */
export class LeyNetWebClient {
  readonly wasm: LeyNetWasm;
  readonly mesh: LeyNetMesh;
  readonly publicKeyHex: string;
  private meetingEndpoint?: string;
  private readonly wsFactory: WebSocketFactory;
  private readonly reconnectBaseMs: number;
  private readonly reconnectMaxMs: number;
  private readonly legs = new Map<string, RelayLeg>();
  private readonly carriers = new Map<DatagramCarrier, () => void>();
  private readonly messageListeners = new Map<
    (msg: InboundChannelMessage) => void,
    MessageFilter | undefined
  >();
  /** Messages that arrived while nothing was listening for them. */
  private readonly unread: InboundChannelMessage[] = [];
  private unreadBytes = 0;
  /** FIFO queue of pending {@link nextMessage} waiters (each message satisfies at most one). */
  private readonly nextMessageWaiters: Array<{
    readonly filter?: MessageFilter;
    readonly deliver: (msg: InboundChannelMessage) => void;
    readonly fail: (err: Error) => void;
  }> = [];
  /** Open channels, so that calls waiting on one always hear that it ended. */
  private readonly openChannels = new Map<
    string,
    { readonly peerId: string; readonly scope: number; readonly channelId: number }
  >();
  private readonly eventListeners = new Set<(event: MeshEvent) => void>();
  private readonly nextStreamByChannel = new Map<string, number>();
  private tickTimer: ReturnType<typeof setInterval> | null = null;
  private closed = false;

  private constructor(
    wasm: LeyNetWasm,
    mesh: LeyNetMesh,
    publicKeyHex: string,
    options: LeyNetWebClientOptions,
  ) {
    this.wasm = wasm;
    this.mesh = mesh;
    this.publicKeyHex = publicKeyHex;
    this.meetingEndpoint = options.meetingEndpoint;
    this.wsFactory = options.webSocketFactory ?? defaultWebSocketFactory;
    this.reconnectBaseMs = options.reconnectBaseMs ?? 250;
    this.reconnectMaxMs = options.reconnectMaxMs ?? 5_000;

    const tickMs = options.tickIntervalMs ?? 100;
    this.tickTimer = setInterval(() => {
      if (!this.closed) {
        this.pumpTick();
      }
    }, tickMs);
    // Avoid keeping Node.js processes alive solely for the background tick timer.
    if (
      typeof this.tickTimer === "object" &&
      this.tickTimer !== null &&
      "unref" in this.tickTimer &&
      typeof (this.tickTimer as { unref?: () => void }).unref === "function"
    ) {
      (this.tickTimer as { unref: () => void }).unref();
    }
  }

  /** Create a new {@link LeyNetWebClient} (generating a fresh identity if `secretHex` is omitted). */
  static create(options: LeyNetWebClientOptions): LeyNetWebClient {
    let secretHex = options.secretHex;
    let publicKeyHex: string;
    if (!secretHex) {
      const generated = generateIdentity(options.wasm);
      secretHex = generated.secret_hex;
      publicKeyHex = generated.public_key_hex;
    } else {
      const meshTmp = LeyNetMesh.create(options.wasm, {
        secretHex,
        appNamespace: options.appNamespace,
        appDomainHex: options.appDomainHex,
        contacts: options.contacts,
        defaultChannelProfile: options.defaultChannelProfile,
      });
      publicKeyHex = meshTmp.card.slice("lyn1-".length);
      return new LeyNetWebClient(options.wasm, meshTmp, publicKeyHex, options);
    }

    const mesh = LeyNetMesh.create(options.wasm, {
      secretHex,
      appNamespace: options.appNamespace,
      appDomainHex: options.appDomainHex,
      contacts: options.contacts,
      defaultChannelProfile: options.defaultChannelProfile,
    });
    return new LeyNetWebClient(options.wasm, mesh, publicKeyHex, options);
  }

  get id(): string {
    return this.mesh.id;
  }

  get card(): string {
    return this.mesh.card;
  }

  get appDomainHex(): string {
    return this.mesh.appDomainHex;
  }

  /** Register a direct datagram carrier (e.g. {@link WebRTCDataChannelCarrier}). */
  registerCarrier(carrier: DatagramCarrier): () => void {
    const unsub = carrier.onDatagram((peerId, datagram) => {
      if (this.closed) return;
      this.handleInboundDatagram(peerId, datagram);
    });
    this.carriers.set(carrier, unsub);
    return () => {
      const cleanup = this.carriers.get(carrier);
      if (cleanup) {
        cleanup();
        this.carriers.delete(carrier);
      }
    };
  }

  /** Add a pinned peer contact to the underlying mesh. */
  addContact(contact: ContactInput): { readonly id: string; readonly card: string } {
    return this.mesh.addContact(contact);
  }

  /** Remove a peer contact, end its channels and close any active relay leg for it. */
  removeContact(peerId: string): boolean {
    this.disconnectPeer(peerId);
    const prefix = `${peerId}:`;
    for (const key of this.nextStreamByChannel.keys()) {
      if (key.startsWith(prefix)) {
        this.nextStreamByChannel.delete(key);
      }
    }
    this.purgeUnread((msg) => msg.peerId === peerId);
    const removed = this.mesh.removeContact(peerId);
    this.endChannels((channel) => channel.peerId === peerId);
    return removed;
  }

  /** Grant an explicit non-zero `AppScope` (`1..=255`) to `peerId`. */
  grantScope(peerId: string, scope: number): void {
    this.mesh.grantScope(peerId, scope);
  }

  /** Revoke an `AppScope` (`1..=255`) from `peerId` and end its open channels. */
  revokeScope(peerId: string, scope: number): void {
    const prefix = `${peerId}:${scope}:`;
    for (const key of this.nextStreamByChannel.keys()) {
      if (key.startsWith(prefix)) {
        this.nextStreamByChannel.delete(key);
      }
    }
    this.purgeUnread((msg) => msg.peerId === peerId && msg.scope === scope);
    this.mesh.revokeScope(peerId, scope);
    this.endChannels((channel) => channel.peerId === peerId && channel.scope === scope);
  }

  /** Current non-secret mesh and peer status snapshot. */
  status(nowMs = Date.now()): MeshStatus {
    return this.mesh.status(nowMs);
  }

  /** Whether `peerId` currently has a live Noise KK session. */
  isPeerLive(peerId: string, nowMs = Date.now()): boolean {
    return this.mesh.isPeerLive(peerId, nowMs);
  }

  /**
   * Subscribe to complete ordered inbound `LNC1` messages. With a `filter`, only
   * to those that match. A message that no subscriber takes stays available to
   * {@link nextMessage}.
   */
  onMessage(handler: (msg: InboundChannelMessage) => void, filter?: MessageFilter): () => void {
    this.messageListeners.set(handler, filter);
    return () => {
      this.messageListeners.delete(handler);
    };
  }

  /** Subscribe to structured protocol events (`channel_opened`, `channel_reset`, etc.). */
  onEvent(handler: (event: MeshEvent) => void): () => void {
    this.eventListeners.add(handler);
    return () => {
      this.eventListeners.delete(handler);
    };
  }

  /**
   * Reserve a one-time 8-digit pairing slot on `/v1/meet` as the Offerer and
   * drive the 4-step `LNJ1` SPAKE2 exchange.
   */
  async offerPairing(options: OfferPairingOptions = {}): Promise<ActivePairingOffer> {
    const endpoint = options.meetingEndpoint ?? this.meetingEndpoint;
    if (!endpoint) {
      throw new Error("offerPairing requires meetingEndpoint");
    }
    const timeoutMs = options.timeoutMs ?? 180_000;
    const offerer = PairingOfferer.create(this.wasm, {
      localPublicKeyHex: this.publicKeyHex,
      appDomainHex: this.appDomainHex,
      purpose: options.purpose ?? 0,
      minTens: options.minTens,
      maxTens: options.maxTens,
      parity: options.parity,
    });

    const ws = this.wsFactory(endpointToWebSocketUrl(endpoint));
    ws.binaryType = "arraybuffer";
    const queue = createBinarySocketQueue(ws);

    try {
      await queue.waitOpen(Math.min(timeoutMs, 10_000));
      ws.send(offerer.reserveFrame);
      const reserveReply = await queue.nextMessage(Math.min(timeoutMs, 10_000));
      const reserved = offerer.step(reserveReply);
      if (reserved.status !== "reserved") {
        throw new Error(`unexpected reserve response: ${reserved.status}`);
      }
      const formatted = formatPairCode(this.wasm, endpoint, reserved.code);

      let settled = false;
      let cancelled = false;
      const cleanup = () => {
        if (settled) return;
        settled = true;
        queue.close();
        try {
          ws.close(1000, "done");
        } catch {
          // Ignore already-closed sockets.
        }
        offerer.destroy();
      };

      const waitForJoiner = async (): Promise<PairingResult> => {
        const deadline = Date.now() + timeoutMs;
        try {
          for (;;) {
            if (cancelled) {
              throw new Error("pairing offer cancelled");
            }
            const remaining = deadline - Date.now();
            if (remaining <= 0) {
              throw new Error("pairing offer timed out");
            }
            const msg = await queue.nextMessage(remaining);
            const step = offerer.step(msg);
            if (step.status === "send") {
              ws.send(step.outbound);
            } else if (step.status === "verified") {
              const result: PairingResult = {
                peerCard: step.peerCard,
                peerId: step.peerId,
                peerPublicKeyHex: step.peerPublicKeyHex,
                appSecretHex: step.appSecretHex,
              };
              if (options.onApprove) {
                const approved = await options.onApprove(result);
                if (!approved) {
                  throw new Error("pairing rejected by application");
                }
              }
              if (options.autoAddContact !== false) {
                this.mesh.addContact({
                  name: options.contactName ?? `Peer ${result.peerId.slice(-4)}`,
                  card: result.peerCard,
                  access: options.access ?? "full",
                });
                for (const scope of options.grantScopes ?? []) {
                  this.mesh.grantScope(result.peerId, scope);
                }
              }
              const proof = offerer.confirm();
              ws.send(proof);
              return result;
            }
          }
        } finally {
          cleanup();
        }
      };

      return {
        pairCode: formatted.pair_code,
        deepLink: formatted.deep_link,
        digits: formatted.digits,
        waitForJoiner,
        cancel() {
          cancelled = true;
          cleanup();
        },
      };
    } catch (err) {
      queue.close();
      try {
        ws.close(1000, "failed");
      } catch {
        // Ignore close errors.
      }
      offerer.destroy();
      throw err;
    }
  }

  /**
   * Claim an active one-time invitation (`lyn1/<endpoint>/<8digits>` or
   * `leynet://pair/<hex>`) over `/v1/meet` as the Joiner.
   */
  async joinPairing(
    codeOrDeepLink: string,
    options: JoinPairingOptions = {},
  ): Promise<PairingResult> {
    const parsed = parsePairCode(this.wasm, codeOrDeepLink);
    const timeoutMs = options.timeoutMs ?? 30_000;
    const deadline = Date.now() + timeoutMs;

    const joiner = PairingJoiner.create(this.wasm, {
      localPublicKeyHex: this.publicKeyHex,
      appDomainHex: this.appDomainHex,
      purpose: options.purpose ?? 0,
      code: parsed.digits,
    });

    const ws = this.wsFactory(endpointToWebSocketUrl(parsed.endpoint));
    ws.binaryType = "arraybuffer";
    const queue = createBinarySocketQueue(ws);

    try {
      await queue.waitOpen(Math.min(timeoutMs, 10_000));
      ws.send(joiner.registrationFrame);

      for (;;) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          throw new Error("pairing join timed out");
        }
        const msg = await queue.nextMessage(remaining);
        const step = joiner.step(msg);
        if (step.status === "send") {
          ws.send(step.outbound);
        } else if (step.status === "complete") {
          const result: PairingResult = {
            peerCard: step.peerCard,
            peerId: step.peerId,
            peerPublicKeyHex: step.peerPublicKeyHex,
            appSecretHex: step.appSecretHex,
          };
          if (!this.meetingEndpoint) {
            this.meetingEndpoint = parsed.endpoint;
          }
          if (options.autoAddContact !== false) {
            this.mesh.addContact({
              name: options.contactName ?? `Peer ${result.peerId.slice(-4)}`,
              card: result.peerCard,
              access: options.access ?? "full",
            });
            for (const scope of options.grantScopes ?? []) {
              this.mesh.grantScope(result.peerId, scope);
            }
          }
          return result;
        }
      }
    } finally {
      queue.close();
      try {
        ws.close(1000, "done");
      } catch {
        // Ignore close errors.
      }
      joiner.destroy();
    }
  }

  /**
   * Open and maintain a bilateral `/v1/meet` `LNR1` `KIND_DATA` WebSocket relay
   * leg for `peerId` with automatic reconnect and Noise KK keepalive driving.
   */
  connectPeer(peerId: string, endpointOverride?: string): void {
    if (this.closed) {
      throw new Error("LeyNetWebClient is closed");
    }
    const endpoint = endpointOverride ?? this.meetingEndpoint;
    if (!endpoint) {
      throw new Error("connectPeer requires a meetingEndpoint");
    }
    const existing = this.legs.get(peerId);
    if (existing && !existing.stopped && existing.endpoint === endpoint) {
      return;
    }
    this.disconnectPeer(peerId);
    const leg: RelayLeg = {
      peerId,
      endpoint,
      ws: null,
      phase: "connecting",
      preForwardQueue: [],
      reconnectAttempts: 0,
      reconnectTimer: null,
      stopped: false,
    };
    this.legs.set(peerId, leg);
    this.openRelayLeg(leg);
  }

  /** Stop and close the `/v1/meet` relay leg for `peerId`. */
  disconnectPeer(peerId: string): void {
    const leg = this.legs.get(peerId);
    if (!leg) return;
    leg.stopped = true;
    leg.phase = "closed";
    if (leg.reconnectTimer !== null) {
      clearTimeout(leg.reconnectTimer);
      leg.reconnectTimer = null;
    }
    if (leg.ws) {
      try {
        leg.ws.close(1000, "disconnect");
      } catch {
        // Ignore close errors.
      }
      leg.ws = null;
    }
    this.legs.delete(peerId);
  }

  /** Trigger an immediate protocol tick and flush all outbound encrypted datagrams. */
  pumpTick(nowMs = Date.now()): void {
    if (this.closed) return;
    const summary = this.mesh.tick(nowMs);
    this.emitEvents(summary.events);
    this.flushOutbound();
    this.drainInboundMessages();
  }

  /** Wait until `peerId` completes the Noise KK handshake (`isPeerLive === true`). */
  async waitForPeerOnline(peerId: string, timeoutMs = 15_000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    this.pumpTick();
    while (!this.isPeerLive(peerId)) {
      if (this.closed) {
        throw new Error("LeyNetWebClient closed while waiting for peer");
      }
      if (Date.now() >= deadline) {
        throw new Error(`timed out waiting for peer ${peerId} to come online`);
      }
      await delay(25);
      this.pumpTick();
    }
  }

  /** Open a reliable ordered `LNC1` channel and flush the `OPEN` frame immediately. */
  openChannel(
    peerId: string,
    scope: number,
    channelId: number,
    profile?: ChannelProfileOptions,
  ): void {
    this.mesh.openChannel({ peerId, scope, channelId, ...profile });
    this.openChannels.set(`${peerId}:${scope}:${channelId}`, { peerId, scope, channelId });
    this.flushOutbound();
  }

  /** Send a reliable ordered message and return its assigned stream ID and queue summary. */
  sendMessageWithSummary(
    peerId: string,
    scope: number,
    channelId: number,
    payload: Uint8Array | string,
    options: { streamId?: number; isMutation?: boolean } = {},
  ): { readonly streamId: number; readonly summary: SendMessageSummary } {
    const data = typeof payload === "string" ? TEXT_ENCODER.encode(payload) : payload;
    const key = `${peerId}:${scope}:${channelId}`;
    let streamId: number;
    if (options.streamId !== undefined) {
      streamId = options.streamId;
    } else {
      streamId = this.nextStreamByChannel.get(key) ?? 1;
      const next = streamId >= 0xffff_ffff ? 1 : streamId + 1;
      this.nextStreamByChannel.set(key, next);
    }
    let summary: SendMessageSummary;
    try {
      summary = this.mesh.sendMessage(peerId, scope, channelId, streamId, data, {
        isMutation: options.isMutation ?? false,
      });
    } catch (err) {
      if (err instanceof LeyNetWasmError && err.machineCode === "state") {
        // The channel may have been reset. Tell its other users now.
        this.pumpTick();
      }
      throw err;
    }
    this.flushOutbound();
    return { streamId, summary };
  }

  /** Send a reliable ordered message (bytes or UTF-8 string) on an open `LNC1` channel. */
  sendMessage(
    peerId: string,
    scope: number,
    channelId: number,
    payload: Uint8Array | string,
    options: { streamId?: number; isMutation?: boolean } = {},
  ): number {
    return this.sendMessageWithSummary(peerId, scope, channelId, payload, options).streamId;
  }

  /** Drain all buffered inbound `LNC1` messages and dispatch them to registered listeners. */
  flushInbound(): void {
    if (this.closed) return;
    this.drainInboundMessages();
  }

  /**
   * Await the next complete ordered inbound `LNC1` message matching an optional
   * filter. Messages that arrived between two calls are returned in order, up to
   * a limit of 1024 messages or 16 MiB, unless an {@link onMessage} subscriber
   * already took them.
   */
  nextMessage(filter?: MessageFilter, timeoutMs = 15_000): Promise<InboundChannelMessage> {
    const index = this.unread.findIndex((msg) => !filter || filter(msg));
    if (index >= 0) {
      const msg = this.unread.splice(index, 1)[0]!;
      this.unreadBytes -= msg.payload.byteLength;
      return Promise.resolve(msg);
    }
    if (this.closed) {
      return Promise.reject(new Error("LeyNetWebClient is closed"));
    }
    return new Promise<InboundChannelMessage>((resolve, reject) => {
      let settled = false;
      const removeWaiter = () => {
        const idx = this.nextMessageWaiters.indexOf(waiter);
        if (idx >= 0) {
          this.nextMessageWaiters.splice(idx, 1);
        }
      };
      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        removeWaiter();
        reject(err);
      };
      const deliver = (msg: InboundChannelMessage) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        removeWaiter();
        resolve(msg);
      };
      const waiter = { filter, deliver, fail };
      const timer = setTimeout(
        () => fail(new Error("timed out waiting for inbound LNC1 message")),
        timeoutMs,
      );
      this.nextMessageWaiters.push(waiter);
      // Something may still be buffered inside the WASM mesh.
      this.flushInbound();
    });
  }

  /**
   * Say how many bytes of a channel's messages you have received but not used yet.
   * They count against the channel's window, so that the peer waits for a slow
   * reader instead of filling the memory here. Set 0 when you have caught up.
   */
  setChannelUnread(peerId: string, scope: number, channelId: number, bytes: number): void {
    this.mesh.setChannelUnread(peerId, scope, channelId, bytes);
    this.flushOutbound();
  }

  /** Gracefully close an `LNC1` channel and flush its `CLOSE` frame. */
  closeChannel(peerId: string, scope: number, channelId: number): void {
    this.nextStreamByChannel.delete(`${peerId}:${scope}:${channelId}`);
    this.mesh.closeChannel(peerId, scope, channelId);
    this.flushOutbound();
    this.emitEvents([
      {
        type: "channel_closed",
        peer_id: peerId,
        scope,
        channel_id: channelId,
      },
    ]);
  }

  /** Create a multiplexed streaming {@link RpcClient} on an open `LNC1` channel. */
  createRpcClient(peerId: string, scope: number, channelId: number): RpcClient {
    return new RpcClient(this, peerId, scope, channelId);
  }

  /** Answer the calls of an {@link RpcClient} on an open `LNC1` channel. */
  createRpcServer(
    peerId: string,
    scope: number,
    channelId: number,
    handler: RpcRequestHandler,
  ): RpcServer {
    return new RpcServer(this, peerId, scope, channelId, handler);
  }

  /** Send a SHA-256 verified, resumable chunked blob over an open `LNC1` channel. */
  sendBlob(
    peerId: string,
    scope: number,
    channelId: number,
    data: Uint8Array,
    options?: BlobSendOptions,
  ): Promise<BlobTransferReceipt> {
    return sendBlobTransfer(this, peerId, scope, channelId, data, options);
  }

  /** Receive a SHA-256 verified, optionally resumable blob over an open `LNC1` channel. */
  receiveBlob(
    peerId: string,
    scope: number,
    channelId: number,
    options: BlobReceiveOptions,
  ): Promise<ReceivedBlob> {
    return receiveBlobTransfer(this, peerId, scope, channelId, options);
  }

  /** Send a file of any size to a peer that calls {@link receiveFile}. */
  sendFile(
    peerId: string,
    scope: number,
    channelId: number,
    source: FileSendSource,
    options?: FileSendOptions,
  ): Promise<FileTransferReceipt> {
    return sendFileTransfer(this, peerId, scope, channelId, source, options);
  }

  /** Receive a file from {@link sendFile}. The sender waits for a slow sink. */
  receiveFile(
    peerId: string,
    scope: number,
    channelId: number,
    options: FileReceiveOptions,
  ): Promise<ReceivedFile> {
    return receiveFileTransfer(this, peerId, scope, channelId, options);
  }

  /** Exchange updates that expire or replace each other. See {@link DatagramChannel}. */
  createDatagramChannel(
    peerId: string,
    scope: number,
    channelId: number,
    options?: DatagramChannelOptions,
  ): DatagramChannel {
    return new DatagramChannel(this, peerId, scope, channelId, options);
  }

  /** Create a glare-safe authenticated WebRTC SDP/ICE signaling controller over an open `LNC1` channel. */
  createWebRTCSignaling(
    peerId: string,
    scope: number,
    channelId: number,
    options: WebRTCSignalingOptions,
  ): WebRTCSignaling {
    return new WebRTCSignaling(this, peerId, scope, channelId, options);
  }

  /** Send `BYE` frames, stop timers, close all relays & carriers, and destroy WASM handles. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.tickTimer !== null) {
      clearInterval(this.tickTimer);
      this.tickTimer = null;
    }
    try {
      this.mesh.farewell();
      this.flushOutbound();
    } catch {
      // Ignore farewell errors during teardown.
    }
    for (const peerId of [...this.legs.keys()]) {
      this.disconnectPeer(peerId);
    }
    for (const [carrier, unsub] of this.carriers) {
      unsub();
      carrier.close?.();
    }
    this.carriers.clear();
    this.endChannels(() => true);
    for (const waiter of [...this.nextMessageWaiters]) {
      waiter.fail(new Error("LeyNetWebClient closed while waiting for a message"));
    }
    this.nextMessageWaiters.length = 0;
    this.nextStreamByChannel.clear();
    this.unread.length = 0;
    this.unreadBytes = 0;
    this.messageListeners.clear();
    this.eventListeners.clear();
    this.mesh.destroy();
  }

  private openRelayLeg(leg: RelayLeg): void {
    if (leg.stopped || this.closed) return;
    let regFrame: Uint8Array;
    try {
      regFrame = this.mesh.dataRegistration(leg.peerId).frame;
    } catch {
      this.scheduleReconnect(leg);
      return;
    }

    leg.phase = "connecting";
    const ws = this.wsFactory(endpointToWebSocketUrl(leg.endpoint));
    ws.binaryType = "arraybuffer";
    leg.ws = ws;

    const onOpen = () => {
      if (leg.stopped || leg.ws !== ws) return;
      leg.phase = "opening";
      try {
        ws.send(regFrame);
      } catch {
        ws.close();
      }
    };

    const onMessage = (event: unknown) => {
      if (leg.stopped || leg.ws !== ws) return;
      const raw = (event as { data?: unknown })?.data;
      void eventDataToBytes(raw).then((bytes) => {
        if (!bytes || leg.stopped || leg.ws !== ws) return;
        if (leg.phase === "opening" || leg.phase === "waiting") {
          if (bytes.byteLength === 1 && bytes[0] === 1) {
            leg.phase = "waiting";
            return;
          }
          if (bytes.byteLength === 1 && bytes[0] === 2) {
            leg.phase = "forwarding";
            leg.reconnectAttempts = 0;
            const queued = leg.preForwardQueue.splice(0);
            for (const frame of queued) {
              if (ws.readyState === WS_OPEN) {
                try {
                  ws.send(frame);
                } catch {
                  break;
                }
              }
            }
            this.pumpTick();
            return;
          }
          ws.close(1002, "unexpected control frame");
          return;
        }
        if (leg.phase === "forwarding") {
          this.handleInboundDatagram(leg.peerId, bytes);
        }
      });
    };

    const onClose = () => {
      if (leg.ws !== ws) return;
      leg.ws = null;
      leg.preForwardQueue.length = 0;
      if (!leg.stopped && !this.closed) {
        leg.phase = "connecting";
        this.scheduleReconnect(leg);
      }
    };

    const onError = () => {
      if (leg.ws !== ws) return;
      try {
        ws.close();
      } catch {
        // Ignore close errors.
      }
    };

    ws.addEventListener("open", onOpen);
    ws.addEventListener("message", onMessage);
    ws.addEventListener("close", onClose);
    ws.addEventListener("error", onError);
  }

  private scheduleReconnect(leg: RelayLeg): void {
    if (leg.stopped || this.closed || leg.reconnectTimer !== null) return;
    const backoff = Math.min(
      this.reconnectBaseMs * 2 ** Math.min(leg.reconnectAttempts, 6),
      this.reconnectMaxMs,
    );
    leg.reconnectAttempts += 1;
    leg.reconnectTimer = setTimeout(() => {
      leg.reconnectTimer = null;
      this.openRelayLeg(leg);
    }, backoff);
  }

  private handleInboundDatagram(peerId: string, datagram: Uint8Array): void {
    if (this.closed) return;
    try {
      const summary = this.mesh.ingestDatagram(datagram, peerId);
      this.emitEvents(summary.events);
      this.flushOutbound();
      this.drainInboundMessages();
    } catch {
      // Fail closed on unauthenticated or malformed datagrams without crashing the loop.
    }
  }

  private flushOutbound(): void {
    const batch = this.mesh.drainOutbound();
    for (const dgram of batch) {
      let delivered = false;
      // Prefer any ready direct carrier (e.g. WebRTC RTCDataChannel) first.
      for (const carrier of this.carriers.keys()) {
        if (carrier.isReady(dgram.peerId) && carrier.send(dgram.peerId, dgram.bytes)) {
          delivered = true;
          break;
        }
      }
      if (delivered) continue;
      // Fall back to the bilateral `/v1/meet` WebSocket relay leg.
      const leg = this.legs.get(dgram.peerId);
      if (leg && leg.phase === "forwarding" && leg.ws && leg.ws.readyState === WS_OPEN) {
        try {
          leg.ws.send(dgram.bytes);
        } catch {
          // Relay disconnect handler will trigger reconnect.
        }
      } else if (leg && !leg.stopped && leg.phase !== "closed") {
        // Buffer initial handshake frames emitted while the `/v1/meet` leg is still matching.
        if (leg.preForwardQueue.length >= MAX_PRE_FORWARD_QUEUE) {
          leg.preForwardQueue.shift();
        }
        leg.preForwardQueue.push(dgram.bytes);
      }
    }
  }

  private drainInboundMessages(): void {
    for (const msg of this.mesh.recvAllMessages()) {
      this.dispatchMessage(msg);
    }
  }

  private purgeUnread(matches: (msg: InboundChannelMessage) => boolean): void {
    let write = 0;
    let total = 0;
    for (let read = 0; read < this.unread.length; read++) {
      const msg = this.unread[read]!;
      if (!matches(msg)) {
        this.unread[write++] = msg;
        total += msg.payload.byteLength;
      }
    }
    this.unread.length = write;
    this.unreadBytes = total;
  }

  private dispatchMessage(msg: InboundChannelMessage): void {
    let taken = false;
    for (const [listener, filter] of this.messageListeners) {
      try {
        if (filter && !filter(msg)) continue;
        taken = true;
        listener(msg);
      } catch (err) {
        reportHandlerError(err);
      }
    }
    const waiterIdx = this.nextMessageWaiters.findIndex(
      (waiter) => !waiter.filter || waiter.filter(msg),
    );
    if (waiterIdx >= 0) {
      const waiter = this.nextMessageWaiters.splice(waiterIdx, 1)[0]!;
      taken = true;
      waiter.deliver(msg);
    }
    if (taken) return;
    this.unread.push(msg);
    this.unreadBytes += msg.payload.byteLength;
    while (this.unread.length > MAX_UNREAD_MESSAGES || this.unreadBytes > MAX_UNREAD_BYTES) {
      this.unreadBytes -= this.unread.shift()!.payload.byteLength;
    }
  }

  /** Report channels that end here without the mesh saying so. */
  private endChannels(
    ends: (channel: {
      readonly peerId: string;
      readonly scope: number;
      readonly channelId: number;
    }) => boolean,
  ): void {
    this.emitEvents(
      [...this.openChannels.values()].filter(ends).map((channel) => ({
        type: "channel_closed",
        peer_id: channel.peerId,
        scope: channel.scope,
        channel_id: channel.channelId,
      })),
    );
  }

  private emitEvents(events: MeshEvent[]): void {
    for (const event of events) {
      const key = `${event.peer_id}:${event.scope}:${event.channel_id}`;
      if (event.type === "channel_opened") {
        this.openChannels.set(key, {
          peerId: event.peer_id,
          scope: event.scope,
          channelId: event.channel_id,
        });
      } else if (event.type !== "stream_cancelled") {
        this.openChannels.delete(key);
        this.nextStreamByChannel.delete(key);
      }
      for (const listener of this.eventListeners) {
        try {
          listener(event);
        } catch (err) {
          reportHandlerError(err);
        }
      }
    }
  }
}

interface BinarySocketQueue {
  waitOpen(timeoutMs: number): Promise<void>;
  nextMessage(timeoutMs: number): Promise<Uint8Array>;
  close(): void;
}

function createBinarySocketQueue(ws: WebSocketLike): BinarySocketQueue {
  const buffered: Uint8Array[] = [];
  const waiters: Array<{
    resolve: (msg: Uint8Array) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];
  let closedErr: Error | null = null;
  let openResolve: (() => void) | null = null;
  let openReject: ((err: Error) => void) | null = null;
  let opened = ws.readyState === WS_OPEN;

  const failAll = (err: Error) => {
    if (closedErr) return;
    closedErr = err;
    if (openReject) {
      openReject(err);
      openResolve = null;
      openReject = null;
    }
    while (waiters.length > 0) {
      const w = waiters.shift()!;
      clearTimeout(w.timer);
      w.reject(err);
    }
  };

  const onOpen = () => {
    opened = true;
    if (openResolve) {
      openResolve();
      openResolve = null;
      openReject = null;
    }
  };

  const onMessage = (event: unknown) => {
    const raw = (event as { data?: unknown })?.data;
    void eventDataToBytes(raw).then((bytes) => {
      if (!bytes) {
        failAll(new Error("received non-binary WebSocket frame on /v1/meet"));
        return;
      }
      const nextWaiter = waiters.shift();
      if (nextWaiter) {
        clearTimeout(nextWaiter.timer);
        nextWaiter.resolve(bytes);
      } else {
        buffered.push(bytes);
      }
    });
  };

  const onClose = () => {
    failAll(new Error("WebSocket closed during /v1/meet pairing"));
  };

  const onError = () => {
    failAll(new Error("WebSocket error during /v1/meet pairing"));
  };

  ws.addEventListener("open", onOpen);
  ws.addEventListener("message", onMessage);
  ws.addEventListener("close", onClose);
  ws.addEventListener("error", onError);

  return {
    waitOpen(timeoutMs: number): Promise<void> {
      if (opened) return Promise.resolve();
      if (closedErr) return Promise.reject(closedErr);
      return new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          openResolve = null;
          openReject = null;
          reject(new Error("WebSocket open timed out"));
        }, timeoutMs);
        openResolve = () => {
          clearTimeout(timer);
          resolve();
        };
        openReject = (err) => {
          clearTimeout(timer);
          reject(err);
        };
      });
    },
    nextMessage(timeoutMs: number): Promise<Uint8Array> {
      const ready = buffered.shift();
      if (ready) return Promise.resolve(ready);
      if (closedErr) return Promise.reject(closedErr);
      return new Promise<Uint8Array>((resolve, reject) => {
        const timer = setTimeout(() => {
          const idx = waiters.findIndex((w) => w.timer === timer);
          if (idx >= 0) waiters.splice(idx, 1);
          reject(new Error("timed out waiting for /v1/meet message"));
        }, timeoutMs);
        waiters.push({ resolve, reject, timer });
      });
    },
    close(): void {
      ws.removeEventListener("open", onOpen);
      ws.removeEventListener("message", onMessage);
      ws.removeEventListener("close", onClose);
      ws.removeEventListener("error", onError);
      failAll(new Error("pairing socket queue closed"));
    },
  };
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

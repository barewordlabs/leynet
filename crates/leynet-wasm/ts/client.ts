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
  formatPairCode,
  generateIdentity,
  parsePairCode,
} from "./protocol.js";
import { LeyNetWasm } from "./wasm.js";
import {
  BlobReceiveOptions,
  BlobSendOptions,
  BlobTransferReceipt,
  ReceivedBlob,
  RpcClient,
  RpcRequestHandler,
  RpcServer,
  receiveBlob as receiveBlobTransfer,
  sendBlob as sendBlobTransfer,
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

const WS_OPEN = 1;

function defaultWebSocketFactory(url: string): WebSocketLike {
  if (typeof globalThis.WebSocket !== "function") {
    throw new Error("globalThis.WebSocket is unavailable; pass webSocketFactory");
  }
  return new globalThis.WebSocket(url) as unknown as WebSocketLike;
}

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
  private readonly messageListeners = new Set<(msg: InboundChannelMessage) => void>();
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

  /** Remove a peer contact and close any active relay leg for it. */
  removeContact(peerId: string): boolean {
    this.disconnectPeer(peerId);
    return this.mesh.removeContact(peerId);
  }

  /** Grant an explicit non-zero `AppScope` (`1..=255`) to `peerId`. */
  grantScope(peerId: string, scope: number): void {
    this.mesh.grantScope(peerId, scope);
  }

  /** Revoke an `AppScope` (`1..=255`) from `peerId`. */
  revokeScope(peerId: string, scope: number): void {
    this.mesh.revokeScope(peerId, scope);
  }

  /** Current non-secret mesh and peer status snapshot. */
  status(nowMs = Date.now()): MeshStatus {
    return this.mesh.status(nowMs);
  }

  /** Whether `peerId` currently has a live Noise KK session. */
  isPeerLive(peerId: string, nowMs = Date.now()): boolean {
    return this.mesh.isPeerLive(peerId, nowMs);
  }

  /** Subscribe to complete ordered inbound `LNC1` messages. */
  onMessage(handler: (msg: InboundChannelMessage) => void): () => void {
    this.messageListeners.add(handler);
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
    this.flushOutbound();
  }

  /** Send a reliable ordered message (bytes or UTF-8 string) on an open `LNC1` channel. */
  sendMessage(
    peerId: string,
    scope: number,
    channelId: number,
    payload: Uint8Array | string,
    options: { streamId?: number; isMutation?: boolean } = {},
  ): number {
    const data = typeof payload === "string" ? TEXT_ENCODER.encode(payload) : payload;
    const key = `${peerId}:${scope}:${channelId}`;
    const streamId = options.streamId ?? (this.nextStreamByChannel.get(key) ?? 1);
    this.nextStreamByChannel.set(key, streamId + 1);
    this.mesh.sendMessage(peerId, scope, channelId, streamId, data, {
      isMutation: options.isMutation ?? false,
    });
    this.flushOutbound();
    return streamId;
  }

  /** Await the next complete ordered inbound `LNC1` message matching an optional filter. */
  nextMessage(
    filter?: (msg: InboundChannelMessage) => boolean,
    timeoutMs = 15_000,
  ): Promise<InboundChannelMessage> {
    const queued = this.mesh.recvAllMessages();
    for (let i = 0; i < queued.length; i++) {
      const msg = queued[i]!;
      if (!filter || filter(msg)) {
        // Re-deliver any remaining messages to subscribers.
        for (let j = i + 1; j < queued.length; j++) {
          this.dispatchMessage(queued[j]!);
        }
        return Promise.resolve(msg);
      }
      this.dispatchMessage(msg);
    }

    return new Promise<InboundChannelMessage>((resolve, reject) => {
      const timer = setTimeout(() => {
        unsub();
        reject(new Error("timed out waiting for inbound LNC1 message"));
      }, timeoutMs);
      const unsub = this.onMessage((msg) => {
        if (!filter || filter(msg)) {
          clearTimeout(timer);
          unsub();
          resolve(msg);
        }
      });
    });
  }

  /** Gracefully close an `LNC1` channel and flush its `CLOSE` frame. */
  closeChannel(peerId: string, scope: number, channelId: number): void {
    this.mesh.closeChannel(peerId, scope, channelId);
    this.flushOutbound();
  }

  /** Create a wire-compatible multiplexed streaming {@link RpcClient} on an open `LNC1` channel. */
  createRpcClient(peerId: string, scope: number, channelId: number): RpcClient {
    return new RpcClient(this, peerId, scope, channelId);
  }

  /** Serve a wire-compatible multiplexed streaming {@link RpcServer} on an open `LNC1` channel. */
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

  private dispatchMessage(msg: InboundChannelMessage): void {
    for (const listener of this.messageListeners) {
      listener(msg);
    }
  }

  private emitEvents(events: MeshEvent[]): void {
    for (const event of events) {
      for (const listener of this.eventListeners) {
        listener(event);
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

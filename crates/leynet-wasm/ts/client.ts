/**
 * High-level {@link LeyNetWebClient} driving `/v1/meet` WebSocket SPAKE2 pairing,
 * bilateral `LNR1` relay forwarding with automatic reconnect & keepalives,
 * reliable ordered `LNC1` channels, the named channels of native applications
 * ({@link Peer}), and pluggable direct transports such as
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
  OpenNamedChannelOptions,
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
  MeetingRefusal,
  doorOf,
  endpointToWebSocketUrl,
  readPass,
  readRefusal,
  refusalError,
  withPass,
} from "./meeting.js";
import { Peer } from "./named.js";
import { ECHO_BYTES, RelayPacer } from "./pacer.js";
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
  reportHandlerError,
  startTimer,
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
  readonly label?: string;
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
  /**
   * Whether a path that is ready may still be dead. Until that is clear, datagrams take
   * the relay as well. The peer takes each of them only once.
   */
  isDoubtful?(peerId: string): boolean;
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

/** `LNA1`, then 0 for a question or 1 for an answer. */
const PATH_CHECK_BYTES = 5;
const PATH_CHECK_MAGIC = [0x4c, 0x4e, 0x41, 0x31] as const;
/** How often to ask while datagrams leave, or while the path is dead. */
const PATH_CHECK_MS = 1_000;
/**
 * After so long without any sign of life, datagrams take the relay as well. What arrives
 * here does not prove that the other direction works. Only answers do, but they can wait
 * behind a lot of data.
 */
const PATH_DOUBT_MS = { silence: 1_500, answer: 5_000 } as const;
/** After so long datagrams only take the relay, until there are answers again. */
const PATH_DEAD_MS = { silence: 5_000, answer: 20_000 } as const;

interface DirectPath {
  readonly channel: RtcDataChannelLike;
  readonly onMessage: (event: unknown) => void;
  readonly onClose: () => void;
  /** When the last question was sent. */
  askedAt: number;
  /** When the first one was sent since anything has arrived here. */
  silentSince: number | null;
  /** The same since the last answer. */
  unansweredSince: number | null;
}

/**
 * Pluggable direct peer carrier over WebRTC `RTCDataChannel`.
 *
 * Only complete encrypted `LNM1` datagrams (`53..=1690` bytes) pass through
 * this carrier; all authentication, replay protection, and `LNC1` reliability
 * remain inside `leynet-wasm`.
 *
 * A data channel can stay open although nothing arrives any more, for example after a
 * change of network. So this asks the other end for an answer now and then. Without one
 * it counts as not ready, and the client uses the relay until the path works again.
 */
export class WebRTCDataChannelCarrier implements DatagramCarrier {
  readonly name = "webrtc-datachannel";
  private readonly channels = new Map<string, DirectPath>();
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
        if (!bytes) return;
        const check = PATH_CHECK_MAGIC.every((byte, at) => bytes[at] === byte);
        if (check ? bytes.byteLength !== PATH_CHECK_BYTES : !isValidLnm1Frame(bytes)) return;
        path.silentSince = null;
        if (check) {
          if (bytes[4] === 0) this.say(path, 1);
          else path.unansweredSince = null;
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

    const path: DirectPath = {
      channel,
      onMessage,
      onClose,
      askedAt: Number.NEGATIVE_INFINITY,
      silentSince: null,
      unansweredSince: null,
    };
    channel.addEventListener("message", onMessage);
    channel.addEventListener("close", onClose);
    this.channels.set(peerId, path);
  }

  private say(path: DirectPath, kind: 0 | 1): void {
    try {
      path.channel.send(Uint8Array.of(...PATH_CHECK_MAGIC, kind));
    } catch {
      // A channel that cannot send is not open either.
    }
  }

  private exceeds(path: DirectPath, limit: { silence: number; answer: number }): boolean {
    const now = performance.now();
    return (
      now - (path.silentSince ?? now) >= limit.silence ||
      now - (path.unansweredSince ?? now) >= limit.answer
    );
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

  /**
   * The client calls this whenever it has something to send, and then this also asks for
   * an answer if that is due. So no timer is needed.
   */
  isReady(peerId: string): boolean {
    const path = this.channels.get(peerId);
    if (path?.channel.readyState !== "open") return false;
    const now = performance.now();
    if (now - path.askedAt >= PATH_CHECK_MS) {
      path.askedAt = now;
      path.silentSince ??= now;
      path.unansweredSince ??= now;
      this.say(path, 0);
    }
    return !this.exceeds(path, PATH_DEAD_MS);
  }

  isDoubtful(peerId: string): boolean {
    const path = this.channels.get(peerId);
    return path !== undefined && this.exceeds(path, PATH_DOUBT_MS);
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
  /**
   * A pass from the operator of the meeting point, if it does not serve everybody. One
   * of two devices needs one, and whoever offers a code. It goes to every meeting point
   * that this client uses, and to nobody else. It never goes over a network without TLS.
   */
  meetingPass?: string;
  /** Initial pinned contacts. */
  contacts?: ContactInput[];
  /** Resume managed membership with the saved owner card, existing secret and meeting endpoint. */
  managedOwnerCard?: string;
  /** Default `LNC1` channel profile for auto-accepted inbound channels. */
  defaultChannelProfile?: ChannelProfileOptions;
  /** Periodic protocol tick interval in milliseconds (default `100ms`). */
  tickIntervalMs?: number;
  /** Initial WebSocket relay reconnect backoff in milliseconds (default `250ms`). */
  reconnectBaseMs?: number;
  /** Maximum WebSocket relay reconnect backoff in milliseconds (default `5000ms`). */
  reconnectMaxMs?: number;
  /**
   * What the relay accepts from one connection in a second (default 4 MiB, like
   * `leynet-meet` and the Cloudflare worker). The client stays below it.
   */
  relayBytesPerSecond?: number;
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
  /**
   * Asks whether to trust this device, before it hears that the pairing worked. The
   * meeting point ends the exchange after 26 seconds. An answer that comes later is
   * ignored: {@link ActivePairingOffer.waitForJoiner} has failed by then.
   */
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
  /**
   * Opaque application pairing purpose byte (`0..=255`, default `0`). Native
   * applications use `2`.
   */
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

/** Options for joining a native managed application network. */
export interface JoinManagedNetworkOptions {
  /** A browser-facing WebSocket proxy for the meeting point named by the invitation. */
  meetingEndpoint?: string;
  /** Join timeout in milliseconds (default `30_000`). */
  timeoutMs?: number;
}

interface RelayLeg {
  peerId: string;
  endpoint: string;
  ws: WebSocketLike | null;
  readonly pacer: RelayPacer;
  phase: "connecting" | "opening" | "waiting" | "forwarding" | "closed";
  /** Since when it is in this phase. */
  since: number;
  /** When the peer's last datagram came over this leg, and when over a direct path. */
  relayedAt: number;
  directAt: number;
  preForwardQueue: Uint8Array[];
  reconnectAttempts: number;
  reconnectTimer: ReturnType<typeof setTimeout> | null;
  stopped: boolean;
}

const MAX_PRE_FORWARD_QUEUE = 16;
/** How long to stay away without a valid pass. Nobody gets one in a moment. */
const REFUSED_PAUSE_MS = 60_000;
/** If the peer has only used the relay for so long, the direct path may be dead. */
const DETOUR_MS = 1_000;
/**
 * A connection is over if it takes longer than this to match. A meeting point closes one
 * that has waited for 42 s.
 */
const PATIENCE_MS = { connecting: 15_000, opening: 15_000, waiting: 45_000 } as const;
/** Bounds on messages kept for {@link LeyNetWebClient.nextMessage}. The oldest go first. */
const MAX_UNREAD_MESSAGES = 1024;
const MAX_UNREAD_BYTES = 16 * 1024 * 1024;
/** How many channels that have ended {@link LeyNetWebClient.delivered} still knows. */
const MAX_ENDED_CHANNELS = 1024;

const WS_OPEN = 1;

function defaultWebSocketFactory(url: string): WebSocketLike {
  if (typeof globalThis.WebSocket !== "function") {
    throw new Error("globalThis.WebSocket is unavailable; pass webSocketFactory");
  }
  return new globalThis.WebSocket(url) as unknown as WebSocketLike;
}

type MessageFilter = (msg: InboundChannelMessage) => boolean;

/**
 * Nobody gets the messages of a named channel, which has scope 0, without asking. A
 * filter that fails does not want the message, which then stays for somebody else.
 */
function wants(filter: MessageFilter | undefined, msg: InboundChannelMessage): boolean {
  if (!filter) return msg.scope !== 0;
  try {
    return filter(msg);
  } catch (err) {
    reportHandlerError(err);
    return false;
  }
}

const RELAY_BYTES_PER_SECOND = 4 * 1024 * 1024;
/** What a meeting point accepts as its limit. */
const RELAY_BYTES_RANGE = [16_384, 268_435_456] as const;

/** Which messages of a reliable named channel have arrived. They do so in order. */
class Receipts {
  /** How many messages were sent. */
  sent = 0;
  private arrived = 0;
  private ended = false;
  /** In the order of their numbers, whoever asked first. */
  private readonly waiting: Array<{
    readonly number: number;
    readonly resolve: () => void;
    readonly reject: (err: Error) => void;
  }> = [];
  /** To call on the next change. */
  readonly wakers = new Set<() => void>();

  confirm(count: number): void {
    this.arrived += count;
    while (this.waiting.length > 0 && this.waiting[0]!.number <= this.arrived) {
      this.waiting.shift()!.resolve();
    }
    this.wake();
  }

  /** Resolves once this many messages have arrived. */
  settled(number: number): Promise<void> {
    if (this.arrived >= number) return Promise.resolve();
    if (this.ended) return Promise.reject(uncertain());
    return new Promise((resolve, reject) => {
      // Almost always the last one.
      let at = this.waiting.length;
      while (at > 0 && this.waiting[at - 1]!.number > number) at -= 1;
      this.waiting.splice(at, 0, { number, resolve, reject });
    });
  }

  end(): void {
    this.ended = true;
    for (const entry of this.waiting.splice(0)) entry.reject(uncertain());
    this.wake();
  }

  private wake(): void {
    for (const waker of [...this.wakers]) waker();
  }
}

function uncertain(): LeyNetWasmError {
  return new LeyNetWasmError(
    -6,
    "delivery_uncertain: the channel ended before the peer confirmed this message",
  );
}

/**
 * High-level browser & Node.js client for LeyNet over WebAssembly.
 *
 * Combines:
 * - SPAKE2 one-time code pairing over `/v1/meet` (`offerPairing` / `joinPairing`)
 * - Bilateral `/v1/meet` WebSocket relay forwarding with auto-reconnect & keepalives
 * - Pluggable direct `DatagramCarrier`s (e.g. {@link WebRTCDataChannelCarrier})
 * - Authenticated Noise KK sessions (`LNM1`) and reliable ordered `LNC1` channels
 * - Messages, files, services and updates with native applications ({@link peer})
 */
export class LeyNetWebClient {
  readonly wasm: LeyNetWasm;
  readonly mesh: LeyNetMesh;
  readonly publicKeyHex: string;
  private meetingEndpoint?: string;
  private managedOwnerId?: string;
  private joiningManaged = false;
  private readonly wsFactory: WebSocketFactory;
  private readonly reconnectBaseMs: number;
  private readonly reconnectMaxMs: number;
  private readonly relayBytesPerSecond: number;
  private readonly tickMs: number;
  private lastTick = 0;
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
  /** By the number of a named channel. Those that ended are in another list. */
  private readonly receipts = new Map<number, Receipts>();
  private readonly endedReceipts = new Map<number, Receipts>();
  /** Who uses a named channel, by its number. Nobody else gets its messages then. */
  private readonly readers = new Map<number, Set<(msg: InboundChannelMessage) => void>>();
  private readonly meetingPass: Uint8Array | null;
  private refusal: MeetingRefusal | null = null;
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
    this.meetingPass = options.meetingPass ? readPass(options.meetingPass) : null;
    this.wsFactory = options.webSocketFactory ?? defaultWebSocketFactory;
    this.reconnectBaseMs = options.reconnectBaseMs ?? 250;
    this.reconnectMaxMs = options.reconnectMaxMs ?? 5_000;
    this.relayBytesPerSecond = options.relayBytesPerSecond ?? RELAY_BYTES_PER_SECOND;
    const [least, most] = RELAY_BYTES_RANGE;
    if (!(this.relayBytesPerSecond >= least && this.relayBytesPerSecond <= most)) {
      throw new Error(`relayBytesPerSecond must be from ${least} to ${most}`);
    }

    this.tickMs = options.tickIntervalMs ?? 100;
    this.tickTimer = setInterval(() => {
      if (!this.closed) {
        this.pumpTick();
        this.lookAfterLegs();
      }
    }, this.tickMs);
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
    if (options.managedOwnerCard && (!options.secretHex || !options.meetingEndpoint)) {
      throw new Error("managedOwnerCard requires a saved secret and meetingEndpoint");
    }
    const mesh = LeyNetMesh.create(options.wasm, {
      secretHex: options.secretHex || generateIdentity(options.wasm).secret_hex,
      appNamespace: options.appNamespace,
      appDomainHex: options.appDomainHex,
      contacts: options.contacts,
      defaultChannelProfile: options.defaultChannelProfile,
    });
    let client: LeyNetWebClient | undefined;
    try {
      const owner = options.managedOwnerCard
        ? mesh.pinOwner({ name: "Owner", card: options.managedOwnerCard })
        : undefined;
      client = new LeyNetWebClient(options.wasm, mesh, mesh.card.slice("lyn1-".length), options);
      client.managedOwnerId = owner;
      if (owner) client.connectPeer(owner);
      return client;
    } catch (err) {
      if (client) client.close();
      else mesh.destroy();
      throw err;
    }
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

  /**
   * Why the meeting point did not let this client in the last time, or null. It tries
   * again about every minute. Until then only a direct path can connect it.
   */
  get meetingRefusal(): MeetingRefusal | null {
    return this.refusal;
  }

  /** Register a direct datagram carrier (e.g. {@link WebRTCDataChannelCarrier}). */
  registerCarrier(carrier: DatagramCarrier): () => void {
    this.requireBilateralMode();
    const unsub = carrier.onDatagram((peerId, datagram) => {
      if (this.closed) return;
      const leg = this.legs.get(peerId);
      if (leg) leg.directAt = performance.now();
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
    this.requireBilateralMode();
    return this.mesh.addContact(contact);
  }

  /** Remove a peer contact, end its channels and close any active relay leg for it. */
  removeContact(peerId: string): boolean {
    this.requireBilateralMode();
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

  /**
   * Messages, files, services and updates with this contact, like `network.peer(id)`
   * in the native application API. They need no scope and no channel ID.
   */
  peer(peerId: string): Peer {
    return new Peer(this, peerId);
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
   *
   * This is for raw channels. What arrives on a named channel goes only to the
   * {@link NamedChannel}, service or transfer that uses it. If you use one from
   * {@link openNamedChannel} yourself, pass a `filter` for its number and scope 0.
   */
  onMessage(handler: (msg: InboundChannelMessage) => void, filter?: MessageFilter): () => void {
    this.messageListeners.set(handler, filter);
    return () => {
      this.messageListeners.delete(handler);
    };
  }

  /**
   * Subscribe to structured protocol events (`channel_opened`, `channel_reset`, etc.).
   * What arrived at the peer is not among them, see {@link delivered}.
   */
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
    this.requireBilateralMode();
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

    const { reserveFrame } = offerer;
    const url = endpointToWebSocketUrl(endpoint, doorOf(reserveFrame));
    const ws = this.wsFactory(url);
    ws.binaryType = "arraybuffer";
    const queue = createBinarySocketQueue(ws);

    try {
      await queue.waitOpen(Math.min(timeoutMs, 10_000));
      ws.send(withPass(reserveFrame, this.meetingPass, url));
      const reserveReply = await queue.nextMessage(Math.min(timeoutMs, 10_000));
      const turnedAway = readRefusal(reserveReply);
      if (turnedAway) throw refusalError(turnedAway);
      const reserved = offerer.step(reserveReply);
      if (reserved.status !== "reserved") {
        throw new Error(`unexpected reserve response: ${reserved.status}`);
      }
      const formatted = formatPairCode(this.wasm, endpoint, reserved.code);

      let settled = false;
      let cancelled = false;
      // Whoever has proved the code hears it if nothing comes of it.
      let refusal: Uint8Array | null = null;
      const cleanup = () => {
        if (settled) return;
        settled = true;
        if (refusal) {
          try {
            ws.send(refusal);
          } catch {
            // It has left already.
          }
        }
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
                // The other device does not wait forever. If it leaves meanwhile, an
                // answer comes too late, and nobody may believe that it worked.
                const approved = await queue.untilClosed(
                  options.onApprove(result),
                  () =>
                    new Error(
                      cancelled
                        ? "pairing offer cancelled"
                        : "the other device has stopped waiting, so create a new code",
                    ),
                );
                if (!approved) {
                  refusal = offerer.refuse();
                  throw new Error("pairing rejected by application");
                }
              }
              const proof = offerer.confirm();
              if (options.autoAddContact !== false) {
                this.addContact({
                  name: options.contactName ?? `Peer ${result.peerId.slice(-4)}`,
                  card: result.peerCard,
                  access: options.access ?? "full",
                });
                for (const scope of options.grantScopes ?? []) {
                  this.mesh.grantScope(result.peerId, scope);
                }
              }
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
          try {
            refusal = offerer.refuse();
          } catch {
            // Nobody waits for an approval.
          }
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
    this.requireBilateralMode();
    const parsed = parsePairCode(this.wasm, codeOrDeepLink);
    const result = await this.claimPairing(
      parsed,
      parsed.endpoint,
      options.purpose ?? 0,
      options.timeoutMs,
    );
    this.requireBilateralMode();
    this.meetingEndpoint ??= parsed.endpoint;
    if (options.autoAddContact !== false) {
      this.addContact({
        name: options.contactName ?? `Peer ${result.peerId.slice(-4)}`,
        card: result.peerCard,
        access: options.access ?? "full",
      });
      for (const scope of options.grantScopes ?? []) this.mesh.grantScope(result.peerId, scope);
    }
    return result;
  }

  /** Claim an invitation from a native application owner and start following its roster. */
  async joinManagedNetwork(
    codeOrDeepLink: string,
    options: JoinManagedNetworkOptions = {},
  ): Promise<PairingResult> {
    this.requireBilateralMode();
    if (this.legs.size || this.carriers.size || this.status().peers.length) {
      throw new Error("managed enrollment requires a fresh client");
    }
    const parsed = parsePairCode(this.wasm, codeOrDeepLink);
    const endpoint = options.meetingEndpoint ?? this.meetingEndpoint ?? parsed.endpoint;
    this.joiningManaged = true;
    try {
      // Native application enrollment uses purpose 2.
      const result = await this.claimPairing(parsed, endpoint, 2, options.timeoutMs);
      this.managedOwnerId = this.mesh.pinOwner({ name: "Owner", card: result.peerCard });
      this.meetingEndpoint = endpoint;
      this.connectPeer(result.peerId);
      return result;
    } finally {
      this.joiningManaged = false;
    }
  }

  private requireBilateralMode(): void {
    if (this.closed) throw new Error("LeyNetWebClient is closed");
    if (this.managedOwnerId || this.joiningManaged) {
      throw new Error("the managed owner controls the roster and transport");
    }
  }

  private async claimPairing(
    parsed: ReturnType<typeof parsePairCode>,
    endpoint: string,
    purpose: number,
    timeoutMs = 30_000,
  ): Promise<PairingResult> {
    const deadline = Date.now() + timeoutMs;

    const joiner = PairingJoiner.create(this.wasm, {
      localPublicKeyHex: this.publicKeyHex,
      appDomainHex: this.appDomainHex,
      purpose,
      code: parsed.digits,
    });

    const { registrationFrame } = joiner;
    let ws: WebSocketLike | undefined;
    let queue: BinarySocketQueue | undefined;

    try {
      ws = this.wsFactory(endpointToWebSocketUrl(endpoint, doorOf(registrationFrame)));
      ws.binaryType = "arraybuffer";
      queue = createBinarySocketQueue(ws);
      await queue.waitOpen(Math.min(timeoutMs, 10_000));
      // Whoever enters a code needs no pass.
      ws.send(registrationFrame);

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
          return {
            peerCard: step.peerCard,
            peerId: step.peerId,
            peerPublicKeyHex: step.peerPublicKeyHex,
            appSecretHex: step.appSecretHex,
          };
        }
      }
    } finally {
      queue?.close();
      try {
        ws?.close(1000, "done");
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
    if ((this.managedOwnerId || this.joiningManaged) && peerId !== this.managedOwnerId) {
      throw new Error("use the managed owner's connection to reach members");
    }
    const endpoint = endpointOverride ?? this.meetingEndpoint;
    if (!endpoint) {
      throw new Error("connectPeer requires a meetingEndpoint");
    }
    this.connectRelayLeg(peerId, endpoint);
  }

  private connectRelayLeg(peerId: string, endpoint: string): void {
    const existing = this.legs.get(peerId);
    if (existing && !existing.stopped && existing.endpoint === endpoint) {
      return;
    }
    this.disconnectPeer(peerId);
    const leg: RelayLeg = {
      peerId,
      endpoint,
      ws: null,
      pacer: new RelayPacer(
        this.relayBytesPerSecond,
        (datagram) => {
          if (leg.phase !== "forwarding" || leg.ws?.readyState !== WS_OPEN) return;
          try {
            leg.ws.send(datagram);
          } catch {
            // Relay disconnect handler will trigger reconnect.
          }
        },
        () => this.loseRelay(leg),
      ),
      phase: "connecting",
      since: performance.now(),
      relayedAt: Number.NEGATIVE_INFINITY,
      directAt: Number.NEGATIVE_INFINITY,
      preForwardQueue: [],
      reconnectAttempts: 0,
      reconnectTimer: null,
      stopped: false,
    };
    this.legs.set(peerId, leg);
    try {
      this.openRelayLeg(leg);
    } catch (err) {
      // For example a page with https that may not use ws. A later call tries again.
      this.disconnectPeer(peerId);
      throw err;
    }
  }

  /** Stop and close the `/v1/meet` relay leg for `peerId`. */
  disconnectPeer(peerId: string): void {
    const leg = this.legs.get(peerId);
    if (!leg) return;
    leg.stopped = true;
    leg.phase = "closed";
    leg.pacer.clear();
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
    this.lastTick = performance.now();
    const summary = this.mesh.tick(nowMs);
    this.emitEvents(summary.events);
    if (summary.meeting_peers) this.syncMeetingPeers(summary.meeting_peers);
    this.flushOutbound();
    this.drainInboundMessages();
  }

  private syncMeetingPeers(peers: string[]): void {
    const owner = this.managedOwnerId;
    if (!owner) return;
    const endpoint = this.legs.get(owner)?.endpoint;
    if (!endpoint) return;
    const wanted = new Set(peers);
    for (const peerId of this.legs.keys()) {
      if (peerId !== owner && !wanted.has(peerId)) this.disconnectPeer(peerId);
    }
    for (const peerId of wanted) {
      try {
        this.connectRelayLeg(peerId, endpoint);
      } catch (err) {
        reportHandlerError(err);
      }
    }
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
        if (this.refusal && !this.isPeerLive(peerId)) throw refusalError(this.refusal);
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

  /**
   * Open a channel of the native application API and return its channel ID. Its
   * scope is 0. {@link peer} does this for you, and waits until it is ready.
   */
  openNamedChannel(options: OpenNamedChannelOptions): number {
    if (this.closed) {
      throw new Error("LeyNetWebClient is closed");
    }
    const { channel_id: channelId } = this.mesh.openNamedChannel(options);
    const { peerId } = options;
    this.openChannels.set(`${peerId}:0:${channelId}`, { peerId, scope: 0, channelId });
    this.receipts.set(channelId, new Receipts());
    return channelId;
  }

  /** How many messages were sent on a named channel. */
  messagesSent(channelId: number): number {
    return this.receiptsOf(channelId)?.sent ?? 0;
  }

  /**
   * Resolves once so many messages of a named channel have arrived, or all that
   * were sent so far. Rejects with `delivery_uncertain` if the channel ends before
   * that. You can still ask after the end, for the last 1024 channels. Nobody
   * confirms the updates of an unreliable kind.
   */
  delivered(channelId: number, messages = this.messagesSent(channelId)): Promise<void> {
    return this.receiptsOf(channelId)?.settled(messages) ?? Promise.reject(uncertain());
  }

  private receiptsOf(channelId: number): Receipts | undefined {
    return this.receipts.get(channelId) ?? this.endedReceipts.get(channelId);
  }

  /**
   * @internal Wait before the next attempt to send, for `ms` at most. A named
   * channel has room again when messages arrive. That does not depend on timers,
   * which hidden pages may get only once a minute.
   */
  pause(scope: number, channelId: number, ms: number): Promise<void> {
    const wakers = scope === 0 ? this.receipts.get(channelId)?.wakers : undefined;
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        wakers?.delete(done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      wakers?.add(done);
    });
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
    if (options.streamId !== undefined || scope === 0) {
      streamId = options.streamId ?? 1;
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
    const receipts = scope === 0 ? this.receipts.get(channelId) : undefined;
    if (receipts) receipts.sent += 1;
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

  /**
   * @internal Use a named channel, beginning with the messages that it has got so
   * far. Until all who do so have stopped, nobody else gets its messages.
   */
  readNamedChannel(channelId: number, reader: (msg: InboundChannelMessage) => void): () => void {
    const readers = this.readers.get(channelId) ?? new Set();
    this.readers.set(channelId, readers.add(reader));
    const own = (msg: InboundChannelMessage) => msg.scope === 0 && msg.channelId === channelId;
    const early = this.unread.filter(own);
    if (early.length > 0) this.purgeUnread(own);
    early.forEach(reader);
    return () => {
      readers.delete(reader);
      if (readers.size === 0 && this.readers.get(channelId) === readers) {
        this.readers.delete(channelId);
      }
    };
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
   * already took them. Those of named channels are left out as described there.
   */
  nextMessage(filter?: MessageFilter, timeoutMs = 15_000): Promise<InboundChannelMessage> {
    const index = this.unread.findIndex((msg) => wants(filter, msg));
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
      const timer = startTimer(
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

  /** Gracefully close a channel and flush its `CLOSE` frame. */
  closeChannel(peerId: string, scope: number, channelId: number): void {
    const key = `${peerId}:${scope}:${channelId}`;
    // A named channel can have ended already, and everybody knows.
    if (scope === 0 && !this.openChannels.has(key)) return;
    this.nextStreamByChannel.delete(key);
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
    // The goodbyes do not wait behind data that nobody will confirm any more.
    for (const leg of this.legs.values()) leg.pacer.finish();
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
    this.readers.clear();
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

    const enter = (phase: RelayLeg["phase"]) => {
      leg.phase = phase;
      leg.since = performance.now();
    };
    enter("connecting");
    const url = endpointToWebSocketUrl(leg.endpoint, doorOf(regFrame));
    const ws = this.wsFactory(url);
    ws.binaryType = "arraybuffer";
    leg.ws = ws;

    const onOpen = () => {
      if (leg.stopped || leg.ws !== ws) return;
      enter("opening");
      try {
        ws.send(withPass(regFrame, this.meetingPass, url));
      } catch {
        ws.close();
      }
    };

    const onMessage = (event: unknown) => {
      if (leg.stopped || leg.ws !== ws) return;
      const raw = (event as { data?: unknown })?.data;
      void eventDataToBytes(raw).then((bytes) => {
        if (!bytes || leg.stopped || leg.ws !== ws) return;
        leg.pacer.heard();
        if (leg.phase === "opening" || leg.phase === "waiting") {
          if (bytes.byteLength === 1 && bytes[0] === 1) {
            enter("waiting");
            return;
          }
          if (bytes.byteLength === 1 && bytes[0] === 2) {
            enter("forwarding");
            leg.reconnectAttempts = 0;
            this.refusal = null;
            for (const frame of leg.preForwardQueue.splice(0)) leg.pacer.send(frame);
            this.pumpTick();
            return;
          }
          const refusal = readRefusal(bytes);
          if (refusal) {
            this.refusal = refusal;
            this.loseRelay(leg, REFUSED_PAUSE_MS);
            return;
          }
          ws.close(1002, "unexpected control frame");
          return;
        }
        if (leg.phase === "forwarding") {
          if (bytes.byteLength === ECHO_BYTES) {
            leg.pacer.echoed(bytes);
            return;
          }
          leg.relayedAt = performance.now();
          this.handleInboundDatagram(leg.peerId, bytes);
        }
      });
    };

    const onClose = () => {
      if (leg.ws === ws) this.loseRelay(leg);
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

  /** This connection is over, whether the browser knows that already or not. */
  private loseRelay(leg: RelayLeg, pauseMs = 0): void {
    const { ws } = leg;
    leg.ws = null;
    leg.pacer.clear();
    leg.preForwardQueue.length = 0;
    if (this.managedOwnerId && ws && leg.phase === "forwarding") {
      this.emitEvents(this.mesh.resetPeerPath(leg.peerId));
    }
    if (!leg.stopped && !this.closed) {
      leg.phase = "connecting";
      this.scheduleReconnect(leg, pauseMs);
    }
    try {
      ws?.close();
    } catch {
      // Ignore close errors.
    }
  }

  /** Find connections that have died without a word, for example with their network. */
  private lookAfterLegs(): void {
    const now = performance.now();
    for (const leg of this.legs.values()) {
      if (!leg.ws || leg.phase === "closed") continue;
      if (leg.phase === "forwarding") leg.pacer.look();
      else if (now - leg.since >= PATIENCE_MS[leg.phase]) this.loseRelay(leg);
    }
  }

  private scheduleReconnect(leg: RelayLeg, pauseMs = 0): void {
    if (leg.stopped || this.closed || leg.reconnectTimer !== null) return;
    const backoff = Math.min(
      this.reconnectBaseMs * 2 ** Math.min(leg.reconnectAttempts, 6),
      this.reconnectMaxMs,
    );
    leg.reconnectAttempts += 1;
    leg.reconnectTimer = setTimeout(() => {
      leg.reconnectTimer = null;
      try {
        this.openRelayLeg(leg);
      } catch (err) {
        // It worked before, so it may work again.
        reportHandlerError(err);
        this.scheduleReconnect(leg);
      }
    }, pauseMs + backoff);
  }

  private handleInboundDatagram(peerId: string, datagram: Uint8Array): void {
    if (this.closed) return;
    try {
      const summary = this.mesh.ingestDatagram(datagram, peerId);
      this.emitEvents(summary.events);
      this.flushOutbound();
      this.drainInboundMessages();
      // Timers of a hidden page are late. News from the peer are not.
      this.legs.get(peerId)?.pacer.flush();
      if (performance.now() - this.lastTick >= this.tickMs) this.pumpTick();
    } catch {
      // Fail closed on unauthenticated or malformed datagrams without crashing the loop.
    }
  }

  private flushOutbound(): void {
    const batch = this.mesh.drainOutbound();
    for (const dgram of batch) {
      const leg = this.legs.get(dgram.peerId);
      let delivered = false;
      // Prefer any ready direct carrier (e.g. WebRTC RTCDataChannel) first.
      for (const carrier of this.carriers.keys()) {
        if (carrier.isReady(dgram.peerId) && carrier.send(dgram.peerId, dgram.bytes)) {
          // The peer can notice first that the path is dead. Then its datagrams come
          // over the relay, and the answers have to take the same way.
          const detour = leg !== undefined && leg.relayedAt - leg.directAt >= DETOUR_MS;
          delivered = !detour && !carrier.isDoubtful?.(dgram.peerId);
          break;
        }
      }
      if (delivered) continue;
      // Fall back to the bilateral `/v1/meet` WebSocket relay leg.
      if (leg && leg.phase === "forwarding" && leg.ws && leg.ws.readyState === WS_OPEN) {
        leg.pacer.send(dgram.bytes);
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
    const readers = msg.scope === 0 ? this.readers.get(msg.channelId) : undefined;
    if (readers) {
      for (const reader of [...readers]) {
        try {
          reader(msg);
        } catch (err) {
          reportHandlerError(err);
        }
      }
      return;
    }
    let taken = false;
    for (const [listener, filter] of this.messageListeners) {
      try {
        if (!wants(filter, msg)) continue;
        taken = true;
        listener(msg);
      } catch (err) {
        reportHandlerError(err);
      }
    }
    const waiterIdx = this.nextMessageWaiters.findIndex((waiter) => wants(waiter.filter, msg));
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

  /** What has arrived until now is still known afterwards. */
  private endReceipts(channelId: number): void {
    const receipts = this.receipts.get(channelId);
    if (!receipts) return;
    this.receipts.delete(channelId);
    this.endedReceipts.set(channelId, receipts);
    if (this.endedReceipts.size > MAX_ENDED_CHANNELS) {
      this.endedReceipts.delete(this.endedReceipts.keys().next().value!);
    }
    receipts.end();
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
      } else if (event.type === "messages_delivered") {
        this.receipts.get(event.channel_id)?.confirm(event.count);
        continue;
      } else if (event.type !== "stream_cancelled") {
        if (event.type === "channel_failed" && event.error === "denied") {
          this.purgeUnread((msg) =>
            msg.peerId === event.peer_id && msg.scope === event.scope && msg.channelId === event.channel_id,
          );
        }
        this.openChannels.delete(key);
        this.nextStreamByChannel.delete(key);
        if (event.scope === 0) this.endReceipts(event.channel_id);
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
  /** Waits for this work, but fails as soon as the connection has ended. */
  untilClosed<T>(work: T | Promise<T>, reason: () => Error): Promise<T>;
  close(): void;
}

function createBinarySocketQueue(ws: WebSocketLike): BinarySocketQueue {
  const buffered: Uint8Array[] = [];
  const waiters: Array<{
    resolve: (msg: Uint8Array) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout> | undefined;
  }> = [];
  const onEnd = new Set<() => void>();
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
    for (const tell of onEnd) tell();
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
        const timer = startTimer(() => {
          const idx = waiters.findIndex((w) => w.timer === timer);
          if (idx >= 0) waiters.splice(idx, 1);
          reject(new Error("timed out waiting for /v1/meet message"));
        }, timeoutMs);
        waiters.push({ resolve, reject, timer });
      });
    },
    async untilClosed<T>(work: T | Promise<T>, reason: () => Error): Promise<T> {
      let tell = () => {};
      const ended = new Promise<never>((_, reject) => {
        tell = () => reject(reason());
        onEnd.add(tell);
      });
      if (closedErr) tell();
      try {
        const result = await Promise.race([ended, work]);
        // It can be about to end, and nothing would arrive any more.
        if (closedErr || ws.readyState !== WS_OPEN) throw reason();
        return result;
      } finally {
        onEnd.delete(tell);
      }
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

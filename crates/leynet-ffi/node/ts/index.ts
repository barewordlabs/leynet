/**
 * `@barewordlabs/leynet` — Zero-dependency Node.js native C Node-API + strict TypeScript/ESM
 * bindings for LeyNet's application FFI (`crates/leynet-ffi/include/leynet.h`).
 */

import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// ---------------------------------------------------------------------------
// Enums matching crates/leynet-ffi/include/leynet.h
// ---------------------------------------------------------------------------

/** Canonical ABI status codes matching `LeyNetStatus` in `leynet.h`. */
export enum Status {
  OK = 0,
  INVALID_ARGUMENT = 1,
  CONFIGURATION = 2,
  AUTHENTICATION = 3,
  UNAVAILABLE = 4,
  STATE = 5,
  DENIED = 6,
  CAPACITY = 7,
  NO_ROUTE = 8,
  PACKET = 9,
  TIMEOUT = 10,
  EMPTY = 11,
  IO = 12,
  INTERNAL = 13,
  DELIVERY_UNCERTAIN = 14,
  EXPIRED = 15,
  CANCELLED = 16,
  SUPERSEDED = 17,
}

/** Member permission levels matching `leynet.h`. */
export enum Access {
  FULL = 0,
  SERVICES = 1,
  PACKETS = 2,
}

/** Resource budget profiles matching `leynet.h`. */
export enum DeploymentProfile {
  DESKTOP = 0,
  CONSTRAINED = 1,
  MOBILE = 2,
  SERVER = 3,
}

/** Key protection levels matching `leynet.h`. */
export enum KeyProtection {
  SOFTWARE = 0,
  WRAPPED = 1,
  DELEGATED = 2,
  HARDWARE = 3,
}

/** Message delivery modes matching `leynet.h`. */
export enum Delivery {
  ORDERED = 0,
  DATAGRAM = 1,
  SEQUENCED = 2,
  LATEST = 3,
}

/** Channel scheduling priorities matching `leynet.h`. */
export enum Priority {
  NORMAL = 0,
  BACKGROUND = 1,
  INTERACTIVE = 2,
}

/** Network lifecycle operations matching `leynet.h`. */
export enum Lifecycle {
  SUSPEND = 0,
  RESUME = 1,
  REBIND = 2,
}

/** Transfer control commands matching `leynet.h`. */
export enum TransferCommand {
  PAUSE = 0,
  RESUME = 1,
  CANCEL = 2,
}

/** Channel kind values passed to `ExtensionsOptions.allow`. */
export enum ChannelKind {
  MESSAGES = 0,
  SERVICE = 1,
  STREAM = 2,
  FILE = 3,
  DATAGRAM = 4,
  SEQUENCED = 5,
  LATEST = 6,
  RPC = 7,
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

interface NativeErrorShape {
  message?: unknown;
  status?: unknown;
  statusName?: unknown;
  detail?: unknown;
}

/**
 * Error thrown or rejected when a LeyNet native FFI call fails.
 *
 * `detail` comes directly from `leynet_last_error()` and is always redacted:
 * it never contains keys, invitation codes, or private payloads.
 */
export class LeyNetError extends Error {
  readonly status: Status;
  readonly statusName: string;
  readonly detail: string;

  constructor(status: Status | number, statusName: string, detail = "") {
    const message = detail
      ? `LeyNet error [${statusName} (${status})]: ${detail}`
      : `LeyNet error [${statusName} (${status})]`;
    super(message);
    this.name = "LeyNetError";
    this.status = status as Status;
    this.statusName = statusName;
    this.detail = detail;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

function toLeyNetError(err: unknown): LeyNetError {
  if (err instanceof LeyNetError) {
    return err;
  }
  if (typeof err === "object" && err !== null) {
    const shape = err as NativeErrorShape;
    if (typeof shape.status === "number") {
      const name = typeof shape.statusName === "string" ? shape.statusName : "unknown";
      const detail = typeof shape.detail === "string" ? shape.detail : "";
      return new LeyNetError(shape.status, name, detail);
    }
    if (typeof shape.message === "string") {
      return new LeyNetError(Status.INTERNAL, "internal", shape.message);
    }
  }
  return new LeyNetError(Status.INTERNAL, "internal", String(err));
}

function syncCall<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    throw toLeyNetError(err);
  }
}

async function asyncCall<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    throw toLeyNetError(err);
  }
}

// ---------------------------------------------------------------------------
// Native addon binding interface & loader
// ---------------------------------------------------------------------------

type NativeHandle = object;

interface NativeChannelOpenOptions {
  peer: string;
  name: string;
  stream?: number;
  ttlMs?: number;
  timeoutMs?: number;
  mode?: number;
  priority?: number;
  service?: boolean;
  passive?: boolean;
}

interface NativeTransferOptions {
  peer?: string | null;
  name?: string | null;
  path: string;
  key?: string | null;
  limit?: number | bigint;
  receive?: boolean;
  attempts?: number;
  reconcile?: boolean;
  control?: NativeHandle | null;
}

interface NativeNetworkCreateOptions {
  secret32: Uint8Array;
  namespace: string;
  directory?: string | null;
  meeting?: string | null;
  configJson?: string | null;
  profile?: number;
  wrapped?: boolean;
  requireProtection?: number;
}

interface NativeNetworkOpenOptions {
  secret32?: Uint8Array | null;
  keyStore?: KeyStoreOptions | null;
  extensions?: ExtensionsOptions | null;
  networkIo?: NetworkIoOptions | null;
  namespace: string;
  directory?: string | null;
  meeting?: string | null;
  configJson?: string | null;
  profile?: number;
  wrapped?: boolean;
  requireProtection?: number;
}

interface NativeAddon {
  version(): string;
  activeCallbackCount(): number;
  statusName(status: number): string;
  codeFormat(code: string, format: number): string;

  networkCreate(options: NativeNetworkCreateOptions): NativeHandle;
  networkOpen(options: NativeNetworkOpenOptions): Promise<NativeHandle>;
  keyStoreCheck(keyStore: KeyStoreOptions, salts?: readonly Uint8Array[] | null): Promise<void>;
  networkOwner(net: NativeHandle): string | null;
  networkSnapshot(net: NativeHandle): string;
  networkHealth(net: NativeHandle): Promise<string>;
  networkDiagnostics(net: NativeHandle): string;
  networkPressure(net: NativeHandle): string;
  networkContactCard(net: NativeHandle): string;
  networkCancelInvite(net: NativeHandle): Promise<void>;
  networkFree(net: NativeHandle): void;

  channelPeer(ch: NativeHandle): string;
  channelStats(ch: NativeHandle): string;
  channelFree(ch: NativeHandle): void;

  listenerOpen(net: NativeHandle, name: string, peerIds: string | null): NativeHandle;
  listenerFree(listener: NativeHandle): void;

  serviceFree(service: NativeHandle): void;

  callPeer(call: NativeHandle): string;
  callCancel(call: NativeHandle): void;
  callFree(call: NativeHandle): void;

  eventsOpen(net: NativeHandle): NativeHandle;
  eventsFree(events: NativeHandle): void;
  contactValidate(card: string): boolean;
  networkRevoked(net: NativeHandle): string;
  networkPending(net: NativeHandle): string;
  networkUnresolved(net: NativeHandle): Promise<string>;
  networkInventory(net: NativeHandle): Promise<string>;
  networkResources(net: NativeHandle): Promise<string>;
  networkAllowReenrollment(net: NativeHandle, peerId: string): Promise<void>;
  networkBindDevice(
    net: NativeHandle,
    account: string,
    peerId: string,
    delegate?: boolean,
  ): Promise<void>;
  networkAccountPeer(net: NativeHandle, account: string): string;
  networkDevices(net: NativeHandle, account: string): string;
  networkConnectivity(net: NativeHandle, peerId: string, kind?: number): string;
  networkPeerLimits(
    net: NativeHandle,
    peerId: string,
    channelKinds: number,
    bytesPerSecond: number,
  ): void;
  networkRateLimit(net: NativeHandle, bytesPerSecond: number): void;
  networkSetOnDemand(net: NativeHandle, enabled: boolean): void;
  networkPathPreferences(
    net: NativeHandle,
    allowed: number,
    metered: number,
    lowPower: boolean,
    history: number,
    primary: number,
    carrier: number,
    direct: number,
  ): void;
  networkConditions(
    net: NativeHandle,
    generation: number | bigint,
    metered: number,
    flags: number,
    background: number,
    normal: number,
    interactive: number,
    channelKinds: number,
  ): void;
  networkInterests(net: NativeHandle, pairs: string): Promise<void>;
  networkArchiveLimit(net: NativeHandle, limit: number): Promise<void>;
  networkDiscoveryGeneration(net: NativeHandle): number;
  networkValidateDiscovery(
    net: NativeHandle,
    generation: number | bigint,
    devicesJson: string,
  ): void;
  networkAnnounce(net: NativeHandle, name: string, destination: string): Promise<void>;
  networkInject(net: NativeHandle, layer: number, data: Uint8Array): void;
  networkRead(net: NativeHandle): { layer: number; data: Uint8Array } | null;
  groupOpen(net: NativeHandle, peerIds: string, name: string): Promise<NativeHandle>;
  groupFree(group: NativeHandle): void;
  topicLag(topic: NativeHandle): string;
  topicEvict(topic: NativeHandle, reader: string): Promise<void>;
  topicFree(topic: NativeHandle): void;
  subscriberAcknowledge(sub: NativeHandle, position: number | bigint): Promise<void>;
  subscriberFree(sub: NativeHandle): void;
  approvalFree(approval: NativeHandle): void;
  recoveryWatchOpen(net: NativeHandle): NativeHandle;
  recoveryWatchCancel(watch: NativeHandle): void;
  recoveryWatchFree(watch: NativeHandle): void;
  recoveryStage(
    net: NativeHandle,
    key: string,
    peerIds: string,
    name: string,
    data: Uint8Array,
  ): Promise<void>;
  recoveryReconcile(
    net: NativeHandle,
    key: string,
    peerId: string,
    received: boolean,
  ): Promise<void>;
  recoveryAbandon(net: NativeHandle, key: string): Promise<void>;
  recoveryRetire(net: NativeHandle, key: string): Promise<void>;
  recoveryArchive(net: NativeHandle, key: string): Promise<void>;
  transferCreate(): NativeHandle;
  transferCommand(ctrl: NativeHandle, operation: number): void;
  transferProgress(ctrl: NativeHandle): string;
  transferFree(ctrl: NativeHandle): void;
  transportOpen(net: NativeHandle, count: number): NativeHandle;
  transportPath(
    tr: NativeHandle,
    index: number,
    mtu: number,
    rttMs: number,
    lossPerMille: number,
    metered: boolean,
  ): void;
  transportIngest(tr: NativeHandle, index: number, data: Uint8Array): void;
  transportEgress(tr: NativeHandle, index: number): { peer: string; data: Uint8Array } | null;
  transportFree(tr: NativeHandle): void;

  hostCreate(
    secret32: Uint8Array,
    configJson?: string | null,
    profilesJson?: string | null,
  ): NativeHandle;
  hostFree(host: NativeHandle): void;
  hostProfilesJson(host: NativeHandle): string;
  hostSnapshotJson(host: NativeHandle): string;
  hostStart(host: NativeHandle, optionsJson?: string | null): void;
  hostStop(host: NativeHandle): void;
  hostTrustContact(host: NativeHandle, contactJson: string): string;
  hostForgetPeer(host: NativeHandle, peerId: string): string;
  hostNearby(host: NativeHandle, peerId: string, endpoint: string | null): void;
  hostInject(host: NativeHandle, layer: number, data: Uint8Array): void;
  hostReadPacket(host: NativeHandle): { layer: number; data: Uint8Array } | null;
  hostGrantScope(host: NativeHandle, peerId: string, scope: number): void;
  hostRevokeScope(host: NativeHandle, peerId: string, scope: number): void;
  hostOpenChannel(host: NativeHandle, peerId: string, scope: number): NativeHandle;
  rawChannelPathRevision(ch: NativeHandle): number;
  rawChannelSend(ch: NativeHandle, frame: Uint8Array): void;
  rawChannelRecv(ch: NativeHandle, timeoutMs?: number): Promise<RawChannelEvent>;
  rawChannelFree(ch: NativeHandle): void;

  networkInvite(net: NativeHandle, access: number): Promise<string>;
  networkAccept(net: NativeHandle): Promise<string>;
  networkPair(net: NativeHandle, code: string): Promise<string>;
  networkSetMember(net: NativeHandle, peerId: string, name: string, access: number): Promise<void>;
  networkRevoke(net: NativeHandle, peerId: string): Promise<void>;
  networkForget(net: NativeHandle, peerId: string): Promise<void>;
  networkLifecycle(net: NativeHandle, operation: number): Promise<void>;
  networkMigrate(net: NativeHandle, networkIo: NetworkIoOptions): Promise<void>;
  networkShutdown(net: NativeHandle): Promise<void>;

  channelOpen(net: NativeHandle, options: NativeChannelOpenOptions): Promise<NativeHandle>;
  channelSend(
    ch: NativeHandle,
    data: Uint8Array,
    stream: number,
    timeoutMs: number,
  ): Promise<void>;
  channelQueue(ch: NativeHandle, data: Uint8Array, stream: number): Promise<void>;
  channelFlush(ch: NativeHandle, timeoutMs: number): Promise<void>;
  channelReceive(ch: NativeHandle, timeoutMs: number): Promise<ReceivedMessage>;

  listenerAccept(listener: NativeHandle, wait: boolean, timeoutMs: number): Promise<NativeHandle>;

  transferRun(net: NativeHandle, options: NativeTransferOptions): Promise<TransferReceipt>;

  serviceOpen(
    net: NativeHandle,
    peerId: string,
    name: string,
    listen: boolean,
    timeoutMs: number,
  ): Promise<NativeHandle>;
  serveOpen(net: NativeHandle, name: string, peerIds: string | null): Promise<NativeHandle>;
  serviceCall(service: NativeHandle, data: Uint8Array, timeoutMs: number): Promise<NativeHandle>;
  serviceAccept(service: NativeHandle, timeoutMs: number): Promise<NativeHandle>;

  callNext(call: NativeHandle): Promise<Uint8Array | null>;
  callReply(call: NativeHandle, data: Uint8Array | null, finish: boolean): Promise<void>;

  eventsNext(events: NativeHandle, timeoutMs: number): Promise<string>;

  networkReview(
    net: NativeHandle,
  ): Promise<{ card: string; access: number; handle: NativeHandle }>;
  approvalConfirm(
    approval: NativeHandle,
    threshold?: number,
    previous?: string | null,
  ): Promise<string>;
  networkReconcile(net: NativeHandle, peerId: string, timeoutMs?: number): Promise<void>;
  networkVote(
    net: NativeHandle,
    owner: string,
    card: string,
    access: number,
    previous?: string | null,
    timeoutMs?: number,
  ): Promise<void>;
  networkRetireOwner(net: NativeHandle, successor: string): Promise<void>;
  networkAssumeOwnership(net: NativeHandle, trustedDirectory: string): Promise<void>;
  networkFollowOwner(net: NativeHandle, previous: string, verifiedCard: string): Promise<void>;
  networkResumeSafe(net: NativeHandle, timeoutMs?: number): Promise<string>;
  networkDiscover(net: NativeHandle, bindAddress: string, timeoutMs?: number): Promise<string>;
  networkPairVerified(net: NativeHandle, code: string, deviceJson: string): Promise<string>;
  groupSend(group: NativeHandle, data: Uint8Array): Promise<string>;
  topicStart(
    net: NativeHandle,
    peerIds: string,
    name: string,
    epoch: number | bigint,
    directory: string,
  ): Promise<NativeHandle>;
  topicAdvance(topic: NativeHandle, peerIds: string, depth?: number): Promise<number>;
  subscriberOpen(
    net: NativeHandle,
    owner: string,
    name: string,
    epoch: number | bigint,
  ): Promise<NativeHandle>;
  subscriberPublish(sub: NativeHandle, writer: string, data: Uint8Array): Promise<number>;
  subscriberNext(sub: NativeHandle): Promise<TopicEntry | null>;
  subscriberReconcile(
    sub: NativeHandle,
    key: string,
    originalEpoch: number | bigint,
  ): Promise<number>;
  recoveryWait(watch: NativeHandle, timeoutMs?: number): Promise<boolean>;
  recoveryDeliver(
    net: NativeHandle,
    key: string,
    group?: NativeHandle | null,
  ): Promise<string>;
  serviceSubmit(
    service: NativeHandle,
    writer: string,
    data: Uint8Array,
    timeoutMs?: number,
  ): Promise<string>;
  serviceCommit(
    service: NativeHandle,
    sequence: number | bigint,
    data: Uint8Array,
    timeoutMs?: number,
  ): Promise<string>;
  callBegin(
    call: NativeHandle,
    directory: string,
  ): Promise<{ state: Uint8Array; command: Uint8Array } | null>;
  callCommit(call: NativeHandle, state: Uint8Array): Promise<void>;
}

let cachedAddon: NativeAddon | null = null;

function loadAddon(): NativeAddon {
  if (cachedAddon !== null) {
    return cachedAddon;
  }

  const req = createRequire(import.meta.url);
  const envPath = process.env["LEYNET_NODE_ADDON"];
  if (envPath) {
    if (!existsSync(envPath)) {
      throw new LeyNetError(
        Status.IO,
        "io",
        `LEYNET_NODE_ADDON does not point to an existing file: ${envPath}`,
      );
    }
    cachedAddon = req(envPath) as NativeAddon;
    return cachedAddon;
  }

  // Published packages hold one folder per platform. A local build.py run
  // writes straight into build/. Never search the working directory: that
  // would run native code from whatever folder the program was started in.
  const platform = `${process.platform}-${process.arch}`;
  const build = resolve(dirname(fileURLToPath(import.meta.url)), "..", "build");
  const candidates = [
    resolve(build, platform, "leynet_node.node"),
    resolve(build, "leynet_node.node"),
  ];

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      try {
        cachedAddon = req(candidate) as NativeAddon;
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        throw new LeyNetError(
          Status.IO,
          "io",
          `The native addon for ${platform} did not load. Linux needs glibc 2.35 or newer. ${reason}`,
        );
      }
      return cachedAddon;
    }
  }

  throw new LeyNetError(
    Status.IO,
    "io",
    `No native addon for ${platform}. Build one with crates/leynet-ffi/node/build.py from the LeyNet repository and set LEYNET_NODE_ADDON to its path.`,
  );
}

// ---------------------------------------------------------------------------
// Public data types
// ---------------------------------------------------------------------------

/**
 * Delegated or hardware-backed X25519 static key store (`LeyNetKeyStore`).
 * LeyNet waits for each answer: no promises, and no calls on the same network.
 * Can be an instance of a class. Its functions are called as its methods.
 */
export interface KeyStoreOptions {
  /** Return the 32-byte X25519 public key for root (`salt16 === null`) or a 16-byte salt. */
  publicKey: (salt16: Uint8Array | null) => Uint8Array;
  /** Verify `public32` matches the slot and return the 32-byte raw X25519 agreement output. */
  agree: (salt16: Uint8Array | null, public32: Uint8Array, peer32: Uint8Array) => Uint8Array;
  /** Set `true` only if private keys cannot leave hardware protection. */
  hardware?: boolean;
}

/**
 * Custom application storage and channel-policy callbacks (`LeyNetExtensions`).
 * LeyNet waits for each answer: no promises, and no calls on the same network.
 * Can be an instance of a class. Its functions are called as its methods.
 */
export interface ExtensionsOptions {
  /** Load the stored profile record, or `null` when absent. Must be paired with `commit`. */
  load?: () => Uint8Array | null | undefined;
  /** Atomically persist the profile record. Return `true` on success. */
  commit?: (data: Uint8Array) => boolean;
  /** Optional additional per-channel policy filter invoked on new opens. */
  allow?: (peerId: string, name: string, kind: ChannelKind | number) => boolean;
  /** Optional member directory cache loader. Must be paired with `commitDirectory` and `load`/`commit`. */
  loadDirectory?: () => Uint8Array | null | undefined;
  /** Optional member directory cache writer. Return `true` on success. */
  commitDirectory?: (data: Uint8Array) => boolean;
}

/**
 * Interface-scoped socket & DNS provider callbacks (`LeyNetNetworkIo`).
 * LeyNet waits for each answer: no promises, and no calls on the same network.
 * Can be an instance of a class. Its functions are called as its methods.
 */
export interface NetworkIoOptions {
  /** Return `true` while this network generation remains valid. */
  valid: () => boolean;
  /** Resolve `host:port` to `"ip:port"` entries (array or newline-separated string). */
  resolve: (host: string, port: number) => readonly string[] | string;
  /** Bind a UDP socket on `localAddr` and return an owned OS fd/SOCKET (or `-1` on error). */
  bindUdp: (localAddr: string) => number;
  /** Connect a TCP socket to `remoteAddr` within `timeoutMs` and return an owned OS fd/SOCKET (or `-1`). */
  connectTcp: (remoteAddr: string, timeoutMs: number) => number;
  /** Optional local IPv4 address string for direct-path hints. */
  localIpv4?: () => string | null | undefined;
  /** Optional local IPv6 address string for direct-path hints. */
  localIpv6?: () => string | null | undefined;
}

export interface NetworkOptions {
  secret32: Uint8Array;
  namespace: string;
  directory?: string;
  meeting?: string;
  config?: string | Record<string, unknown>;
  profile?: DeploymentProfile;
  wrapped?: boolean;
  requireProtection?: KeyProtection;
}

export interface NetworkOpenOptions {
  secret32?: Uint8Array;
  keyStore?: KeyStoreOptions;
  extensions?: ExtensionsOptions;
  networkIo?: NetworkIoOptions;
  namespace: string;
  directory?: string;
  meeting?: string;
  config?: string | Record<string, unknown>;
  profile?: DeploymentProfile;
  wrapped?: boolean;
  requireProtection?: KeyProtection;
}

export interface ChannelOpenOptions {
  delivery?: Delivery;
  priority?: Priority;
  ttlMs?: number;
  passive?: boolean;
  timeoutMs?: number;
}

export interface TransferOptions {
  key?: string;
  attempts?: number;
  reconcile?: boolean;
  control?: TransferControl;
}

export interface TopicEntry {
  position: number;
  author: string;
  sequence: number;
  data: Uint8Array;
}

export interface PathPreferencesOptions {
  allowed?: number;
  metered?: number;
  lowPower?: boolean;
  history?: number;
  primary?: number;
  carrier?: number;
  direct?: number;
}

export interface NetworkConditionsOptions {
  generation: number | bigint;
  metered?: number;
  flags?: number;
  background?: number;
  normal?: number;
  interactive?: number;
  channelKinds?: number;
}

export interface ReceivedMessage {
  stream: number;
  data: Uint8Array;
}

export interface TransferReceipt {
  bytes: number;
  resumedFrom: number;
  sha256: Uint8Array;
  sha256Hex: string;
}

export interface NetworkSnapshot {
  id: string;
  owner: boolean | null;
  running: boolean;
  reconnecting: boolean;
  inviting: boolean;
  forwarded: number;
  dropped: number;
  peers: Array<{
    id: string;
    name: string;
    state: string;
    access: string;
    online: boolean;
    relayed: boolean;
    path_revision: number;
    latency_ms: number | null;
  }>;
  directory: {
    state: string;
    remaining_seconds?: number | null;
  };
  [key: string]: unknown;
}

export interface HealthReport {
  state: string;
  summary: string;
  devices: number;
  online: number;
  relayed: number;
  offline: {
    window_seconds: number;
    remaining_seconds: number | null;
    restart: string;
    saved_seconds_ago: number | null;
  };
  key_protection: string;
  notices: Array<{
    code: string;
    title: string;
    detail: string;
  }>;
  [key: string]: unknown;
}

export interface DiagnosticsReport {
  channels_in_use: number;
  channel_limit: number;
  suspended: boolean;
  problems: Array<Record<string, unknown>>;
  observations: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface ChannelStats {
  state: string;
  ready: boolean;
  observation_id: number;
  sent: number;
  received: number;
  dropped: number;
  retransmitted_frames: number;
  fast_retransmitted_frames: number;
  queue_capacity: number;
  peer_window_bytes: number;
  pacing_queue: number;
  delivered_bytes_per_second: number;
  pacing_bytes_per_second: number;
  [key: string]: unknown;
}

export interface NetworkEvent {
  event: string;
  peer?: string | null;
  route?: string | null;
  state?: string | null;
  kind?: string | null;
  [key: string]: unknown;
}

// ---------------------------------------------------------------------------
// Module-level utilities
// ---------------------------------------------------------------------------

/** Return the LeyNet protocol identifier (e.g. `"leynet/v1"`). */
export function version(): string {
  return syncCall(() => loadAddon().version());
}

/** Return the stable ASCII name for a `Status` code. */
export function statusName(status: Status | number): string {
  return syncCall(() => loadAddon().statusName(status));
}

/** Return `true` if `card` is a valid canonical `lyn1-...` contact card. */
export function validateContactCard(card: string): boolean {
  return syncCall(() => loadAddon().contactValidate(card));
}

/** Exercise a {@link KeyStoreOptions} root and up to 7 distinct 16-byte salts without networking. */
export async function checkKeyStore(
  keyStore: KeyStoreOptions,
  salts?: readonly Uint8Array[],
): Promise<void> {
  await asyncCall(() => loadAddon().keyStoreCheck(keyStore, salts ?? null));
}

/** @internal Diagnostic count of currently retained native callback bridges (for tests). */
export function _activeCallbackCount(): number {
  return syncCall(() => loadAddon().activeCallbackCount());
}

function encodePeerIds(peerIds: readonly string[], fieldName = "peerIds"): string {
  if (peerIds.length === 0) {
    throw new LeyNetError(
      Status.INVALID_ARGUMENT,
      "invalid_argument",
      `${fieldName} must not be empty.`,
    );
  }
  for (const id of peerIds) {
    if (id.includes(",") || id.includes("\0")) {
      throw new LeyNetError(
        Status.INVALID_ARGUMENT,
        "invalid_argument",
        "Peer IDs must not contain commas or NUL bytes.",
      );
    }
  }
  return peerIds.join(",");
}

function encodeAllowList(allow?: readonly string[]): string | null {
  if (allow === undefined) {
    return null;
  }
  if (allow.length === 0) {
    throw new LeyNetError(
      Status.INVALID_ARGUMENT,
      "invalid_argument",
      "allow list must not be empty; omit it to allow all members.",
    );
  }
  for (const id of allow) {
    if (id.includes(",") || id.includes("\0")) {
      throw new LeyNetError(
        Status.INVALID_ARGUMENT,
        "invalid_argument",
        "Peer IDs must not contain commas or NUL bytes.",
      );
    }
  }
  return allow.join(",");
}

// ---------------------------------------------------------------------------
// Handle classes
// ---------------------------------------------------------------------------

/** Bidirectional authenticated LeyNet message channel (`LeyNetMessages`). */
export class Channel {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  readonly #owner: Network;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, owner: Network) {
    this._addon = addon;
    this._handle = handle;
    this.#owner = owner;
  }

  /** Remote peer ID bound to this channel. */
  get peerId(): string {
    void this.#owner;
    return syncCall(() => this._addon.channelPeer(this._handle));
  }

  /** Send a message and wait for acknowledgment (or transmission if unordered). */
  async send(
    data: Uint8Array,
    options?: { stream?: number; timeoutMs?: number },
  ): Promise<void> {
    const stream = options?.stream ?? 1;
    const timeoutMs = options?.timeoutMs ?? 0;
    await asyncCall(() => this._addon.channelSend(this._handle, data, stream, timeoutMs));
  }

  /** Queue a message without waiting a round trip; call {@link flush} to confirm. */
  async queue(data: Uint8Array, options?: { stream?: number }): Promise<void> {
    const stream = options?.stream ?? 1;
    await asyncCall(() => this._addon.channelQueue(this._handle, data, stream));
  }

  /** Wait until all previously queued messages have been acknowledged. */
  async flush(timeoutMs = 0): Promise<void> {
    await asyncCall(() => this._addon.channelFlush(this._handle, timeoutMs));
  }

  /** Receive the next `{ stream, data }` message. `timeoutMs = 0` polls. */
  async receive(timeoutMs = 30000): Promise<ReceivedMessage> {
    return await asyncCall(() => this._addon.channelReceive(this._handle, timeoutMs));
  }

  /** Return live channel flow-control and delivery statistics. */
  stats(): ChannelStats {
    const raw = syncCall(() => this._addon.channelStats(this._handle));
    return JSON.parse(raw) as ChannelStats;
  }

  /**
   * Idempotently close and release this channel handle. Calls that still run on it
   * end with `Status.CANCELLED`, so await what must finish. Messages from
   * {@link queue} can get lost, so await {@link flush} first.
   */
  close(): void {
    syncCall(() => this._addon.channelFree(this._handle));
  }
}

/** Reusable listener accepting incoming channels (`LeyNetListener`). */
export class Listener {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  private readonly _owner: Network;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, owner: Network) {
    this._addon = addon;
    this._handle = handle;
    this._owner = owner;
  }

  /** Accept the next incoming channel from an allowed peer. */
  async accept(options?: { wait?: boolean; timeoutMs?: number }): Promise<Channel> {
    const wait = options?.wait ?? true;
    const timeoutMs = options?.timeoutMs ?? 30000;
    const chHandle = await asyncCall(() =>
      this._addon.listenerAccept(this._handle, wait, timeoutMs),
    );
    return new Channel(this._addon, chHandle, this._owner);
  }

  /** Idempotently close and release this listener handle. */
  close(): void {
    syncCall(() => this._addon.listenerFree(this._handle));
  }
}

/** Single streaming RPC invocation (`LeyNetCall`). */
export class Call {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  readonly #service: Service;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, service: Service) {
    this._addon = addon;
    this._handle = handle;
    this.#service = service;
  }

  /** Return the caller's peer ID (valid on an incoming call before answering). */
  caller(): string {
    void this.#service;
    return syncCall(() => this._addon.callPeer(this._handle));
  }

  /**
   * Read the request payload (server) or next reply chunk (client).
   *
   * Returns `null` at end-of-stream (`Status.EMPTY`), and a 0-length
   * `Uint8Array` for an empty chunk with `Status.OK`.
   */
  async next(): Promise<Uint8Array | null> {
    return await asyncCall(() => this._addon.callNext(this._handle));
  }

  /** Send one streaming reply chunk on an incoming call. */
  async reply(data: Uint8Array, options?: { finish?: boolean }): Promise<void> {
    const finish = options?.finish ?? false;
    if (finish) {
      if (data.byteLength > 0) {
        await asyncCall(() => this._addon.callReply(this._handle, data, false));
      }
      await this.finish();
      return;
    }
    await asyncCall(() => this._addon.callReply(this._handle, data, false));
  }

  /** Finish an incoming streaming RPC reply. */
  async finish(): Promise<void> {
    await asyncCall(() => this._addon.callReply(this._handle, null, true));
  }

  /** Cancel an in-flight call (safe concurrently with {@link next} or {@link reply}). */
  cancel(): void {
    syncCall(() => this._addon.callCancel(this._handle));
  }

  /** Begin a durable reducer call against `directory`. Returns `null` if already applied (`EMPTY`). */
  async begin(
    directory: string,
  ): Promise<{ state: Uint8Array; command: Uint8Array } | null> {
    return await asyncCall(() => this._addon.callBegin(this._handle, directory));
  }

  /** Atomically persist `state` and reply to a durable reducer call started with {@link begin}. */
  async commit(state: Uint8Array): Promise<void> {
    await asyncCall(() => this._addon.callCommit(this._handle, state));
  }

  /** Async iterator yielding each chunk until end-of-stream. */
  async *[Symbol.asyncIterator](): AsyncIterableIterator<Uint8Array> {
    while (true) {
      const chunk = await this.next();
      if (chunk === null) {
        return;
      }
      yield chunk;
    }
  }

  /**
   * Idempotently close and release this call handle. A {@link next} or
   * {@link reply} that still runs ends with `Status.CANCELLED`.
   */
  close(): void {
    syncCall(() => this._addon.callFree(this._handle));
  }
}

/** Streaming RPC service client or server (`LeyNetService`). */
export class Service {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  readonly #owner: Network;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, owner: Network) {
    this._addon = addon;
    this._handle = handle;
    this.#owner = owner;
  }

  /** Invoke a streaming RPC call on a client service. */
  async call(data: Uint8Array, timeoutMs = 30000): Promise<Call> {
    void this.#owner;
    const handle = await asyncCall(() => this._addon.serviceCall(this._handle, data, timeoutMs));
    return new Call(this._addon, handle, this);
  }

  /** Accept the next incoming RPC call on a server/listener service. */
  async accept(timeoutMs = 30000): Promise<Call> {
    void this.#owner;
    const handle = await asyncCall(() => this._addon.serviceAccept(this._handle, timeoutMs));
    return new Call(this._addon, handle, this);
  }

  /** Submit a sequential durable command under `writer` and return the verified receipt JSON. */
  async submit(
    writer: string,
    data: Uint8Array,
    timeoutMs = 30000,
  ): Promise<Record<string, unknown>> {
    void this.#owner;
    const raw = await asyncCall(() =>
      this._addon.serviceSubmit(this._handle, writer, data, timeoutMs),
    );
    return JSON.parse(raw) as Record<string, unknown>;
  }

  /** Submit an explicit-sequence durable command and return the verified receipt JSON. */
  async commit(
    sequence: number | bigint,
    data: Uint8Array,
    timeoutMs = 30000,
  ): Promise<Record<string, unknown>> {
    void this.#owner;
    const raw = await asyncCall(() =>
      this._addon.serviceCommit(this._handle, sequence, data, timeoutMs),
    );
    return JSON.parse(raw) as Record<string, unknown>;
  }

  /** Idempotently close and release this service handle. */
  close(): void {
    syncCall(() => this._addon.serviceFree(this._handle));
  }
}

/** Independent cursor over network lifecycle and membership events (`LeyNetEvents`). */
export class Events {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  readonly #owner: Network;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, owner: Network) {
    this._addon = addon;
    this._handle = handle;
    this.#owner = owner;
  }

  /** Wait for and return the next network event. `timeoutMs = 0` polls. */
  async next(timeoutMs = 1000): Promise<NetworkEvent> {
    void this.#owner;
    const raw = await asyncCall(() => this._addon.eventsNext(this._handle, timeoutMs));
    return JSON.parse(raw) as NetworkEvent;
  }

  /** Idempotently close and release this event cursor. */
  close(): void {
    syncCall(() => this._addon.eventsFree(this._handle));
  }
}

/** Fixed-membership multicast group (`LeyNetGroup`). */
export class Group {
  private readonly _addon: NativeAddon;
  /** @internal */
  readonly _handle: NativeHandle;
  readonly #owner: Network;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, owner: Network) {
    this._addon = addon;
    this._handle = handle;
    this.#owner = owner;
  }

  /** Send `data` to every member in the group and return per-recipient receipts. */
  async send(data: Uint8Array): Promise<Record<string, unknown>> {
    void this.#owner;
    const raw = await asyncCall(() => this._addon.groupSend(this._handle, data));
    return JSON.parse(raw) as Record<string, unknown>;
  }

  /**
   * Idempotently close and release this group handle. A {@link send} or
   * {@link Network.deliverRecovery} that still waits ends with `Status.CANCELLED`
   * and without a receipt. Some members can have the message by then, so check
   * with each before you send it again.
   */
  close(): void {
    syncCall(() => this._addon.groupFree(this._handle));
  }
}

/** Owner-hosted durable ordered topic (`LeyNetTopic`). */
export class Topic {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  readonly #owner: Network;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, owner: Network) {
    this._addon = addon;
    this._handle = handle;
    this.#owner = owner;
  }

  /** Return `{ epoch, position, lag }` for this topic. */
  lag(): Record<string, unknown> {
    void this.#owner;
    const raw = syncCall(() => this._addon.topicLag(this._handle));
    return JSON.parse(raw) as Record<string, unknown>;
  }

  /** Evict a lagging reader peer from this topic. */
  async evict(reader: string): Promise<void> {
    await asyncCall(() => this._addon.topicEvict(this._handle, reader));
  }

  /** Advance topic membership to `peerIds` and return the new epoch. */
  async advance(peerIds: readonly string[], depth = 0): Promise<number> {
    const joined = encodePeerIds(peerIds, "peerIds");
    return await asyncCall(() => this._addon.topicAdvance(this._handle, joined, depth));
  }

  /** Idempotently close and release this topic handle. */
  close(): void {
    syncCall(() => this._addon.topicFree(this._handle));
  }
}

/** Subscriber cursor for a durable ordered topic (`LeyNetSubscriber`). */
export class Subscriber {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  readonly #owner: Network;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, owner: Network) {
    this._addon = addon;
    this._handle = handle;
    this.#owner = owner;
  }

  /** Publish `data` under durable writer identity `writer` and return its log position. */
  async publish(writer: string, data: Uint8Array): Promise<number> {
    void this.#owner;
    return await asyncCall(() => this._addon.subscriberPublish(this._handle, writer, data));
  }

  /** Read the next durable entry, or `null` when caught up (`Status.EMPTY`). */
  async next(): Promise<TopicEntry | null> {
    return await asyncCall(() => this._addon.subscriberNext(this._handle));
  }

  /** Acknowledge consumption up through `position`. */
  async acknowledge(position: number | bigint): Promise<void> {
    await asyncCall(() => this._addon.subscriberAcknowledge(this._handle, position));
  }

  /** Reconcile an uncertain publish from `originalEpoch`. Returns position (`0` = uncommitted). */
  async reconcile(key: string, originalEpoch: number | bigint): Promise<number> {
    return await asyncCall(() => this._addon.subscriberReconcile(this._handle, key, originalEpoch));
  }

  /** Idempotently close and release this subscriber handle. */
  close(): void {
    syncCall(() => this._addon.subscriberFree(this._handle));
  }
}

/** Pending pairing enrollment awaiting explicit owner confirmation (`LeyNetApproval`). */
export class Approval {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  readonly #owner: Network;
  readonly card: string;
  readonly access: Access;

  /** @internal */
  constructor(
    addon: NativeAddon,
    handle: NativeHandle,
    card: string,
    access: number,
    owner: Network,
  ) {
    this._addon = addon;
    this._handle = handle;
    this.card = card;
    this.access = access as Access;
    this.#owner = owner;
  }

  /** Confirm this pending enrollment and return the enrolled peer ID. */
  async confirm(options?: { threshold?: number; previous?: string }): Promise<string> {
    void this.#owner;
    return await asyncCall(() =>
      this._addon.approvalConfirm(
        this._handle,
        options?.threshold ?? 0,
        options?.previous ?? null,
      ),
    );
  }

  /** Decline (if unconfirmed) and release this approval handle. */
  close(): void {
    syncCall(() => this._addon.approvalFree(this._handle));
  }
}

/** Blocking watch for recovery readiness notifications (`LeyNetRecoveryWatch`). */
export class RecoveryWatch {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  readonly #owner: Network;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, owner: Network) {
    this._addon = addon;
    this._handle = handle;
    this.#owner = owner;
  }

  /** Wait for a recovery hint or timeout. Returns `false` on clean shutdown (`Status.EMPTY`). */
  async wait(timeoutMs = 1000): Promise<boolean> {
    void this.#owner;
    return await asyncCall(() => this._addon.recoveryWait(this._handle, timeoutMs));
  }

  /** Permanently cancel any current or future {@link wait} call. */
  cancel(): void {
    syncCall(() => this._addon.recoveryWatchCancel(this._handle));
  }

  /** Idempotently close and release this watch handle. A {@link wait} ends with `Status.CANCELLED`. */
  close(): void {
    syncCall(() => this._addon.recoveryWatchFree(this._handle));
  }
}

/** Pause/resume/cancel/progress controller for one file transfer (`LeyNetTransfer`). */
export class TransferControl {
  private readonly _addon: NativeAddon;
  /** @internal */
  readonly _handle: NativeHandle;

  constructor() {
    this._addon = loadAddon();
    this._handle = syncCall(() => this._addon.transferCreate());
  }

  /** Send a {@link TransferCommand} (`PAUSE`, `RESUME`, or `CANCEL`). */
  command(op: TransferCommand): void {
    syncCall(() => this._addon.transferCommand(this._handle, op));
  }

  pause(): void {
    this.command(TransferCommand.PAUSE);
  }

  resume(): void {
    this.command(TransferCommand.RESUME);
  }

  cancel(): void {
    this.command(TransferCommand.CANCEL);
  }

  /** Return `{ bytes, total, resumed_from, published }` progress snapshot. */
  progress(): Record<string, unknown> {
    const raw = syncCall(() => this._addon.transferProgress(this._handle));
    return JSON.parse(raw) as Record<string, unknown>;
  }

  /** Idempotently release this transfer control handle. */
  close(): void {
    syncCall(() => this._addon.transferFree(this._handle));
  }
}

/** Custom pluggable datagram carrier attached to a network (`LeyNetTransport`). */
export class Transport {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;
  readonly #owner: Network;

  /** @internal */
  constructor(addon: NativeAddon, handle: NativeHandle, owner: Network) {
    this._addon = addon;
    this._handle = handle;
    this.#owner = owner;
  }

  /** Update path telemetry for carrier `index`. */
  setPath(
    index: number,
    options: { mtu: number; rttMs: number; lossPerMille?: number; metered?: boolean },
  ): void {
    void this.#owner;
    syncCall(() =>
      this._addon.transportPath(
        this._handle,
        index,
        options.mtu,
        options.rttMs,
        options.lossPerMille ?? 0,
        options.metered ?? false,
      ),
    );
  }

  /** Feed an inbound carrier datagram received on path `index` into LeyNet. */
  ingest(index: number, data: Uint8Array): void {
    syncCall(() => this._addon.transportIngest(this._handle, index, data));
  }

  /** Read the next outbound `{ peer, data }` datagram for path `index`, or `null` if empty. */
  egress(index: number): { peer: string; data: Uint8Array } | null {
    return syncCall(() => this._addon.transportEgress(this._handle, index));
  }

  /** Idempotently close and release this carrier transport handle. */
  close(): void {
    syncCall(() => this._addon.transportFree(this._handle));
  }
}

/** Peer reference bound to a {@link Network}. */
export class Peer {
  readonly network: Network;
  readonly id: string;

  /** @internal */
  constructor(network: Network, id: string) {
    this.network = network;
    this.id = id;
  }

  /** Open a message channel to this peer. */
  async channel(name: string, options?: ChannelOpenOptions): Promise<Channel> {
    return await this.network._openChannel({
      peer: this.id,
      name,
      mode: options?.delivery ?? Delivery.ORDERED,
      priority: options?.priority ?? Priority.NORMAL,
      ttlMs: options?.ttlMs ?? 0,
      passive: options?.passive ?? false,
      timeoutMs: options?.timeoutMs ?? 30000,
    });
  }

  /** Open an independent ordered stream (`stream` must be nonzero). */
  async stream(name: string, stream: number, options?: { timeoutMs?: number }): Promise<Channel> {
    if (!Number.isInteger(stream) || stream <= 0 || stream > 0xffffffff) {
      throw new LeyNetError(
        Status.INVALID_ARGUMENT,
        "invalid_argument",
        "Independent stream number must be a nonzero uint32.",
      );
    }
    return await this.network._openChannel({
      peer: this.id,
      name,
      stream,
      timeoutMs: options?.timeoutMs ?? 30000,
    });
  }

  /** Open an ordered service channel (allowed for peers limited to services). */
  async service(
    name: string,
    options?: { passive?: boolean; timeoutMs?: number },
  ): Promise<Channel> {
    return await this.network._openChannel({
      peer: this.id,
      name,
      service: true,
      passive: options?.passive ?? false,
      timeoutMs: options?.timeoutMs ?? 30000,
    });
  }

  /** Open a peer-scoped streaming RPC client (`listen = false`) or listener (`listen = true`). */
  async rpc(
    name: string,
    options?: { listen?: boolean; timeoutMs?: number },
  ): Promise<Service> {
    return await this.network._openRpc(
      this.id,
      name,
      options?.listen ?? false,
      options?.timeoutMs ?? 30000,
    );
  }

  /** Send a local file to this peer and wait for the verified receipt. */
  async sendFile(name: string, path: string, options?: TransferOptions): Promise<TransferReceipt> {
    return await this.network._runTransfer({
      peer: this.id,
      name,
      path,
      key: options?.key ?? null,
      limit: 0,
      receive: false,
      attempts: options?.attempts ?? 0,
      reconcile: options?.reconcile ?? false,
      control: options?.control?._handle ?? null,
    });
  }

  /** Receive a verified file from this peer up to `limit` bytes. */
  async receiveFile(
    name: string,
    path: string,
    limit: number | bigint,
    options?: TransferOptions,
  ): Promise<TransferReceipt> {
    return await this.network._runTransfer({
      peer: this.id,
      name,
      path,
      key: options?.key ?? null,
      limit,
      receive: true,
      attempts: options?.attempts ?? 0,
      reconcile: options?.reconcile ?? false,
      control: options?.control?._handle ?? null,
    });
  }
}

/** Application-layer LeyNet network handle (`LeyNetNetwork`). */
export class Network {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;

  constructor(options: NetworkOptions, _preopenedHandle?: NativeHandle) {
    this._addon = loadAddon();
    if (_preopenedHandle !== undefined) {
      this._handle = _preopenedHandle;
      return;
    }

    let configJson: string | null = null;
    if (typeof options.config === "string") {
      configJson = options.config;
    } else if (options.config !== undefined) {
      configJson = JSON.stringify(options.config);
    }

    this._handle = syncCall(() =>
      this._addon.networkCreate({
        secret32: options.secret32,
        namespace: options.namespace,
        directory: options.directory ?? null,
        meeting: options.meeting ?? null,
        configJson,
        profile: options.profile ?? DeploymentProfile.DESKTOP,
        wrapped: options.wrapped ?? false,
        requireProtection: options.requireProtection ?? KeyProtection.SOFTWARE,
      }),
    );
  }

  /**
   * Open a {@link Network} asynchronously on the native worker pool.
   *
   * Required when supplying JS {@link KeyStoreOptions} or {@link ExtensionsOptions}
   * callbacks so the event loop remains free to service callbacks during open.
   */
  static async open(options: NetworkOpenOptions): Promise<Network> {
    const addon = loadAddon();
    let configJson: string | null = null;
    if (typeof options.config === "string") {
      configJson = options.config;
    } else if (options.config !== undefined) {
      configJson = JSON.stringify(options.config);
    }
    const handle = await asyncCall(() =>
      addon.networkOpen({
        secret32: options.secret32 ?? null,
        keyStore: options.keyStore ?? null,
        extensions: options.extensions ?? null,
        networkIo: options.networkIo ?? null,
        namespace: options.namespace,
        directory: options.directory ?? null,
        meeting: options.meeting ?? null,
        configJson,
        profile: options.profile ?? DeploymentProfile.DESKTOP,
        wrapped: options.wrapped ?? false,
        requireProtection: options.requireProtection ?? KeyProtection.SOFTWARE,
      }),
    );
    return new Network(
      { secret32: new Uint8Array(0), namespace: options.namespace },
      handle,
    );
  }

  /** Format an invitation code as a deep link (`svg: false`) or QR SVG (`svg: true`). Treat as secret. */
  static invitation(code: string, options?: { svg?: boolean }): string {
    const fmt = options?.svg ? 2 : 1;
    return syncCall(() => loadAddon().codeFormat(code, fmt));
  }

  /** Format an invitation code as a compact terminal Unicode QR code. Treat as secret. */
  static qrUnicode(code: string): string {
    return syncCall(() => loadAddon().codeFormat(code, 3));
  }

  /** Return the stable ASCII name for a `Status` code. */
  static statusName(status: Status | number): string {
    return statusName(status);
  }

  /** Instance alias for {@link Network.invitation}. Treat result as secret. */
  invitation(code: string, options?: { svg?: boolean }): string {
    return Network.invitation(code, options);
  }

  /** Instance alias for {@link Network.qrUnicode}. Treat result as secret. */
  qrUnicode(code: string): string {
    return Network.qrUnicode(code);
  }

  /** Create a one-time invitation code. Treat as secret and never log it. */
  async invite(access: Access = Access.SERVICES): Promise<string> {
    return await asyncCall(() => this._addon.networkInvite(this._handle, access));
  }

  /** Cancel a pending invitation or in-flight {@link accept}. */
  async cancelInvite(): Promise<void> {
    await asyncCall(() => this._addon.networkCancelInvite(this._handle));
  }

  /** Wait until the invited device completes pairing and return its peer ID. */
  async accept(): Promise<string> {
    return await asyncCall(() => this._addon.networkAccept(this._handle));
  }

  /** Join an inviter's network using a code or `leynet://` deep link. */
  async pair(code: string): Promise<string> {
    return await asyncCall(() => this._addon.networkPair(this._handle, code));
  }

  /** Return the owning {@link Peer}, or `null` if this device owns or has not joined. */
  owner(): Peer | null {
    const id = syncCall(() => this._addon.networkOwner(this._handle));
    return id === null ? null : new Peer(this, id);
  }

  /** Return a {@link Peer} helper bound to this network. */
  peer(peerId: string): Peer {
    if (peerId.includes("\0")) {
      throw new LeyNetError(
        Status.INVALID_ARGUMENT,
        "invalid_argument",
        "peerId must not contain NUL bytes.",
      );
    }
    return new Peer(this, peerId);
  }

  /** Return the current network state snapshot. */
  snapshot(): NetworkSnapshot {
    const raw = syncCall(() => this._addon.networkSnapshot(this._handle));
    return JSON.parse(raw) as NetworkSnapshot;
  }

  /** Return the structured network health report. */
  async health(): Promise<HealthReport> {
    const raw = await asyncCall(() => this._addon.networkHealth(this._handle));
    return JSON.parse(raw) as HealthReport;
  }

  /** Return redacted diagnostics and observation timeline. */
  diagnostics(): DiagnosticsReport {
    const raw = syncCall(() => this._addon.networkDiagnostics(this._handle));
    return JSON.parse(raw) as DiagnosticsReport;
  }

  /** Return live channel, queue, job, and path pressure metrics. */
  pressure(): Record<string, unknown> {
    const raw = syncCall(() => this._addon.networkPressure(this._handle));
    return JSON.parse(raw) as Record<string, unknown>;
  }

  /** Return this device's public `lyn1-...` contact card. */
  contactCard(): string {
    return syncCall(() => this._addon.networkContactCard(this._handle));
  }

  /** Update a paired member's display name and access policy. */
  async setMember(peerId: string, name: string, access: Access): Promise<void> {
    await asyncCall(() => this._addon.networkSetMember(this._handle, peerId, name, access));
  }

  /** Revoke a paired peer and block its re-enrollment. */
  async revoke(peerId: string): Promise<void> {
    await asyncCall(() => this._addon.networkRevoke(this._handle, peerId));
  }

  /** Remove a peer from this network's local roster. */
  async forget(peerId: string): Promise<void> {
    await asyncCall(() => this._addon.networkForget(this._handle, peerId));
  }

  /** Allow a previously revoked peer ID to enroll again. */
  async allowReenrollment(peerId: string): Promise<void> {
    await asyncCall(() => this._addon.networkAllowReenrollment(this._handle, peerId));
  }

  /** Return the list of currently revoked peer IDs. */
  revoked(): string[] {
    const raw = syncCall(() => this._addon.networkRevoked(this._handle));
    return JSON.parse(raw) as string[];
  }

  /** Wait for an incoming pairing enrollment to review explicitly before approving. */
  async review(): Promise<Approval> {
    const res = await asyncCall(() => this._addon.networkReview(this._handle));
    return new Approval(this._addon, res.handle, res.card, res.access, this);
  }

  /** Return the peer IDs of enrollments awaiting confirmation or reconciliation. */
  pending(): string[] {
    const raw = syncCall(() => this._addon.networkPending(this._handle));
    return JSON.parse(raw) as string[];
  }

  /** Reconcile a pending enrollment result for `peerId`. */
  async reconcilePeer(peerId: string, timeoutMs = 10000): Promise<void> {
    await asyncCall(() => this._addon.networkReconcile(this._handle, peerId, timeoutMs));
  }

  /** Associate `peerId` with an application `account` (optionally as a voting trustee). */
  async bindDevice(account: string, peerId: string, delegate = false): Promise<void> {
    await asyncCall(() => this._addon.networkBindDevice(this._handle, account, peerId, delegate));
  }

  /** Return the primary peer ID bound to `account`. */
  accountPeer(account: string): string {
    return syncCall(() => this._addon.networkAccountPeer(this._handle, account));
  }

  /** Return all peer IDs bound to `account`. */
  devices(account: string): string[] {
    const raw = syncCall(() => this._addon.networkDevices(this._handle, account));
    return JSON.parse(raw) as string[];
  }

  /** Cast a trustee vote authorizing `card` with `access` on `owner`. */
  async vote(
    owner: string,
    card: string,
    access: Access,
    options?: { previous?: string; timeoutMs?: number },
  ): Promise<void> {
    await asyncCall(() =>
      this._addon.networkVote(
        this._handle,
        owner,
        card,
        access,
        options?.previous ?? null,
        options?.timeoutMs ?? 30000,
      ),
    );
  }

  /** Permanently retire this owner in favor of `successor`. */
  async retireOwner(successor: string): Promise<void> {
    await asyncCall(() => this._addon.networkRetireOwner(this._handle, successor));
  }

  /** Import an administrator-controlled retired owner store to assume ownership. */
  async assumeOwnership(trustedDirectory: string): Promise<void> {
    await asyncCall(() => this._addon.networkAssumeOwnership(this._handle, trustedDirectory));
  }

  /** Follow a verified successor owner contact card replacing `previous`. */
  async followOwner(previous: string, verifiedCard: string): Promise<void> {
    await asyncCall(() => this._addon.networkFollowOwner(this._handle, previous, verifiedCard));
  }

  /** Open a fixed-membership multicast {@link Group} over `peerIds`. */
  async group(name: string, peerIds: readonly string[]): Promise<Group> {
    const joined = encodePeerIds(peerIds, "peerIds");
    const handle = await asyncCall(() => this._addon.groupOpen(this._handle, joined, name));
    return new Group(this._addon, handle, this);
  }

  /** Host a durable ordered {@link Topic} backed by `directory`. */
  async startTopic(
    name: string,
    peerIds: readonly string[],
    options: { epoch: number | bigint; directory: string },
  ): Promise<Topic> {
    const joined = encodePeerIds(peerIds, "peerIds");
    const handle = await asyncCall(() =>
      this._addon.topicStart(this._handle, joined, name, options.epoch, options.directory),
    );
    return new Topic(this._addon, handle, this);
  }

  /** Open a durable {@link Subscriber} for topic `name` hosted by `owner` at `epoch`. */
  async subscribe(owner: string, name: string, epoch: number | bigint): Promise<Subscriber> {
    const handle = await asyncCall(() =>
      this._addon.subscriberOpen(this._handle, owner, name, epoch),
    );
    return new Subscriber(this._addon, handle, this);
  }

  /** Return unresolved durable work items. */
  async unresolved(): Promise<Array<Record<string, unknown>>> {
    const raw = await asyncCall(() => this._addon.networkUnresolved(this._handle));
    return JSON.parse(raw) as Array<Record<string, unknown>>;
  }

  /** Run one safe recovery reconciliation pass (`1..=300000` ms). */
  async resumeSafe(timeoutMs = 10000): Promise<Array<Record<string, unknown>>> {
    const raw = await asyncCall(() => this._addon.networkResumeSafe(this._handle, timeoutMs));
    return JSON.parse(raw) as Array<Record<string, unknown>>;
  }

  /** Return live and archived recovery inventory, writer fences, and leases. */
  async inventory(): Promise<Record<string, unknown>> {
    const raw = await asyncCall(() => this._addon.networkInventory(this._handle));
    return JSON.parse(raw) as Record<string, unknown>;
  }

  /** Return live resource budget and current allocation entries. */
  async resources(): Promise<Array<Record<string, unknown>>> {
    const raw = await asyncCall(() => this._addon.networkResources(this._handle));
    return JSON.parse(raw) as Array<Record<string, unknown>>;
  }

  /** Open a {@link RecoveryWatch} cursor for recovery readiness notifications. */
  recoveryWatch(): RecoveryWatch {
    const handle = syncCall(() => this._addon.recoveryWatchOpen(this._handle));
    return new RecoveryWatch(this._addon, handle, this);
  }

  /** Stage a durable group payload under `key` before delivery. */
  async stageRecovery(
    key: string,
    peerIds: readonly string[],
    name: string,
    data: Uint8Array,
  ): Promise<void> {
    const joined = encodePeerIds(peerIds, "peerIds");
    await asyncCall(() => this._addon.recoveryStage(this._handle, key, joined, name, data));
  }

  /** Deliver or inspect a staged recovery payload (omit `group` to inspect only). */
  async deliverRecovery(key: string, group?: Group | null): Promise<Record<string, unknown>> {
    const raw = await asyncCall(() =>
      this._addon.recoveryDeliver(this._handle, key, group?._handle ?? null),
    );
    return JSON.parse(raw) as Record<string, unknown>;
  }

  /** Record an explicit out-of-band delivery confirmation for recovery `key`. */
  async reconcileRecovery(key: string, peerId: string, received: boolean): Promise<void> {
    await asyncCall(() => this._addon.recoveryReconcile(this._handle, key, peerId, received));
  }

  /** Destructively discard local recovery work for `key`. */
  async abandonRecovery(key: string): Promise<void> {
    await asyncCall(() => this._addon.recoveryAbandon(this._handle, key));
  }

  /** Retire a completed recovery entry for `key`. */
  async retireRecovery(key: string): Promise<void> {
    await asyncCall(() => this._addon.recoveryRetire(this._handle, key));
  }

  /** Move a completed recovery entry for `key` into the archive. */
  async archiveRecovery(key: string): Promise<void> {
    await asyncCall(() => this._addon.recoveryArchive(this._handle, key));
  }

  /** Set the recovery auto-archive retention limit (`0..=128`; `0` disables auto-archive). */
  async setArchiveLimit(limit: number): Promise<void> {
    await asyncCall(() => this._addon.networkArchiveLimit(this._handle, limit));
  }

  /** Inspect effective path connectivity for `peerId` and channel `kind` (`0..=7`). */
  connectivity(peerId: string, kind = 0): Record<string, unknown> {
    const raw = syncCall(() => this._addon.networkConnectivity(this._handle, peerId, kind));
    return JSON.parse(raw) as Record<string, unknown>;
  }

  /** Apply channel-kind bitmask and pacing cap to `peerId` (`255`/`0` resets). */
  setPeerLimits(peerId: string, channelKinds = 255, bytesPerSecond = 0): void {
    syncCall(() =>
      this._addon.networkPeerLimits(this._handle, peerId, channelKinds, bytesPerSecond),
    );
  }

  /** Apply a global outbound byte-rate cap (`0` removes the cap). */
  setRateLimit(bytesPerSecond: number): void {
    syncCall(() => this._addon.networkRateLimit(this._handle, bytesPerSecond));
  }

  /** Enable or disable on-demand relay connection behavior. */
  setOnDemand(enabled: boolean): void {
    syncCall(() => this._addon.networkSetOnDemand(this._handle, enabled));
  }

  /** Atomically update multipath selection preferences. */
  setPathPreferences(options: PathPreferencesOptions = {}): void {
    syncCall(() =>
      this._addon.networkPathPreferences(
        this._handle,
        options.allowed ?? 7,
        options.metered ?? 0,
        options.lowPower ?? false,
        options.history ?? 256,
        options.primary ?? 0,
        options.carrier ?? 0,
        options.direct ?? 0,
      ),
    );
  }

  /** Update platform power/network conditions (`flags`: 1 battery, 2 thermal, 4 background). */
  setConditions(options: NetworkConditionsOptions): void {
    syncCall(() =>
      this._addon.networkConditions(
        this._handle,
        options.generation,
        options.metered ?? 0,
        options.flags ?? 0,
        options.background ?? 0,
        options.normal ?? 0,
        options.interactive ?? 0,
        options.channelKinds ?? 255,
      ),
    );
  }

  /** Declare peer-pair traffic interests (comma-separated string or array). */
  async setInterests(pairs: string | readonly string[]): Promise<void> {
    const joined = typeof pairs === "string" ? pairs : pairs.join(",");
    await asyncCall(() => this._addon.networkInterests(this._handle, joined));
  }

  /** Capture the current external discovery generation before scanning. */
  discoveryGeneration(): number {
    return syncCall(() => this._addon.networkDiscoveryGeneration(this._handle));
  }

  /** Submit externally discovered nearby device records for validation. */
  validateDiscovery(
    generation: number | bigint,
    devices: string | readonly Record<string, unknown>[],
  ): void {
    const raw = typeof devices === "string" ? devices : JSON.stringify(devices);
    syncCall(() => this._addon.networkValidateDiscovery(this._handle, generation, raw));
  }

  /** Broadcast a local discovery hint for `name` to `destination` (`ip:port`). */
  async announce(name: string, destination: string): Promise<void> {
    await asyncCall(() => this._addon.networkAnnounce(this._handle, name, destination));
  }

  /** Listen on `bindAddress` for local discovery hints up to `timeoutMs`. */
  async discover(
    bindAddress: string,
    timeoutMs = 1000,
  ): Promise<Array<Record<string, unknown>>> {
    const raw = await asyncCall(() =>
      this._addon.networkDiscover(this._handle, bindAddress, timeoutMs),
    );
    return JSON.parse(raw) as Array<Record<string, unknown>>;
  }

  /** Pair using `code` while pinning an independently verified nearby device record. */
  async pairVerified(
    code: string,
    device: string | Record<string, unknown>,
  ): Promise<string> {
    const raw = typeof device === "string" ? device : JSON.stringify(device);
    return await asyncCall(() => this._addon.networkPairVerified(this._handle, code, raw));
  }

  /** Attach a pluggable custom datagram {@link Transport} with `count` carrier paths. */
  openTransport(count: number): Transport {
    const handle = syncCall(() => this._addon.transportOpen(this._handle, count));
    return new Transport(this._addon, handle, this);
  }

  /** Inject a raw IP/Ethernet packet (`layer`: 0=IP, 1=Ethernet) into the mesh. */
  inject(layer: number, data: Uint8Array): void {
    syncCall(() => this._addon.networkInject(this._handle, layer, data));
  }

  /** Read the next decrypted `{ layer, data }` packet from the mesh, or `null` if empty. */
  readPacket(): { layer: number; data: Uint8Array } | null {
    return syncCall(() => this._addon.networkRead(this._handle));
  }

  /** Open a reusable listener for incoming channels named `name`. */
  listen(name: string, allow?: readonly string[]): Listener {
    const peerIds = encodeAllowList(allow);
    const handle = syncCall(() => this._addon.listenerOpen(this._handle, name, peerIds));
    return new Listener(this._addon, handle, this);
  }

  /** Serve a streaming RPC service named `name` to allowed (or all) members. */
  async serve(name: string, allow?: readonly string[]): Promise<Service> {
    const peerIds = encodeAllowList(allow);
    const handle = await asyncCall(() => this._addon.serveOpen(this._handle, name, peerIds));
    return new Service(this._addon, handle, this);
  }

  /** Open an independent event cursor starting from now. */
  events(): Events {
    const handle = syncCall(() => this._addon.eventsOpen(this._handle));
    return new Events(this._addon, handle, this);
  }

  /** Apply a lifecycle transition (`SUSPEND`, `RESUME`, or `REBIND`). */
  async lifecycle(operation: Lifecycle): Promise<void> {
    await asyncCall(() => this._addon.networkLifecycle(this._handle, operation));
  }

  /** Replace the managed network generation after an interface change. */
  async migrate(networkIo: NetworkIoOptions): Promise<void> {
    await asyncCall(() => this._addon.networkMigrate(this._handle, networkIo));
  }

  /** Gracefully flush and stop the network without freeing the handle. Idempotent. */
  async shutdown(): Promise<void> {
    await asyncCall(() => this._addon.networkShutdown(this._handle));
  }

  /**
   * Idempotently free this network handle. Safe after {@link shutdown} or multiple calls.
   * Calls that still run on this network end with an error, so await what must finish.
   */
  close(): void {
    syncCall(() => this._addon.networkFree(this._handle));
  }

  /** @internal */
  async _openChannel(options: NativeChannelOpenOptions): Promise<Channel> {
    const handle = await asyncCall(() => this._addon.channelOpen(this._handle, options));
    return new Channel(this._addon, handle, this);
  }

  /** @internal */
  async _openRpc(
    peerId: string,
    name: string,
    listen: boolean,
    timeoutMs: number,
  ): Promise<Service> {
    const handle = await asyncCall(() =>
      this._addon.serviceOpen(this._handle, peerId, name, listen, timeoutMs),
    );
    return new Service(this._addon, handle, this);
  }

  /** @internal */
  async _runTransfer(options: NativeTransferOptions): Promise<TransferReceipt> {
    return await asyncCall(() => this._addon.transferRun(this._handle, options));
  }
}

// ---------------------------------------------------------------------------
// Lower-level packet-owning Host (`LeyNetHost`) & RawChannel (`LeyNetChannel`)
// ---------------------------------------------------------------------------

/** Inbound raw `LNC1` frame or path-revision reset received on a {@link RawChannel}. */
export interface RawChannelEvent {
  readonly isReset: boolean;
  readonly pathRevision: number;
  readonly data: Uint8Array;
}

/** Raw scoped `LNC1` frame handle opened on a {@link Host} (`LeyNetChannel`). */
export class RawChannel {
  /** @internal */
  constructor(
    private readonly _addon: NativeAddon,
    private readonly _handle: NativeHandle,
    private readonly _parent: Host,
  ) {
    void this._parent;
  }

  /** Monotonic transport `path_revision` bound to this channel. */
  get pathRevision(): number {
    return syncCall(() => this._addon.rawChannelPathRevision(this._handle));
  }

  /** Send one raw `LNC1` frame over the bound peer and scope. */
  send(frame: Uint8Array): void {
    syncCall(() => this._addon.rawChannelSend(this._handle, frame));
  }

  /** Receive the next raw `LNC1` frame or path-revision reset off the event loop. */
  async recv(timeoutMs = 30_000): Promise<RawChannelEvent> {
    return await asyncCall(() => this._addon.rawChannelRecv(this._handle, timeoutMs));
  }

  /** Idempotently close and release this raw channel handle. */
  close(): void {
    syncCall(() => this._addon.rawChannelFree(this._handle));
  }
}

export interface HostOptions {
  secret32: Uint8Array;
  config?: string | Record<string, unknown>;
  profiles?: string;
}

/** Lower-level packet-owning LeyNet host handle (`LeyNetHost`). */
export class Host {
  private readonly _addon: NativeAddon;
  private readonly _handle: NativeHandle;

  constructor(options: HostOptions) {
    this._addon = loadAddon();
    const configJson =
      options.config === undefined
        ? null
        : typeof options.config === "string"
          ? options.config
          : JSON.stringify(options.config);
    this._handle = syncCall(() =>
      this._addon.hostCreate(options.secret32, configJson, options.profiles ?? null),
    );
  }

  profilesJson(): string {
    return syncCall(() => this._addon.hostProfilesJson(this._handle));
  }

  snapshotJson(): string {
    return syncCall(() => this._addon.hostSnapshotJson(this._handle));
  }

  snapshot<T = Record<string, unknown>>(): T {
    return JSON.parse(this.snapshotJson()) as T;
  }

  start(options?: string | Record<string, unknown>): void {
    const json =
      options === undefined
        ? null
        : typeof options === "string"
          ? options
          : JSON.stringify(options);
    syncCall(() => this._addon.hostStart(this._handle, json));
  }

  stop(): void {
    syncCall(() => this._addon.hostStop(this._handle));
  }

  trustContact(contact: string | Record<string, unknown>): string {
    const json = typeof contact === "string" ? contact : JSON.stringify(contact);
    return syncCall(() => this._addon.hostTrustContact(this._handle, json));
  }

  forgetPeer(peerId: string): string {
    return syncCall(() => this._addon.hostForgetPeer(this._handle, peerId));
  }

  setNearby(peerId: string, endpoint: string | null): void {
    syncCall(() => this._addon.hostNearby(this._handle, peerId, endpoint));
  }

  inject(layer: number, data: Uint8Array): void {
    syncCall(() => this._addon.hostInject(this._handle, layer, data));
  }

  readPacket(): { layer: number; data: Uint8Array } | null {
    return syncCall(() => this._addon.hostReadPacket(this._handle));
  }

  grantScope(peerId: string, scope: number): void {
    syncCall(() => this._addon.hostGrantScope(this._handle, peerId, scope));
  }

  revokeScope(peerId: string, scope: number): void {
    syncCall(() => this._addon.hostRevokeScope(this._handle, peerId, scope));
  }

  openChannel(peerId: string, scope: number): RawChannel {
    const handle = syncCall(() => this._addon.hostOpenChannel(this._handle, peerId, scope));
    return new RawChannel(this._addon, handle, this);
  }

  close(): void {
    syncCall(() => this._addon.hostFree(this._handle));
  }
}

/**
 * Strongly-typed protocol wrappers over {@link LeyNetWasm}:
 * - Identity, profile derivation, and contact cards
 * - SPAKE2 + `LNR1` pairing state machines (`PairingOfferer`, `PairingJoiner`)
 * - Authenticated Noise KK mesh + bilateral `LNR1` data framing + `LNC1` reliable channels (`LeyNetMesh`)
 */

import { LeyNetWasm, LeyNetWasmError, bytesToHex, hexToBytes, toU64Ms } from "./wasm.js";

/** Payload of one full `LNC1` frame, the unit of a channel's window. */
const LNC1_MAX_FRAME_PAYLOAD = 1_200;

/** Base peer access mode (`Access` in `leynet-core`). */
export type AccessMode = "full" | "services" | "packets";

/** Selector parity constraint on the second public pairing digit. */
export type SelectorParity = "any" | "odd" | "even";

/** Generated or derived identity including private key hex. */
export interface GeneratedIdentity {
  readonly secret_hex: string;
  readonly public_key_hex: string;
  readonly card: string;
  readonly id: string;
}

/** Public-only identity metadata (no secret key). */
export interface PublicIdentity {
  readonly public_key_hex: string;
  readonly card: string;
  readonly id: string;
}

/** Parsed/formatted one-time pairing invitation. */
export interface ParsedPairCode {
  readonly pair_code: string;
  readonly deep_link: string;
  readonly endpoint: string;
  readonly digits: string;
}

/** Configuration for {@link PairingOfferer}. */
export interface OffererOptions {
  localPublicKeyHex: string;
  appDomainHex?: string;
  purpose?: number;
  minTens?: string;
  maxTens?: string;
  parity?: SelectorParity;
  code?: string;
}

/** Configuration for {@link PairingJoiner}. */
export interface JoinerOptions {
  localPublicKeyHex: string;
  appDomainHex?: string;
  purpose?: number;
  code: string;
}

/** Completed peer verification details produced by SPAKE2 pairing. */
export interface PairingResult {
  readonly peerCard: string;
  readonly peerId: string;
  readonly peerPublicKeyHex: string;
  readonly appSecretHex: string;
}

/** Typed result of one pairing state machine step. */
export type PairingStep =
  | { readonly status: "reserved"; readonly code: string }
  | { readonly status: "registered" }
  | { readonly status: "matched" }
  | { readonly status: "send"; readonly outbound: Uint8Array; readonly matched: boolean }
  | ({ readonly status: "verified" } & PairingResult)
  | ({ readonly status: "complete" } & PairingResult);

interface RawPairingStep {
  status: "reserved" | "registered" | "matched" | "send" | "verified" | "complete";
  code?: string;
  outbound_hex?: string;
  matched?: boolean;
  peer_card?: string;
  peer_id?: string;
  peer_public_key_hex?: string;
  app_secret_hex?: string;
}

/** Contact definition for {@link LeyNetMesh}. */
export interface ContactInput {
  name: string;
  card: string;
  access?: AccessMode;
}

/** Configurable `LNC1` channel flow-control and retransmit profile. */
export interface ChannelProfileOptions {
  maxMessageBytes?: number;
  initialCredit?: number;
  maxOutboundQueue?: number;
  retransmitIntervalMs?: number;
  maxRetransmits?: number;
}

/** Options for creating a {@link LeyNetMesh}. */
export interface MeshOptions {
  secretHex: string;
  appNamespace?: string;
  appDomainHex?: string;
  contacts?: ContactInput[];
  defaultChannelProfile?: ChannelProfileOptions;
}

/** Bilateral `/v1/meet` `LNR1` `KIND_DATA` registration frame metadata. */
export interface DataRegistration {
  readonly peerId: string;
  readonly role: number;
  readonly isOfferer: boolean;
  readonly roomHex: string;
  readonly frame: Uint8Array;
}

/** Non-secret per-peer status returned by {@link LeyNetMesh.status}. */
export interface PeerStatus {
  readonly id: string;
  readonly name: string;
  /** Null for a peer that only uses services. */
  readonly address: string | null;
  readonly ipv6: string;
  /** Null for a peer that only uses services. */
  readonly mac: string | null;
  readonly online: boolean;
  readonly state: "connecting" | "incompatible" | "awaiting_directory" | "online";
  readonly gateway: boolean;
  readonly path_revision: number;
  readonly service_grant: boolean;
  readonly automatic: boolean;
  readonly relayed: boolean;
  readonly access: AccessMode;
  readonly latency_ms: number | null;
}

/** Mesh status snapshot returned by {@link LeyNetMesh.status}. */
export interface MeshStatus {
  readonly id: string;
  readonly card: string;
  readonly app_domain_hex: string;
  readonly peers: PeerStatus[];
  readonly managed_owner?: string;
  readonly directory?:
    | { readonly state: "missing" | "current" }
    | { readonly state: "offline"; readonly remaining_ms: number };
}

/** In-flight stream summary reported on channel reset. */
export interface ResetStreamInfo {
  readonly stream_id: number;
  readonly is_mutation: boolean;
}

/**
 * What a named channel is for. Both ends have to choose the same. The order is
 * that of the purposes in `specs/leynet-v1.md`.
 */
const NAMED_CHANNEL_KINDS = [
  "messages",
  "service",
  "stream",
  "file",
  "datagram",
  "sequenced",
  "latest",
  "rpc",
] as const;
export type NamedChannelKind = (typeof NAMED_CHANNEL_KINDS)[number];

/**
 * Structured protocol events emitted by {@link LeyNetMesh.ingestDatagram} and
 * {@link LeyNetMesh.tick}. Scope 0 stands for a named channel, with its number
 * as the channel ID.
 */
export type MeshEvent =
  | {
      /** For a named channel: it is ready, for the first time or again. */
      readonly type: "channel_opened";
      readonly peer_id: string;
      readonly scope: number;
      readonly channel_id: number;
      readonly path_revision: number;
    }
  | {
      readonly type: "stream_cancelled";
      readonly peer_id: string;
      readonly scope: number;
      readonly channel_id: number;
      readonly stream_id: number;
    }
  | {
      readonly type: "channel_closed";
      readonly peer_id: string;
      readonly scope: number;
      readonly channel_id: number;
    }
  | {
      readonly type: "channel_remote_error";
      readonly peer_id: string;
      readonly scope: number;
      readonly channel_id: number;
      readonly code: number;
      readonly detail: string;
    }
  | {
      readonly type: "channel_reset";
      readonly peer_id: string;
      readonly scope: number;
      readonly channel_id: number;
      readonly old_revision: number;
      readonly new_revision: number;
      readonly inflight_streams: ResetStreamInfo[];
    }
  | {
      readonly type: "channel_stalled";
      readonly peer_id: string;
      readonly scope: number;
      readonly channel_id: number;
    }
  | {
      /**
       * A channel ended here. `error` is a code like `delivery_uncertain`, or
       * `packet` after a message that was longer than this side allows.
       */
      readonly type: "channel_failed";
      readonly peer_id: string;
      readonly scope: number;
      readonly channel_id: number;
      readonly error: string;
    }
  | {
      /** So many more messages of a named channel have arrived, oldest first. */
      readonly type: "messages_delivered";
      readonly peer_id: string;
      readonly scope: number;
      readonly channel_id: number;
      readonly count: number;
    };

/** Result of {@link LeyNetMesh.ingestDatagram} or {@link LeyNetMesh.tick}. */
export interface StepSummary {
  readonly outbound_count: number;
  readonly inbound_messages: number;
  readonly events: MeshEvent[];
  readonly meeting_peers?: string[];
}

/** Options for {@link LeyNetMesh.openChannel}. */
export interface OpenChannelOptions extends ChannelProfileOptions {
  peerId: string;
  scope: number;
  channelId: number;
}

/** Options for {@link LeyNetMesh.openNamedChannel}. */
export interface OpenNamedChannelOptions {
  peerId: string;
  /** 1 to 128 printable ASCII characters without spaces, the same on both sides. */
  name: string;
  /** What the channel is for (default `"messages"`). */
  kind?: NamedChannelKind;
  /** Number of an independent stream, for kind `"stream"` only. */
  stream?: number;
  /** Wait until the peer opens the name, instead of looking for it. */
  passive?: boolean;
  /** Lifetime of the updates that this side sends, up to one day (default: no limit). */
  ttlMs?: number;
}

/** Result of {@link LeyNetMesh.openChannel} and {@link LeyNetMesh.openNamedChannel}. */
export interface OpenChannelSummary {
  readonly peer_id: string;
  readonly scope: number;
  readonly channel_id: number;
  readonly path_revision: number;
  readonly outbound_count: number;
}

/** Result of {@link LeyNetMesh.sendMessage}. */
export interface SendMessageSummary {
  readonly frames_queued: number;
  readonly inflight: number;
  readonly outbound_count: number;
}

/** One outbound encrypted `LNM1` datagram destined for `peerId`. */
export interface OutboundDatagram {
  readonly peerId: string;
  readonly bytes: Uint8Array;
}

/** One complete inbound message. */
export interface InboundChannelMessage {
  readonly peerId: string;
  /** 0 for a named channel. */
  readonly scope: number;
  readonly channelId: number;
  readonly streamId: number;
  readonly isMutation: boolean;
  readonly payload: Uint8Array;
  /** When an update expires, in Unix milliseconds. 0 for never. */
  readonly expiresAtMs: number;
}

/** Generate a fresh X25519 identity inside WebAssembly. */
export function generateIdentity(wasm: LeyNetWasm): GeneratedIdentity {
  wasm.checkStatus(wasm.exports.leynet_wasm_identity_generate());
  return wasm.takeResultJson<GeneratedIdentity>();
}

/** Derive public identity metadata from a raw 32-byte X25519 secret. */
export function identityFromSecret(wasm: LeyNetWasm, secretBytes: Uint8Array): PublicIdentity {
  wasm.withBytes(secretBytes, (ptr, len) => {
    wasm.checkStatus(wasm.exports.leynet_wasm_identity_from_secret(ptr, len));
  });
  return wasm.takeResultJson<PublicIdentity>();
}

/** Derive an independent profile identity from a 32-byte root secret and 16-byte salt. */
export function deriveProfileIdentity(
  wasm: LeyNetWasm,
  rootSecret: Uint8Array,
  salt: Uint8Array,
): GeneratedIdentity {
  wasm.withBytes(rootSecret, (rootPtr, rootLen) => {
    wasm.withBytes(salt, (saltPtr, saltLen) => {
      wasm.checkStatus(
        wasm.exports.leynet_wasm_identity_derive_profile(rootPtr, rootLen, saltPtr, saltLen),
      );
    });
  });
  return wasm.takeResultJson<GeneratedIdentity>();
}

/** Validate a `lyn1-<64hex>` contact card and return its normalized form and peer ID. */
export function validateContactCard(wasm: LeyNetWasm, card: string): PublicIdentity {
  wasm.withString(card, (ptr, len) => {
    wasm.checkStatus(wasm.exports.leynet_wasm_validate_card(ptr, len));
  });
  return wasm.takeResultJson<PublicIdentity>();
}

/** Derive an 8-byte `app_domain` from an application namespace string. */
export function deriveAppDomain(wasm: LeyNetWasm, namespace: string): Uint8Array {
  wasm.withString(namespace, (ptr, len) => {
    wasm.checkStatus(wasm.exports.leynet_wasm_app_domain(ptr, len));
  });
  return wasm.takeResultBytes();
}

/** Format and validate `lyn1/<endpoint>/<8digits>` and `leynet://pair/<hex>`. */
export function formatPairCode(
  wasm: LeyNetWasm,
  endpoint: string,
  digits: string,
): ParsedPairCode {
  wasm.withString(endpoint, (epPtr, epLen) => {
    wasm.withString(digits, (dPtr, dLen) => {
      wasm.checkStatus(wasm.exports.leynet_wasm_format_pair_code(epPtr, epLen, dPtr, dLen));
    });
  });
  return wasm.takeResultJson<ParsedPairCode>();
}

/** Parse either `lyn1/<endpoint>/<8digits>` or `leynet://pair/<hex>`. */
export function parsePairCode(wasm: LeyNetWasm, input: string): ParsedPairCode {
  wasm.withString(input, (ptr, len) => {
    wasm.checkStatus(wasm.exports.leynet_wasm_parse_pair_code(ptr, len));
  });
  return wasm.takeResultJson<ParsedPairCode>();
}

function decodePairingStep(raw: RawPairingStep): PairingStep {
  switch (raw.status) {
    case "reserved":
      return { status: "reserved", code: raw.code ?? "" };
    case "registered":
      return { status: "registered" };
    case "matched":
      return { status: "matched" };
    case "send":
      return {
        status: "send",
        outbound: hexToBytes(raw.outbound_hex ?? ""),
        matched: Boolean(raw.matched),
      };
    case "verified":
      return {
        status: "verified",
        peerCard: raw.peer_card ?? "",
        peerId: raw.peer_id ?? "",
        peerPublicKeyHex: raw.peer_public_key_hex ?? "",
        appSecretHex: raw.app_secret_hex ?? "",
      };
    case "complete":
      return {
        status: "complete",
        peerCard: raw.peer_card ?? "",
        peerId: raw.peer_id ?? "",
        peerPublicKeyHex: raw.peer_public_key_hex ?? "",
        appSecretHex: raw.app_secret_hex ?? "",
      };
  }
}

/** One-time 8-digit SPAKE2 pairing state machine for the Offerer role. */
export class PairingOfferer {
  private readonly wasm: LeyNetWasm;
  private handle: number;
  private currentCode: string;
  readonly reserveFrame: Uint8Array;
  readonly fixedFrame: Uint8Array;

  private constructor(
    wasm: LeyNetWasm,
    handle: number,
    code: string,
    reserveFrame: Uint8Array,
    fixedFrame: Uint8Array,
  ) {
    this.wasm = wasm;
    this.handle = handle;
    this.currentCode = code;
    this.reserveFrame = reserveFrame;
    this.fixedFrame = fixedFrame;
  }

  static create(wasm: LeyNetWasm, options: OffererOptions): PairingOfferer {
    const payload: Record<string, unknown> = {
      local_public_key_hex: options.localPublicKeyHex,
      purpose: options.purpose ?? 0,
    };
    if (options.appDomainHex !== undefined) payload.app_domain_hex = options.appDomainHex;
    if (options.minTens !== undefined) payload.min_tens = options.minTens;
    if (options.maxTens !== undefined) payload.max_tens = options.maxTens;
    if (options.parity !== undefined) payload.parity = options.parity;
    if (options.code !== undefined) payload.code = options.code;

    const handle = wasm.withJson(payload, (ptr, len) =>
      wasm.checkStatus(wasm.exports.leynet_wasm_offerer_create(ptr, len)),
    );
    const created = wasm.takeResultJson<{
      handle: number;
      code: string;
      reserve_frame_hex: string;
      fixed_frame_hex: string;
    }>();
    return new PairingOfferer(
      wasm,
      handle,
      created.code,
      hexToBytes(created.reserve_frame_hex),
      hexToBytes(created.fixed_frame_hex),
    );
  }

  get code(): string {
    return this.currentCode;
  }

  step(switchMessage: Uint8Array): PairingStep {
    this.ensureOpen();
    this.wasm.withBytes(switchMessage, (ptr, len) => {
      this.wasm.checkStatus(this.wasm.exports.leynet_wasm_offerer_step(this.handle, ptr, len));
    });
    const parsed = decodePairingStep(this.wasm.takeResultJson<RawPairingStep>());
    if (parsed.status === "reserved") {
      this.currentCode = parsed.code;
    }
    return parsed;
  }

  /** Produce the final 32-byte `offerer_proof` after approving/persisting the peer. */
  confirm(): Uint8Array {
    this.ensureOpen();
    this.wasm.checkStatus(this.wasm.exports.leynet_wasm_offerer_confirm(this.handle));
    return this.wasm.takeResultBytes();
  }

  /**
   * Produce the 32 bytes for a verified joiner that is not wanted. It would take its
   * code for a wrong one otherwise.
   */
  refuse(): Uint8Array {
    this.ensureOpen();
    this.wasm.checkStatus(this.wasm.exports.leynet_wasm_offerer_refuse(this.handle));
    return this.wasm.takeResultBytes();
  }

  /** Reset for a retry attempt (max 3 total) and return a fresh `ROLE_OFFERER` frame. */
  resetForRetry(): Uint8Array {
    this.ensureOpen();
    this.wasm.checkStatus(this.wasm.exports.leynet_wasm_offerer_reset_for_retry(this.handle));
    return this.wasm.takeResultBytes();
  }

  destroy(): void {
    if (this.handle > 0) {
      const h = this.handle;
      this.handle = 0;
      this.wasm.exports.leynet_wasm_offerer_destroy(h);
    }
  }

  private ensureOpen(): void {
    if (this.handle <= 0) {
      throw new LeyNetWasmError(-13, "invalid_handle: PairingOfferer already destroyed");
    }
  }
}

/** One-time 8-digit SPAKE2 pairing state machine for the Joiner role. */
export class PairingJoiner {
  private readonly wasm: LeyNetWasm;
  private handle: number;
  readonly registrationFrame: Uint8Array;

  private constructor(wasm: LeyNetWasm, handle: number, registrationFrame: Uint8Array) {
    this.wasm = wasm;
    this.handle = handle;
    this.registrationFrame = registrationFrame;
  }

  static create(wasm: LeyNetWasm, options: JoinerOptions): PairingJoiner {
    const payload: Record<string, unknown> = {
      local_public_key_hex: options.localPublicKeyHex,
      purpose: options.purpose ?? 0,
      code: options.code,
    };
    if (options.appDomainHex !== undefined) payload.app_domain_hex = options.appDomainHex;

    const handle = wasm.withJson(payload, (ptr, len) =>
      wasm.checkStatus(wasm.exports.leynet_wasm_joiner_create(ptr, len)),
    );
    const created = wasm.takeResultJson<{
      handle: number;
      registration_frame_hex: string;
    }>();
    return new PairingJoiner(wasm, handle, hexToBytes(created.registration_frame_hex));
  }

  step(switchMessage: Uint8Array): PairingStep {
    this.ensureOpen();
    this.wasm.withBytes(switchMessage, (ptr, len) => {
      this.wasm.checkStatus(this.wasm.exports.leynet_wasm_joiner_step(this.handle, ptr, len));
    });
    return decodePairingStep(this.wasm.takeResultJson<RawPairingStep>());
  }

  destroy(): void {
    if (this.handle > 0) {
      const h = this.handle;
      this.handle = 0;
      this.wasm.exports.leynet_wasm_joiner_destroy(h);
    }
  }

  private ensureOpen(): void {
    if (this.handle <= 0) {
      throw new LeyNetWasmError(-13, "invalid_handle: PairingJoiner already destroyed");
    }
  }
}

function serializeChannelProfile(profile?: ChannelProfileOptions): Record<string, number> {
  const out: Record<string, number> = {};
  if (!profile) return out;
  if (profile.maxMessageBytes !== undefined) out.max_message_bytes = profile.maxMessageBytes;
  if (profile.initialCredit !== undefined) out.initial_credit = profile.initialCredit;
  if (profile.maxOutboundQueue !== undefined) out.max_outbound_queue = profile.maxOutboundQueue;
  if (profile.retransmitIntervalMs !== undefined) {
    out.retransmit_interval_ms = profile.retransmitIntervalMs;
  }
  if (profile.maxRetransmits !== undefined) out.max_retransmits = profile.maxRetransmits;
  return out;
}

/**
 * Authenticated Noise KK mesh (`LNM1`), bilateral `/v1/meet` data-channel
 * registration (`LNR1`), and reliable ordered `LNC1` channel engine.
 */
export class LeyNetMesh {
  private readonly wasm: LeyNetWasm;
  private handle: number;
  readonly id: string;
  readonly card: string;
  readonly appDomainHex: string;

  private constructor(
    wasm: LeyNetWasm,
    handle: number,
    id: string,
    card: string,
    appDomainHex: string,
  ) {
    this.wasm = wasm;
    this.handle = handle;
    this.id = id;
    this.card = card;
    this.appDomainHex = appDomainHex;
  }

  static create(wasm: LeyNetWasm, options: MeshOptions): LeyNetMesh {
    const payload: Record<string, unknown> = {
      secret_hex: options.secretHex,
    };
    if (options.appNamespace !== undefined) payload.app_namespace = options.appNamespace;
    if (options.appDomainHex !== undefined) payload.app_domain_hex = options.appDomainHex;
    if (options.contacts !== undefined) payload.contacts = options.contacts;
    if (options.defaultChannelProfile !== undefined) {
      payload.default_channel_profile = serializeChannelProfile(options.defaultChannelProfile);
    }
    const handle = wasm.withJson(payload, (ptr, len) =>
      wasm.checkStatus(wasm.exports.leynet_wasm_mesh_create(ptr, len)),
    );
    const created = wasm.takeResultJson<{
      handle: number;
      id: string;
      card: string;
      app_domain_hex: string;
    }>();
    return new LeyNetMesh(wasm, handle, created.id, created.card, created.app_domain_hex);
  }

  static importState(wasm: LeyNetWasm, stateJson: string): LeyNetMesh {
    const handle = wasm.withString(stateJson, (ptr, len) =>
      wasm.checkStatus(wasm.exports.leynet_wasm_mesh_import_state(ptr, len)),
    );
    const created = wasm.takeResultJson<{
      handle: number;
      id: string;
      card: string;
      app_domain_hex: string;
    }>();
    return new LeyNetMesh(wasm, handle, created.id, created.card, created.app_domain_hex);
  }

  /** Export mesh state JSON (pass `includeSecret = true` for full persistence). */
  exportState(includeSecret = false): string {
    this.ensureOpen();
    this.wasm.checkStatus(
      this.wasm.exports.leynet_wasm_mesh_export_state(this.handle, includeSecret ? 1 : 0),
    );
    const raw = this.wasm.takeResultBytes();
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(raw);
    } finally {
      raw.fill(0);
    }
  }

  /** Add or update a pinned contact and return its normalized `{ id, card }`. */
  addContact(contact: ContactInput): { readonly id: string; readonly card: string } {
    this.ensureOpen();
    const payload: Record<string, unknown> = {
      name: contact.name,
      card: contact.card,
    };
    if (contact.access !== undefined) payload.access = contact.access;
    this.wasm.withJson(payload, (ptr, len) => {
      this.wasm.checkStatus(this.wasm.exports.leynet_wasm_mesh_add_contact(this.handle, ptr, len));
    });
    return this.wasm.takeResultJson<{ id: string; card: string }>();
  }

  /** Pin the authenticated owner of a managed network on a fresh mesh. */
  pinOwner(owner: { name: string; card: string }): string {
    this.ensureOpen();
    this.wasm.withJson(owner, (ptr, len) => {
      this.wasm.checkStatus(this.wasm.exports.leynet_wasm_mesh_pin_owner(this.handle, ptr, len));
    });
    return this.wasm.takeResultJson<string>();
  }

  /** Remove a contact by 16-char hex peer ID. */
  removeContact(peerId: string): boolean {
    this.ensureOpen();
    this.wasm.withString(peerId, (ptr, len) => {
      this.wasm.checkStatus(
        this.wasm.exports.leynet_wasm_mesh_remove_contact(this.handle, ptr, len),
      );
    });
    return this.wasm.takeResultJson<{ removed: boolean }>().removed;
  }

  /** Compute bilateral `/v1/meet` `LNR1` `KIND_DATA` registration frame for `peerId`. */
  dataRegistration(peerId: string): DataRegistration {
    this.ensureOpen();
    this.wasm.withString(peerId, (ptr, len) => {
      this.wasm.checkStatus(
        this.wasm.exports.leynet_wasm_mesh_data_registration(this.handle, ptr, len),
      );
    });
    const raw = this.wasm.takeResultJson<{
      peer_id: string;
      role: number;
      is_offerer: boolean;
      room_hex: string;
      frame_hex: string;
    }>();
    return {
      peerId: raw.peer_id,
      role: raw.role,
      isOfferer: raw.is_offerer,
      roomHex: raw.room_hex,
      frame: hexToBytes(raw.frame_hex),
    };
  }

  /** Query non-secret mesh and per-peer status at `nowMs`. */
  status(nowMs: number | bigint = Date.now()): MeshStatus {
    this.ensureOpen();
    this.wasm.checkStatus(this.wasm.exports.leynet_wasm_mesh_status(this.handle, toU64Ms(nowMs)));
    return this.wasm.takeResultJson<MeshStatus>();
  }

  /** Check whether `peerId` has an active bidirectional Noise KK session. */
  isPeerLive(peerId: string, nowMs: number | bigint = Date.now()): boolean {
    const snap = this.status(nowMs);
    return snap.peers.some((p) => p.id === peerId && p.online);
  }

  /** Grant an explicit non-zero `AppScope` (`1..=255`) for `peerId`. */
  grantScope(peerId: string, scope: number): void {
    this.ensureOpen();
    this.wasm.withString(peerId, (ptr, len) => {
      this.wasm.checkStatus(
        this.wasm.exports.leynet_wasm_mesh_grant_scope(this.handle, ptr, len, scope),
      );
    });
  }

  /** Revoke an `AppScope` (`1..=255`) for `peerId`. */
  revokeScope(peerId: string, scope: number): void {
    this.ensureOpen();
    this.wasm.withString(peerId, (ptr, len) => {
      this.wasm.checkStatus(
        this.wasm.exports.leynet_wasm_mesh_revoke_scope(this.handle, ptr, len, scope),
      );
    });
  }

  /** Ingest one encrypted `LNM1` datagram from `/v1/meet` or WebRTC. */
  ingestDatagram(
    datagram: Uint8Array,
    expectedPeerId?: string,
    nowMs: number | bigint = Date.now(),
  ): StepSummary {
    this.ensureOpen();
    const ts = toU64Ms(nowMs);
    this.wasm.withBytes(datagram, (dataPtr, dataLen) => {
      if (expectedPeerId) {
        this.wasm.withString(expectedPeerId, (peerPtr, peerLen) => {
          this.wasm.checkStatus(
            this.wasm.exports.leynet_wasm_mesh_ingest_datagram(
              this.handle,
              peerPtr,
              peerLen,
              dataPtr,
              dataLen,
              ts,
            ),
          );
        });
      } else {
        this.wasm.checkStatus(
          this.wasm.exports.leynet_wasm_mesh_ingest_datagram(
            this.handle,
            0,
            0,
            dataPtr,
            dataLen,
            ts,
          ),
        );
      }
    });
    return this.wasm.takeResultJson<StepSummary>();
  }

  /** Drive Noise KK handshakes, keepalives, and `LNC1` retransmit/fencing timers. */
  tick(nowMs: number | bigint = Date.now()): StepSummary {
    this.ensureOpen();
    this.wasm.checkStatus(this.wasm.exports.leynet_wasm_mesh_tick(this.handle, toU64Ms(nowMs)));
    return this.wasm.takeResultJson<StepSummary>();
  }

  /** Drain all pending outbound encrypted `LNM1` datagrams. */
  drainOutbound(): OutboundDatagram[] {
    this.ensureOpen();
    this.wasm.checkStatus(this.wasm.exports.leynet_wasm_mesh_drain_outbound(this.handle));
    const buf = this.wasm.takeResultBytes();
    if (buf.byteLength < 4) return [];
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const count = view.getUint32(0, false);
    const out: OutboundDatagram[] = [];
    let offset = 4;
    for (let i = 0; i < count; i++) {
      if (offset + 12 > buf.byteLength) {
        throw new LeyNetWasmError(-4, "packet: truncated outbound datagram batch");
      }
      const peerId = bytesToHex(buf.subarray(offset, offset + 8));
      offset += 8;
      const frameLen = view.getUint32(offset, false);
      offset += 4;
      if (offset + frameLen > buf.byteLength) {
        throw new LeyNetWasmError(-4, "packet: truncated outbound datagram frame");
      }
      const bytes = buf.slice(offset, offset + frameLen);
      offset += frameLen;
      out.push({ peerId, bytes });
    }
    return out;
  }

  /** Open a reliable ordered `LNC1` channel on `(peerId, scope, channelId)`. */
  openChannel(
    options: OpenChannelOptions,
    nowMs: number | bigint = Date.now(),
  ): OpenChannelSummary {
    this.ensureOpen();
    const payload = {
      peer_id: options.peerId,
      scope: options.scope,
      channel_id: options.channelId,
      ...serializeChannelProfile(options),
    };
    this.wasm.withJson(payload, (ptr, len) => {
      this.wasm.checkStatus(
        this.wasm.exports.leynet_wasm_mesh_open_channel(this.handle, ptr, len, toU64Ms(nowMs)),
      );
    });
    return this.wasm.takeResultJson<OpenChannelSummary>();
  }

  /**
   * Open a channel of the native application API. An event says when it is ready.
   * Until then sending fails with `unavailable`. Address it with scope 0 and the
   * returned channel ID.
   */
  openNamedChannel(options: OpenNamedChannelOptions, nowMs = Date.now()): OpenChannelSummary {
    this.ensureOpen();
    const payload = {
      peer_id: options.peerId,
      kind: NAMED_CHANNEL_KINDS.indexOf(options.kind ?? "messages"),
      name: options.name,
      stream: options.stream,
      passive: options.passive,
      ttl_ms: options.ttlMs,
    };
    this.wasm.withJson(payload, (ptr, len) => {
      this.wasm.checkStatus(
        this.wasm.exports.leynet_wasm_mesh_open_named_channel(
          this.handle,
          ptr,
          len,
          BigInt(nowMs),
        ),
      );
    });
    return this.wasm.takeResultJson<OpenChannelSummary>();
  }

  /** Send a binary message on an open channel, reliable unless its kind is not. */
  sendMessage(
    peerId: string,
    scope: number,
    channelId: number,
    streamId: number,
    payload: Uint8Array,
    options: { isMutation?: boolean } = {},
    nowMs: number | bigint = Date.now(),
  ): SendMessageSummary {
    this.ensureOpen();
    const isMutation = options.isMutation ? 1 : 0;
    const ts = toU64Ms(nowMs);
    this.wasm.withString(peerId, (peerPtr, peerLen) => {
      this.wasm.withBytes(payload, (payloadPtr, payloadLen) => {
        this.wasm.checkStatus(
          this.wasm.exports.leynet_wasm_mesh_send_message(
            this.handle,
            peerPtr,
            peerLen,
            scope,
            channelId,
            streamId,
            isMutation,
            payloadPtr,
            payloadLen,
            ts,
          ),
        );
      });
    });
    return this.wasm.takeResultJson<SendMessageSummary>();
  }

  /** Pop the next complete inbound message, or `null` if empty. */
  recvMessage(): InboundChannelMessage | null {
    this.ensureOpen();
    const len = this.wasm.checkStatus(this.wasm.exports.leynet_wasm_mesh_recv_message(this.handle));
    if (len === 0) {
      this.wasm.exports.leynet_wasm_clear_result();
      return null;
    }
    const buf = this.wasm.takeResultBytes();
    if (buf.byteLength < 30) {
      throw new LeyNetWasmError(-4, "packet: truncated inbound channel message");
    }
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const peerId = bytesToHex(buf.subarray(0, 8));
    const scope = buf[8]!;
    const isMutation = buf[9]! !== 0;
    const channelId = view.getUint32(10, false);
    const streamId = view.getUint32(14, false);
    const payloadLen = view.getUint32(18, false);
    if (30 + payloadLen > buf.byteLength) {
      throw new LeyNetWasmError(-4, "packet: truncated inbound message payload");
    }
    const payload = buf.slice(22, 22 + payloadLen);
    const expiresAtMs = Number(view.getBigUint64(22 + payloadLen, false));
    return { peerId, scope, channelId, streamId, isMutation, payload, expiresAtMs };
  }

  /** Drain all currently queued complete inbound messages. */
  recvAllMessages(): InboundChannelMessage[] {
    const out: InboundChannelMessage[] = [];
    for (;;) {
      const next = this.recvMessage();
      if (!next) break;
      out.push(next);
    }
    return out;
  }

  /** Gracefully close a channel and queue its `CLOSE` frame. */
  closeChannel(
    peerId: string,
    scope: number,
    channelId: number,
    nowMs: number | bigint = Date.now(),
  ): number {
    this.ensureOpen();
    this.wasm.withString(peerId, (ptr, len) => {
      this.wasm.checkStatus(
        this.wasm.exports.leynet_wasm_mesh_close_channel(
          this.handle,
          ptr,
          len,
          scope,
          channelId,
          toU64Ms(nowMs),
        ),
      );
    });
    return this.wasm.takeResultJson<{ outbound_count: number }>().outbound_count;
  }

  /**
   * Say how many bytes of a channel's messages the application has not read yet.
   * They use up the window, so that the peer waits for a slow reader.
   */
  setChannelUnread(
    peerId: string,
    scope: number,
    channelId: number,
    bytes: number,
    nowMs: number | bigint = Date.now(),
  ): void {
    this.ensureOpen();
    this.wasm.withString(peerId, (ptr, len) => {
      this.wasm.checkStatus(
        this.wasm.exports.leynet_wasm_mesh_set_channel_unread(
          this.handle,
          ptr,
          len,
          scope,
          channelId,
          Math.min(Math.ceil(bytes / LNC1_MAX_FRAME_PAYLOAD), 0xffff_ffff),
          toU64Ms(nowMs),
        ),
      );
    });
  }

  /** Explicitly reset a peer path and fence active channels. */
  resetPeerPath(peerId: string, nowMs: number | bigint = Date.now()): MeshEvent[] {
    this.ensureOpen();
    this.wasm.withString(peerId, (ptr, len) => {
      this.wasm.checkStatus(
        this.wasm.exports.leynet_wasm_mesh_reset_peer_path(this.handle, ptr, len, toU64Ms(nowMs)),
      );
    });
    return this.wasm.takeResultJson<MeshEvent[]>();
  }

  /** Queue `BYE` frames to all connected peers and reset sessions cleanly. */
  farewell(nowMs: number | bigint = Date.now()): number {
    this.ensureOpen();
    this.wasm.checkStatus(this.wasm.exports.leynet_wasm_mesh_farewell(this.handle, toU64Ms(nowMs)));
    return this.wasm.takeResultJson<{ outbound_count: number }>().outbound_count;
  }

  /** Destroy this mesh handle and zeroize its secret key in WASM memory. */
  destroy(): void {
    if (this.handle > 0) {
      const h = this.handle;
      this.handle = 0;
      this.wasm.exports.leynet_wasm_mesh_destroy(h);
    }
  }

  private ensureOpen(): void {
    if (this.handle <= 0) {
      throw new LeyNetWasmError(-13, "invalid_handle: LeyNetMesh already destroyed");
    }
  }
}

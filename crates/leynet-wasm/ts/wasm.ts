/**
 * Low-level WebAssembly loader and bounded linear-memory bridge for `leynet-wasm`.
 *
 * Zero external dependencies: relies solely on standard `WebAssembly`,
 * `crypto.getRandomValues`, `TextEncoder`, and `TextDecoder`, working across
 * browsers, Node.js, Deno, Bun, and Cloudflare Workers.
 */

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });
const MAX_CRYPTO_CHUNK = 65_536;

/** Raw exported C-ABI functions from `leynet_wasm.wasm`. */
export interface LeyNetWasmExports extends WebAssembly.Exports {
  readonly memory: WebAssembly.Memory;

  wasm_alloc(len: number): number;
  wasm_dealloc(ptr: number, len: number): void;

  leynet_wasm_version(outPtr: number, outCap: number): number;
  leynet_wasm_result_ptr(): number;
  leynet_wasm_result_len(): number;
  leynet_wasm_clear_result(): void;
  leynet_wasm_last_error(outPtr: number, outCap: number): number;
  leynet_wasm_last_error_ptr(): number;
  leynet_wasm_last_error_len(): number;

  leynet_wasm_identity_generate(): number;
  leynet_wasm_identity_from_secret(secretPtr: number, secretLen: number): number;
  leynet_wasm_identity_derive_profile(
    rootPtr: number,
    rootLen: number,
    saltPtr: number,
    saltLen: number,
  ): number;
  leynet_wasm_validate_card(cardPtr: number, cardLen: number): number;
  leynet_wasm_app_domain(nsPtr: number, nsLen: number): number;

  leynet_wasm_format_pair_code(
    epPtr: number,
    epLen: number,
    digitsPtr: number,
    digitsLen: number,
  ): number;
  leynet_wasm_parse_pair_code(inputPtr: number, inputLen: number): number;

  leynet_wasm_offerer_create(configPtr: number, configLen: number): number;
  leynet_wasm_offerer_step(handle: number, msgPtr: number, msgLen: number): number;
  leynet_wasm_offerer_confirm(handle: number): number;
  leynet_wasm_offerer_refuse(handle: number): number;
  leynet_wasm_offerer_reset_for_retry(handle: number): number;
  leynet_wasm_offerer_destroy(handle: number): number;

  leynet_wasm_joiner_create(configPtr: number, configLen: number): number;
  leynet_wasm_joiner_step(handle: number, msgPtr: number, msgLen: number): number;
  leynet_wasm_joiner_destroy(handle: number): number;

  leynet_wasm_mesh_create(configPtr: number, configLen: number): number;
  leynet_wasm_mesh_import_state(jsonPtr: number, jsonLen: number): number;
  leynet_wasm_mesh_export_state(handle: number, includeSecret: number): number;
  leynet_wasm_mesh_destroy(handle: number): number;
  leynet_wasm_mesh_add_contact(handle: number, jsonPtr: number, jsonLen: number): number;
  leynet_wasm_mesh_pin_owner(handle: number, jsonPtr: number, jsonLen: number): number;
  leynet_wasm_mesh_remove_contact(handle: number, peerPtr: number, peerLen: number): number;
  leynet_wasm_mesh_data_registration(handle: number, peerPtr: number, peerLen: number): number;
  leynet_wasm_mesh_status(handle: number, nowMs: bigint): number;
  leynet_wasm_mesh_grant_scope(
    handle: number,
    peerPtr: number,
    peerLen: number,
    scope: number,
  ): number;
  leynet_wasm_mesh_revoke_scope(
    handle: number,
    peerPtr: number,
    peerLen: number,
    scope: number,
  ): number;
  leynet_wasm_mesh_ingest_datagram(
    handle: number,
    peerPtr: number,
    peerLen: number,
    dataPtr: number,
    dataLen: number,
    nowMs: bigint,
  ): number;
  leynet_wasm_mesh_tick(handle: number, nowMs: bigint): number;
  leynet_wasm_mesh_drain_outbound(handle: number): number;
  leynet_wasm_mesh_open_channel(
    handle: number,
    jsonPtr: number,
    jsonLen: number,
    nowMs: bigint,
  ): number;
  leynet_wasm_mesh_open_named_channel(
    handle: number,
    jsonPtr: number,
    jsonLen: number,
    nowMs: bigint,
  ): number;
  leynet_wasm_mesh_send_message(
    handle: number,
    peerPtr: number,
    peerLen: number,
    scope: number,
    channelId: number,
    streamId: number,
    isMutation: number,
    payloadPtr: number,
    payloadLen: number,
    nowMs: bigint,
  ): number;
  leynet_wasm_mesh_recv_message(handle: number): number;
  leynet_wasm_mesh_close_channel(
    handle: number,
    peerPtr: number,
    peerLen: number,
    scope: number,
    channelId: number,
    nowMs: bigint,
  ): number;
  leynet_wasm_mesh_set_channel_unread(
    handle: number,
    peerPtr: number,
    peerLen: number,
    scope: number,
    channelId: number,
    frames: number,
    nowMs: bigint,
  ): number;
  leynet_wasm_mesh_reset_peer_path(
    handle: number,
    peerPtr: number,
    peerLen: number,
    nowMs: bigint,
  ): number;
  leynet_wasm_mesh_farewell(handle: number, nowMs: bigint): number;

  leynet_wasm_sha256_new(): number;
  leynet_wasm_sha256_update(handle: number, dataPtr: number, dataLen: number): number;
  leynet_wasm_sha256_finalize(handle: number): number;
  leynet_wasm_sha256_destroy(handle: number): number;
}

/** Structured error thrown when a `leynet-wasm` C-ABI call fails. */
export class LeyNetWasmError extends Error {
  readonly code: number;
  readonly machineCode: string;

  constructor(code: number, rawMessage: string) {
    const colon = rawMessage.indexOf(":");
    const machineCode = colon > 0 ? rawMessage.slice(0, colon).trim() : "unknown";
    super(rawMessage || `leynet-wasm error (${code})`);
    this.name = "LeyNetWasmError";
    this.code = code;
    this.machineCode = machineCode;
  }
}

/** Input source accepted by {@link loadLeyNetWasm}. */
export type WasmSource =
  | BufferSource
  | WebAssembly.Module
  | Response
  | PromiseLike<Response>;

/** Optional overrides for WASM instantiation. */
export interface LoadWasmOptions {
  /** Custom CSPRNG filling `dest` with cryptographically secure random bytes. */
  getRandomValues?: (dest: Uint8Array) => void;
}

/** Encode raw bytes as lowercase hexadecimal. */
export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

/** Decode a strict even-length hexadecimal string into a `Uint8Array`. */
export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 !== 0) {
    throw new LeyNetWasmError(-1, "invalid_arg: hex string must have even length");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi = hexNibble(hex.charCodeAt(i * 2));
    const lo = hexNibble(hex.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) {
      throw new LeyNetWasmError(-1, "invalid_arg: invalid hexadecimal character");
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function hexNibble(ch: number): number {
  if (ch >= 0x30 && ch <= 0x39) return ch - 0x30;
  if (ch >= 0x61 && ch <= 0x66) return ch - 0x61 + 10;
  if (ch >= 0x41 && ch <= 0x46) return ch - 0x41 + 10;
  return -1;
}

/** Convert a millisecond timestamp (`number | bigint`) into an unsigned 64-bit `bigint`. */
export function toU64Ms(value: number | bigint = Date.now()): bigint {
  if (typeof value === "bigint") {
    if (value < 0n || value > 0xffff_ffff_ffff_ffffn) {
      throw new LeyNetWasmError(-1, "invalid_arg: timestamp out of u64 range");
    }
    return value;
  }
  if (!Number.isFinite(value) || value < 0) {
    throw new LeyNetWasmError(-1, "invalid_arg: timestamp must be a finite non-negative number");
  }
  return BigInt(Math.trunc(value));
}

/** Low-level instantiated `leynet-wasm` bridge. */
export class LeyNetWasm {
  readonly exports: LeyNetWasmExports;

  constructor(exports: LeyNetWasmExports) {
    this.exports = exports;
  }

  /** Semantic version of the compiled `leynet-wasm` module. */
  version(): string {
    this.checkStatus(this.exports.leynet_wasm_version(0, 0));
    return TEXT_DECODER.decode(this.takeResultBytes());
  }

  /** Copy bytes into WASM linear memory, invoke `fn`, then zeroize and free. */
  withBytes<T>(bytes: Uint8Array, fn: (ptr: number, len: number) => T): T {
    if (bytes.byteLength === 0) {
      return fn(0, 0);
    }
    const ptr = this.exports.wasm_alloc(bytes.byteLength);
    if (ptr === 0) {
      throw new LeyNetWasmError(-7, "capacity: wasm_alloc refused allocation");
    }
    try {
      new Uint8Array(this.exports.memory.buffer, ptr, bytes.byteLength).set(bytes);
      return fn(ptr, bytes.byteLength);
    } finally {
      this.exports.wasm_dealloc(ptr, bytes.byteLength);
    }
  }

  /** Encode UTF-8 string into WASM linear memory, invoke `fn`, then zeroize and free. */
  withString<T>(text: string, fn: (ptr: number, len: number) => T): T {
    const encoded = TEXT_ENCODER.encode(text);
    try {
      return this.withBytes(encoded, fn);
    } finally {
      encoded.fill(0);
    }
  }

  /** Encode JSON value into WASM linear memory, invoke `fn`, then zeroize and free. */
  withJson<T>(value: unknown, fn: (ptr: number, len: number) => T): T {
    return this.withString(JSON.stringify(value), fn);
  }

  /** Throw {@link LeyNetWasmError} if `status < 0`, otherwise return `status`. */
  checkStatus(status: number): number {
    if (status < 0) {
      const msg = this.readLastError();
      throw new LeyNetWasmError(status, msg);
    }
    return status;
  }

  /** Read and clear the shared result buffer, returning a fresh owned `Uint8Array`. */
  takeResultBytes(): Uint8Array {
    const len = this.exports.leynet_wasm_result_len();
    const ptr = this.exports.leynet_wasm_result_ptr();
    try {
      if (len === 0 || ptr === 0) {
        return new Uint8Array(0);
      }
      return new Uint8Array(this.exports.memory.buffer, ptr, len).slice();
    } finally {
      this.exports.leynet_wasm_clear_result();
    }
  }

  /** Read, parse, and clear a JSON payload from the shared result buffer. */
  takeResultJson<T>(): T {
    const raw = this.takeResultBytes();
    try {
      return JSON.parse(TEXT_DECODER.decode(raw)) as T;
    } finally {
      raw.fill(0);
    }
  }

  /** Read the redacted last error message from WASM linear memory. */
  readLastError(): string {
    const len = this.exports.leynet_wasm_last_error_len();
    const ptr = this.exports.leynet_wasm_last_error_ptr();
    if (len === 0 || ptr === 0) {
      return "";
    }
    const copy = new Uint8Array(this.exports.memory.buffer, ptr, len).slice();
    return TEXT_DECODER.decode(copy);
  }
}

const SHA256_CHUNK_BYTES = 256 * 1024;

/**
 * Incremental streaming SHA-256 hasher backed by `leynet-wasm` linear memory.
 * Enables O(1)-RAM verification for arbitrary-size `LFT1` streams without
 * copying full buffers or requiring secure-context `crypto.subtle`.
 */
export class WasmSha256 {
  private handle: number;

  constructor(private readonly wasm: LeyNetWasm) {
    this.handle = wasm.checkStatus(wasm.exports.leynet_wasm_sha256_new());
  }

  /** Feed bytes into the streaming digest. */
  update(bytes: Uint8Array): this {
    if (this.handle <= 0) {
      throw new LeyNetWasmError(-13, "invalid_handle: WasmSha256 already finalized or destroyed");
    }
    for (let offset = 0; offset < bytes.byteLength; offset += SHA256_CHUNK_BYTES) {
      const slice = bytes.subarray(offset, Math.min(offset + SHA256_CHUNK_BYTES, bytes.byteLength));
      this.wasm.withBytes(slice, (ptr, len) => {
        this.wasm.checkStatus(this.wasm.exports.leynet_wasm_sha256_update(this.handle, ptr, len));
      });
    }
    return this;
  }

  /** Consume this hasher and return the raw 32-byte SHA-256 digest. */
  digest(): Uint8Array {
    if (this.handle <= 0) {
      throw new LeyNetWasmError(-13, "invalid_handle: WasmSha256 already finalized or destroyed");
    }
    const h = this.handle;
    this.handle = 0;
    this.wasm.checkStatus(this.wasm.exports.leynet_wasm_sha256_finalize(h));
    return this.wasm.takeResultBytes();
  }

  /** Consume this hasher and return the 64-character lowercase hex SHA-256 digest. */
  digestHex(): string {
    return bytesToHex(this.digest());
  }

  /** Release the underlying WASM hasher handle without finalizing. */
  destroy(): void {
    if (this.handle > 0) {
      const h = this.handle;
      this.handle = 0;
      this.wasm.exports.leynet_wasm_sha256_destroy(h);
    }
  }
}

/** Compute the raw 32-byte SHA-256 digest of `data` inside WASM without duplicating `data`. */
export function sha256Bytes(wasm: LeyNetWasm, data: Uint8Array): Uint8Array {
  const hasher = new WasmSha256(wasm);
  try {
    hasher.update(data);
    return hasher.digest();
  } finally {
    hasher.destroy();
  }
}

/** Compute the lowercase hex SHA-256 digest of `data` inside WASM without duplicating `data`. */
export function sha256Hex(wasm: LeyNetWasm, data: Uint8Array): string {
  return bytesToHex(sha256Bytes(wasm, data));
}

/**
 * Instantiate `leynet_wasm.wasm` with `env.leynet_random` backed by Web Crypto
 * `crypto.getRandomValues` (chunked to the 64 KiB Web Crypto limit).
 */
export async function loadLeyNetWasm(
  source: WasmSource,
  options: LoadWasmOptions = {},
): Promise<LeyNetWasm> {
  const fillRandom: (dest: Uint8Array<ArrayBuffer>) => void =
    options.getRandomValues ??
    ((dest: Uint8Array<ArrayBuffer>) => {
      const cryptoObj = globalThis.crypto;
      if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
        throw new Error("globalThis.crypto.getRandomValues is unavailable");
      }
      for (let offset = 0; offset < dest.byteLength; offset += MAX_CRYPTO_CHUNK) {
        const end = Math.min(offset + MAX_CRYPTO_CHUNK, dest.byteLength);
        cryptoObj.getRandomValues(dest.subarray(offset, end));
      }
    });

  let memoryRef: WebAssembly.Memory | null = null;
  const imports: WebAssembly.Imports = {
    env: {
      leynet_random(ptr: number, len: number): number {
        if (len === 0) return 0;
        if (!memoryRef || ptr <= 0 || len < 0) return -1;
        const buf = memoryRef.buffer;
        if (ptr + len > buf.byteLength) return -1;
        const tmp = new Uint8Array(len);
        try {
          fillRandom(tmp);
          new Uint8Array(buf, ptr, len).set(tmp);
          return 0;
        } catch {
          return -1;
        } finally {
          tmp.fill(0);
        }
      },
    },
  };

  let instance: WebAssembly.Instance;
  if (source instanceof WebAssembly.Module) {
    instance = await WebAssembly.instantiate(source, imports);
  } else if (isResponseLike(source)) {
    const response = await source;
    if (typeof WebAssembly.instantiateStreaming === "function") {
      try {
        const streamed = await WebAssembly.instantiateStreaming(response.clone(), imports);
        instance = streamed.instance;
      } catch {
        const bytes = await response.arrayBuffer();
        const result = await WebAssembly.instantiate(bytes, imports);
        instance = result.instance;
      }
    } else {
      const bytes = await response.arrayBuffer();
      const result = await WebAssembly.instantiate(bytes, imports);
      instance = result.instance;
    }
  } else {
    const result = await WebAssembly.instantiate(source, imports);
    instance = result.instance;
  }

  const exports = instance.exports as LeyNetWasmExports;
  if (!(exports.memory instanceof WebAssembly.Memory)) {
    throw new Error("leynet_wasm module did not export WebAssembly.Memory");
  }
  memoryRef = exports.memory;
  return new LeyNetWasm(exports);
}

function isResponseLike(source: WasmSource): source is Response | PromiseLike<Response> {
  if (typeof Response !== "undefined" && source instanceof Response) {
    return true;
  }
  return (
    typeof source === "object" &&
    source !== null &&
    "then" in source &&
    typeof (source as PromiseLike<unknown>).then === "function"
  );
}

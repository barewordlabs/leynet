# LeyNet Security Audit Scope

This document defines the architecture, cryptographic primitives, trust
boundaries, codebase footprint, and highest-priority review targets for an
independent security audit of LeyNet v1.

Normative protocol and wire invariants live in
[`specs/leynet-v1.md`](../specs/leynet-v1.md). Crate isolation and platform
seams live in [`specs/architecture-and-boundaries.md`](../specs/architecture-and-boundaries.md).

## 1. Codebase Inventory & Unsafe-Code Map

All production library code across the 5 workspace crates targets zero
non-test `unwrap`/`expect` calls and fail-closed validation prior to memory
allocation. `leynet-core` and `leynet-host` contain **zero `unsafe` code**.

| Component | Path | Files | Approx. LOC | `unsafe` Surface |
|---|---|---:|---:|---|
| Sans-I/O protocol core | `crates/leynet-core/src` | 24 | 10,413 | None (`0`) |
| Embeddable runtime & `/v1/meet` switch | `crates/leynet-host/src` | 45 | 22,497 | None (`0`) |
| WebAssembly sans-I/O ABI | `crates/leynet-wasm/src` | 8 | 4,036 | Linear-memory alloc/dealloc & pointer reads |
| WebAssembly TypeScript/ESM SDK | `crates/leynet-wasm/ts` | 5 | 3,445 | N/A (strict TypeScript, zero npm deps) |
| C ABI & Swift/Kotlin/Python/Node bridge | `crates/leynet-ffi/src` | 10 | 4,677 | C ABI pointer validation, `KeyStore`/`Extensions`/`NetworkIo` callbacks |
| Node.js C11 Node-API addon | `crates/leynet-ffi/node/src/addon.c` | 1 | 4,935 | C11 (`-Wall -Wextra -Werror` / MSVC `/W3 /WX`), libuv worker pool handle refcounting, TSFN `KeyStore`/`Extensions` bridges |
| Python `ctypes` bindings | `crates/leynet-ffi/python/leynet` | 7 | 3,512 | `ctypes` struct layouts & global refcounted callback registry |
| CLI & production daemons | `crates/leynet-daemon/src` | 36 | 21,514 | Minimal OS FFI (`termios` echo guard, Unix/Windows socket/file flags) |
| Cloudflare Workers switch | `infra/cloudflare/src` | 2 | 1,100 | N/A (JavaScript, differential-tested against Rust `Switch`) |

## 2. Cryptographic Primitives & Key Management

| Purpose | Primitive / Construction | Primary Source |
|---|---|---|
| Static & ephemeral DH | X25519 (`x25519-dalek` / `snow`) with canonical & low-order key rejection | `crates/leynet-core/src/identity.rs`, `crates/leynet-core/src/session.rs` |
| Peer transport (`LNM1`) | `Noise_KK_25519_ChaChaPoly_SHA256`, replay window, time/counter rekey | `crates/leynet-core/src/session.rs`, `crates/leynet-core/src/mesh/` |
| Short-code pairing (`LNJ1`) | SPAKE2 over Ed25519 group (`spake2`), 8-digit code (2 public selector + 6 secret), explicit key confirmation & reflection prevention | `crates/leynet-core/src/join.rs`, `crates/leynet-host/src/invite.rs` |
| Key derivation & domain separation | HKDF-SHA256 / SHA-256 (`app_domain` 8-byte namespace isolation, bilateral `KIND_DATA` room keys) | `crates/leynet-core/src/config.rs`, `crates/leynet-core/src/identity.rs` |
| Single-use PSK RPC (`LNS1`) | AEAD ChaCha20-Poly1305 with single-use session keys | `crates/leynet-core/src/psk_rpc.rs` |
| Verified file/blob transfers (`LNF1`) | SHA-256 prefix & full-stream integrity verification, pre-allocation bounds | `crates/leynet-host/src/files.rs`, `crates/leynet-wasm/ts/services.ts` |
| CLI encrypted identity at rest (`LNK2`) | PBKDF2-HMAC-SHA256 (600,000 default iterations) + XChaCha20-Poly1305 with authenticated header | `crates/leynet-daemon/src/bin/leynet/keyfile.rs` |
| Secret zeroization | `zeroize::Zeroizing` on private keys, join codes, shared secrets, and passphrases | Workspace-wide |

## 3. Trust Boundaries & Adversarial Threat Model

1. **Untrusted WAN / NAT / Switch Network (`LNM1`, `LNJ1`, `LNR1`, STUN):**
   - Attackers can forge, replay, reorder, truncate, or flood UDP datagrams and WebSocket frames.
   - The `/v1/meet` switch is **untrusted for confidentiality and integrity**: it forwards opaque ciphertext only and must enforce `app_domain` isolation, per-source quotas, and bounded memory.
2. **Untrusted LAN Gateways (PCP, NAT-PMP, SSDP/UPnP-IGD):**
   - Disabled by default (`port_mapping: false`). When enabled, responses are untrusted: must reject non-private gateways, cross-host SSRF URLs in SSDP `LOCATION`/`URLBase`/`controlURL`, HTTP redirects, oversized headers/bodies, and malformed chunked/XML payloads.
   - Review target: `crates/leynet-host/src/host/portmap.rs`.
3. **Compromised or Scoped Mesh Peer (Guest Grants, Discovery, Sync, Pipes, SOCKS5):**
   - Authenticated members can be limited by `--only` scopes and `--ttl` expiry enforced both on the owner and across other members via owner-authenticated policy sync (`leynet.grants.v1.<owner_id>`).
   - Malicious peers must not escape `--inbox` or `--sync` directories via `..`, symlinks (`O_NOFOLLOW`), Windows device names, or case-collision tricks on case-insensitive filesystems (APFS/NTFS).
   - Review targets: `crates/leynet-daemon/src/bin/leynet/{grants.rs,sync.rs,transfers.rs,socks.rs,pipe.rs,discovery.rs}`.
4. **Localhost Browser / Cross-Origin Attackers (`leynet up --http`):**
   - The local HTTP host proxy routes `http://<service>.<device>.localhost:<port>/` and serves the local mesh dashboard & control plane at `/`, `/services.json`, `/_leynet/api/overview`, and `POST /_leynet/api/{invite,invite/approve,invite/cancel,revoke,rename,transfers/cancel}`.
   - Must fail closed on duplicate/conflicting `Host` headers, headers > 64 KiB, control bodies > 4 KiB, non-loopback `Host`/`Origin` or cross-site `Sec-Fetch-Site`, missing/invalid constant-time `X-LeyNet-Token`, non-JSON `Content-Type`, XSS in device/service names, and must never expose private keys, active invite codes in `/overview`, full transfer tokens, or raw host paths.
   - Review target: `crates/leynet-daemon/src/bin/leynet/discovery.rs`.
5. **FFI & Wasm Memory/Lifetime Boundaries:**
   - Rust `leynet-ffi` C ABI (`crates/leynet-ffi/src/`), `leynet_node.node` (`crates/leynet-ffi/node/src/addon.c`), Python `ctypes` callback registry (`crates/leynet-ffi/python/leynet/callbacks.py`), and `leynet-wasm` linear-memory ABI (`crates/leynet-wasm/src/abi.rs`).
   - Focus: use-after-free across async worker threads, callback `retain`/`release` balance, integer overflows in buffer lengths, and exception/panic containment across FFI.
6. **Production Control Plane (`leynetd`):**
   - SAC writer exclusion, PostgreSQL lease fencing, Raft quorum & epoch fencing, and TLS termination.
   - Review target: `crates/leynet-daemon/src/`.

## 4. High-Priority Audit Checklist

- [ ] **Noise KK & Rekey State Machine** (`crates/leynet-core/src/session.rs`, `crates/leynet-core/src/mesh/`): handshake state transitions, replay window boundary conditions, non-canonical X25519 keys, rekey nonce wrap limits, path-revision fencing.
- [ ] **SPAKE2 Pairing (`LNJ1`)** (`crates/leynet-core/src/join.rs`, `crates/leynet-wasm/src/pairing.rs`): reflection attacks, role confusion, transcript binding of `app_domain` and `purpose`, confirmation timing before persistent commit.
- [ ] **Rust vs. Cloudflare Switch Parity** (`crates/leynet-host/src/meeting/switch.rs`, `infra/cloudflare/src/switch.mjs`): rate-limit evasion, room collision, memory exhaustion, WebSocket frame bounds.
- [ ] **Reliable Channel Framing (`LNC1`)** (`crates/leynet-core/src/channel/`): fragmentation reassembly bounds, credit accounting, `path_revision` reset fencing, duplicate delivery prevention.
- [ ] **Gateway Port-Mapping Parsers** (`crates/leynet-host/src/host/portmap.rs`): SSRF bypasses, chunked transfer smuggling, XML scanner edge cases, PCP nonce spoofing.
- [ ] **FFI & Scripting Lifetime Safety** (`crates/leynet-ffi/src/`, `crates/leynet-ffi/node/src/addon.c`, `crates/leynet-ffi/python/leynet/callbacks.py`): concurrent close/shutdown races, callback `retain`/`release` leaks or double-frees.
- [ ] **CLI Host-Side Surfaces** (`crates/leynet-daemon/src/bin/leynet/`): `keyfile.rs` AEAD/PBKDF2 handling, `sync.rs` symlink/path-traversal/APFS case-collision safety, `discovery.rs` HTTP header smuggling & CSP/XSS safety, `grants.rs` owner-policy authenticity.

## 5. Existing Automated Verification & Fuzzing Corpus

Auditors can reproduce every automated invariant locally:

```sh
./infra/scripts/check-boundaries.sh        # 11-gate architecture, clippy, unit/integration, differential switch, audit
cargo audit --deny warnings
cargo audit --deny warnings --file fuzz/Cargo.lock
python3 infra/scripts/check-wasm.py        # Wasm import audit + live leynet-meet, Cloudflare switch, and Rust Host interop
python3 infra/scripts/check-scripting.py   # Python + Node.js C-API suites + live Python <-> Node interop
python3 infra/scripts/check-consumers.py   # C, Swift, Kotlin, pkg-config, and PKCS#11 consumer checks
```

Continuous nightly libFuzzer targets live in `fuzz/fuzz_targets/` (`.github/workflows/nightly.yml`):

- `decoders` — all untrusted wire decoders (`LNC1`, `LNR1`, `LNS1`, STUN, stream framing, contact cards, portmap parsers)
- `mesh` — adversarial multi-peer `LNM1` mesh protocol state machine
- `channel` — adversarial `LNC1` fragmentation, reordering, credit, and path-reset sequences
- `saved` — untrusted persisted profile and directory deserializers
- `portmap` — untrusted PCP, NAT-PMP, SSDP, UPnP HTTP/XML-SOAP, and route-table parsers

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
| Sans-I/O protocol core | `crates/leynet-core/src` | 29 | 15,765 | None (`0`) |
| Embeddable runtime & `/v1/meet` switch | `crates/leynet-host/src` | 51 | 28,842 | None (`0`) |
| WebAssembly sans-I/O ABI | `crates/leynet-wasm/src` | 10 | 6,614 | Linear-memory alloc/dealloc, pointer reads, incremental SHA-256 handles |
| WebAssembly TypeScript/ESM SDK | `crates/leynet-wasm/ts` | 8 | 6,606 | N/A (strict TypeScript, zero npm deps; named channels, `LFT1`, `LND1`, WebRTC signaling) |
| C ABI & Swift/Kotlin/Python/Node bridge | `crates/leynet-ffi/src` | 10 | 4,883 | C ABI pointer & `size_t` struct-size validation, `KeyStore`/`Extensions`/`NetworkIo` callbacks |
| Node.js C11 Node-API addon | `crates/leynet-ffi/node/src` | 6 | 6,649 | C11 (`-Wall -Wextra -Werror` / MSVC `/W3 /WX`), dedicated worker pool handle refcounting, TSFN `KeyStore`/`Extensions`/`NetworkIo` bridges |
| Python `ctypes` & `asyncio` bindings | `crates/leynet-ffi/python/leynet` | 9 | 5,055 | `ctypes` struct layouts & global refcounted callback registry |
| CLI & production daemons | `crates/leynet-daemon/src` | 54 | 42,113 | Minimal OS FFI (`termios` echo guard, Unix/Windows socket/file flags, Apple `fsync`/`fcntl`, free disk space, Windows file numbers, Apple CoreFoundation for file names) |
| Cloudflare Workers switch | `infra/cloudflare/src` | 4 | 1,602 | N/A (JavaScript, differential-tested against Rust `Switch`) |

## 2. Cryptographic Primitives & Key Management

| Purpose | Primitive / Construction | Primary Source |
|---|---|---|
| Static & ephemeral DH | X25519 (`x25519-dalek` / `snow`) with canonical & low-order key rejection | `crates/leynet-core/src/identity.rs`, `crates/leynet-core/src/identity/handle.rs` |
| Meeting-point passes (`LNP1`) | Ed25519 signatures (`aws-lc-rs` in Rust, WebCrypto in the Worker) with a context prefix, an end time and a list of blocked holders | `crates/leynet-core/src/pass.rs`, `crates/leynet-host/src/meeting/pass.rs`, `infra/cloudflare/src/pass.mjs` |
| Peer transport (`LNM1`) | `Noise_KK_25519_ChaChaPoly_SHA256`, 128-packet replay window, sessions replaced before a 5-minute limit | `crates/leynet-core/src/mesh/link.rs`, `crates/leynet-core/src/mesh/` |
| Short-code pairing (`LNJ1`) | SPAKE2 over Ed25519 group (`spake2`), 8-digit code (2 public selector + 6 secret), explicit key confirmation & reflection prevention | `crates/leynet-core/src/join.rs`, `crates/leynet-host/src/invite.rs` |
| Key derivation & domain separation | HKDF-SHA256 / SHA-256 (`app_domain` 8-byte namespace isolation, bilateral `KIND_DATA` room keys) | `crates/leynet-core/src/config.rs`, `crates/leynet-core/src/identity.rs` |
| Single-use PSK RPC (`LNS1`) | AEAD ChaCha20-Poly1305 with single-use session keys | `crates/leynet-core/src/psk_rpc.rs` |
| Verified file/blob transfers | SHA-256 prefix & full-stream integrity verification, pre-allocation bounds | `crates/leynet-host/src/transfer.rs`, `crates/leynet-wasm/ts/services.ts` |
| CLI encrypted identity at rest (`LNK2`) | PBKDF2-HMAC-SHA256 (600,000 default iterations) + XChaCha20-Poly1305 with authenticated header | `crates/leynet-daemon/src/bin/leynet/keyfile.rs` |
| Secret zeroization | `zeroize::Zeroizing` on private keys, join codes, shared secrets, and passphrases | Workspace-wide |

## 3. Dependencies That Need Extra Review

`cargo audit` reports no advisory for either of these, but both carry risk that
an advisory scan does not show. `Cargo.lock` pins their versions and checksums.

### `spake2` 0.5.0-pre.0

- **Used for:** `LNJ1` pairing, in every LeyNet build.
- **Risk:** This is a RustCrypto pre-release. Its documentation says that it has
  never had an independent audit, is probably not constant-time and does not
  protect against timing attacks. Pairing codes are random and single-use, which
  limits what an attacker can learn from timing one attempt.
- **Why it is pinned:** The last stable release, 0.4.0, needs
  `curve25519-dalek` 4.x, which is in the affected range of RUSTSEC-2026-0620.
  The pre-release works with the patched 5.1.
- **Review target:** `crates/leynet-core/src/join.rs`, including how long each
  side takes to answer.

### `hydra-raft` and `hydra-raft-proto` 0.7.0-hydra.1

- **Used for:** The experimental Raft store in `leynetd`. Released `leynetd`
  programs contain it, because they are built with every feature. It runs only
  when the configuration has a `raft` section. A default source build leaves it
  out.
- **Risk:** This is a [fork](https://github.com/javaquasar/raft-rs) of TiKV's
  `raft` 0.7.0. One outside maintainer publishes it and describes it as
  temporary. Neither TiKV nor Bareword Labs controls it. The build script of
  `hydra-raft-proto` runs a bundled `protoc` program.
- **Why it is used:** Upstream 0.7.0 always pulls in the old `protobuf` and
  `fxhash` crates. The fork can use `prost` alone.
- **What differs:** Outside its tests, the `hydra-raft` source changes only the
  codec imports and the hash crate. The consensus logic matches upstream 0.7.0.
  `hydra-raft-proto` adds the `prost` codec and keeps repeated fields unpacked.
- **Review target:** The difference from upstream, and
  `crates/leynet-daemon/src/bin/leynetd/store/consensus/`.

## 4. Trust Boundaries & Adversarial Threat Model

1. **Untrusted WAN / NAT / Switch Network (`LNM1`, `LNJ1`, `LNR1`, STUN):**
   - Attackers can forge, replay, reorder, truncate, or flood UDP datagrams and WebSocket frames.
   - The `/v1/meet` switch is **untrusted for confidentiality and integrity**: it forwards opaque ciphertext only and must enforce `app_domain` isolation, per-source quotas, and bounded memory.
2. **Untrusted LAN Gateways (PCP, NAT-PMP, SSDP/UPnP-IGD):**
   - Disabled by default (`port_mapping: false`). When enabled, responses are untrusted: must reject non-private gateways, cross-host SSRF URLs in SSDP `LOCATION`/`URLBase`/`controlURL`, HTTP redirects, oversized headers/bodies, and malformed chunked/XML payloads.
   - Review target: `crates/leynet-host/src/host/portmap.rs`.
3. **Compromised or Scoped Mesh Peer (Guest Grants, Discovery, Sync, Pipes, SOCKS5):**
   - Authenticated members can be limited by `--only` scopes and `--ttl` expiry enforced both on the owner and across other members via owner-authenticated policy sync (`leynet.grants.v1.<owner_id>`). The policy names every enrolled device. A member must refuse a device that its latest policy does not name, and everyone but the owner while it has none. The policy also carries the owner's names. No name may stand in for an ID or for `owner`, and one that fits two devices must be an error. Open tunnels, proxy connections, pipes and transfers must end together with the right to them.
   - Malicious peers must not escape `--inbox` or `--sync` directories via `..`, symlinks (`O_NOFOLLOW`), Windows device names, or case-collision tricks on case-insensitive filesystems (APFS/NTFS). Folder sync must never read or write a LeyNet folder, whatever its spelling, link or profile, and a guest may only change folders for which it has `sync:NAME`. Files with the name and size of a device key must never be sent or accepted, and one device must not make another remember more than 32 MiB of long histories per folder.
   - `--share-proxy` enforces `--proxy-egress lan|internet|any` (default `lan`, fail-closed IPv6 allowlist + single-resolution IP dialing) to prevent loopback, cloud-metadata, IPv4-mapped/compatible, and DNS-rebinding SSRF.
   - Review targets: `crates/leynet-daemon/src/bin/leynet/{grants.rs,sync/,transfers.rs,socks.rs,pipe.rs,discovery.rs}`.
4. **Localhost Browser / Cross-Origin Attackers (`leynet up --http`):**
   - The local HTTP host proxy routes `http://<service>.<device>.localhost:<port>/` and serves the local mesh dashboard & control plane at `/`, `/services.json`, `/_leynet/api/overview`, and `POST /_leynet/api/{invite,invite/approve,invite/cancel,revoke,rename,transfers/cancel}`.
   - Must fail closed on duplicate/conflicting `Host` headers, headers > 64 KiB, control bodies > 4 KiB, non-loopback `Host`/`Origin` or cross-site `Sec-Fetch-Site`, missing/invalid constant-time `X-LeyNet-Token`, non-JSON `Content-Type`, XSS in device/service names, and must never expose private keys, active invite codes in `/overview`, full transfer tokens, or raw host paths. The token must only go to a request with the key from the address that `leynet up` prints, since every local program and user can reach the port. The page keeps that key in its own `localStorage`, which no other port can read.
   - Review target: `crates/leynet-daemon/src/bin/leynet/discovery.rs`.
5. **FFI & Wasm Memory/Lifetime Boundaries:**
   - Rust `leynet-ffi` C ABI (`crates/leynet-ffi/src/`), `leynet_node.node` (`crates/leynet-ffi/node/src/`), Python `ctypes` callback registry (`crates/leynet-ffi/python/leynet/callbacks.py`), and `leynet-wasm` linear-memory ABI (`crates/leynet-wasm/src/abi.rs`).
   - Focus: use-after-free across async worker threads, callback `retain`/`release` balance, integer overflows in buffer lengths, and exception/panic containment across FFI.
6. **Production Control Plane (`leynetd`):**
   - SAC writer exclusion, PostgreSQL lease fencing, Raft quorum & epoch fencing, and TLS termination.
   - Review target: `crates/leynet-daemon/src/`.

## 5. High-Priority Audit Checklist

- [ ] **Noise KK & Rekey State Machine** (`crates/leynet-core/src/mesh/link.rs`, `crates/leynet-core/src/identity/handle.rs`, `crates/leynet-core/src/mesh/`): handshake state transitions, replay window boundary conditions, non-canonical X25519 keys, session expiry and counter exhaustion, path-revision fencing.
- [ ] **SPAKE2 Pairing (`LNJ1`)** (`crates/leynet-core/src/join.rs`, `crates/leynet-wasm/src/pairing.rs`): reflection attacks, role confusion, transcript binding of `app_domain` and `purpose`, confirmation timing before persistent commit.
- [ ] **Rust vs. Cloudflare Switch Parity** (`crates/leynet-host/src/meeting/switch.rs`, `infra/cloudflare/src/switch.mjs`): rate-limit evasion, room collision, memory exhaustion, WebSocket frame bounds.
- [ ] **Reliable Channel Framing (`LNC1`)** (`crates/leynet-core/src/channel/`): fragmentation reassembly bounds, credit accounting, `path_revision` reset fencing, duplicate delivery prevention.
- [ ] **Stream Record Framing (`LNF1`)** (`crates/leynet-core/src/stream_carrier.rs`): length checks before allocation, split and coalesced reads.
- [ ] **Gateway Port-Mapping Parsers** (`crates/leynet-host/src/host/portmap.rs`): SSRF bypasses, chunked transfer smuggling, XML scanner edge cases, PCP nonce spoofing.
- [ ] **FFI & Scripting Lifetime Safety** (`crates/leynet-ffi/src/`, `crates/leynet-ffi/node/src/`, `crates/leynet-ffi/python/leynet/callbacks.py`): concurrent close/shutdown races, callback `retain`/`release` leaks or double-frees.
- [ ] **CLI Host-Side Surfaces** (`crates/leynet-daemon/src/bin/leynet/`): `keyfile.rs` AEAD/PBKDF2 handling, `sync/` symlink/path-traversal/APFS case-collision safety, `socks.rs` egress/DNS-rebinding SSRF enforcement, `discovery.rs` HTTP header smuggling & CSP/XSS safety, `grants.rs` owner-policy authenticity.

## 6. Existing Automated Verification & Fuzzing Corpus

Auditors can reproduce every automated invariant locally:

```sh
./infra/scripts/check-boundaries.sh        # Crate boundaries, clippy, rustdoc, unit/integration, PostgreSQL, differential switch
cargo audit --deny warnings
cargo audit --deny warnings --file fuzz/Cargo.lock
python3 infra/scripts/check-wasm.py        # Wasm import audit + live leynet-meet, Cloudflare switch, Rust Host, and native application interop
python3 infra/scripts/check-scripting.py   # Python + Node.js C-API suites + live Python <-> Node interop
python3 infra/scripts/check-consumers.py   # C and Swift (macOS) consumers; add --pkcs11 for a software hardware key
python3 infra/scripts/check-kotlin.py      # Kotlin JVM consumer, after `cargo build --locked -p leynet-ffi`
```

Continuous nightly libFuzzer targets live in `fuzz/fuzz_targets/` (`.github/workflows/nightly.yml`):

- `decoders` — all untrusted wire decoders (`LNC1`, `LNR1`, `LNS1`, STUN, stream framing, contact cards, portmap parsers)
- `mesh` — adversarial multi-peer `LNM1` mesh protocol state machine
- `channel` — adversarial `LNC1` fragmentation, reordering, credit, and path-reset sequences
- `named` — two named-channel ends (`LNE1`) under loss, reordering, restarts, and hostile packets
- `saved` — untrusted persisted profile and directory deserializers
- `portmap` — untrusted PCP, NAT-PMP, SSDP, UPnP HTTP/XML-SOAP, and route-table parsers

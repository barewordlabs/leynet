# `leynet-wasm` (`@barewordlabs/leynet-wasm`)

Standalone WebAssembly (`wasm32-unknown-unknown`) crate and zero-dependency TypeScript/ESM SDK for LeyNet's sans-I/O v1 protocol core.

## What It Provides

- **Pure `wasm32-unknown-unknown` binary** with a single host import (`env.leynet_random` backed by `crypto.getRandomValues`) — zero WASI, zero `wasm-bindgen`, and zero external npm dependencies.
- **Identity & Contact Cards:** X25519 key generation, profile derivation (`HKDF-SHA256`), and strict canonical `lyn1-<64hex>` validation.
- **One-Time Code SPAKE2 Pairing (`LNJ1` + `LNR1`):** Offerer (`ROLE_RESERVE` / `ROLE_OFFERER`) and Joiner (`ROLE_JOINER`) state machines, plus `lyn1/<endpoint>/<8digits>` and `leynet://pair/<hex>` deep-link formatting and parsing.
- **Authenticated Noise KK Mesh (`LNM1`) + Bilateral Relay (`LNR1`):** Peer roster management, JSON state export/import, bilateral `/v1/meet` data-channel room registration frames, and a transport-agnostic datagram pump.
- **Reliable Ordered Channels (`LNC1`):** Explicit `AppScope(1..=255)` authorization, CUBIC congestion control, SACK fast-retransmit and timeout recovery, and monotonic `path_revision` reset fencing.
- **High-Level Streaming RPC & Verified Blob Transfer:** Wire-compatible multiplexed streaming RPC (`RpcClient` / `RpcServer`, matching `leynet-host/src/rpc.rs` opcodes and credit windowing) and SHA-256 verified, resumable chunked blob/file transfers (`sendBlob` / `receiveBlob`) over any open `LNC1` channel.
- **Pluggable Transports:** Works over `/v1/meet` WebSocket relays (both Rust `leynet-meet` and Cloudflare Workers `switch.mjs`) and direct peer-to-peer WebRTC `RTCDataChannel`s via `WebRTCDataChannelCarrier`.

## Building & Verifying

```bash
# Build the release WASM binary, audit imports, run tsc --strict, and run live E2E tests:
python3 infra/scripts/check-wasm.py

# Native Rust unit tests, clippy, and rustdoc:
cargo test --locked -p leynet-wasm
cargo clippy --locked -p leynet-wasm --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps -p leynet-wasm
```

Manual `wasm32-unknown-unknown` build:

```bash
RUSTFLAGS='--cfg getrandom_backend="custom"' \
  cargo build --locked --release -p leynet-wasm --target wasm32-unknown-unknown
```

## Quickstart (Node.js / Browser ESM)

```ts
// From a published or packaged tarball:
// import { LeyNetWebClient, loadLeyNetWasm } from "@barewordlabs/leynet-wasm";
import { LeyNetWebClient, loadLeyNetWasm } from "./dist/index.js";

// Browser: const wasm = await loadLeyNetWasm(fetch("/leynet_wasm.wasm"));
// Node.js: const wasm = await loadLeyNetWasm(await readFile("leynet_wasm.wasm"));
const wasm = await loadLeyNetWasm(wasmBytes);

const alice = LeyNetWebClient.create({
  wasm,
  appNamespace: "example.org/chat/v1",
  meetingEndpoint: "127.0.0.1:48774",
});

// 1. Pair over `/v1/meet` using a one-time 8-digit SPAKE2 code or `leynet://pair/` link
const offer = await alice.offerPairing({
  purpose: 1,
  grantScopes: [7],
  onApprove: (peer) => confirm(`Trust ${peer.peerCard}?`),
});
console.log("Share out-of-band:", offer.pairCode, offer.deepLink);

// On the joining device:
// const paired = await bob.joinPairing(offer.deepLink, { purpose: 1, grantScopes: [7] });
const paired = await offer.waitForJoiner();

// 2. Connect via bilateral `/v1/meet` relay and open a reliable ordered LNC1 channel
alice.connectPeer(paired.peerId);
await alice.waitForPeerOnline(paired.peerId);
alice.openChannel(paired.peerId, 7, 1);

alice.onMessage((msg) => {
  console.log("Received from", msg.peerId, new TextDecoder().decode(msg.payload));
});
alice.sendMessage(paired.peerId, 7, 1, "hello over Noise KK + LNC1");
```

Use `nextMessage()` instead of `onMessage()` to read messages one at a time. It returns them in order, including those that arrived since the last call, unless an `onMessage()` subscriber already took them.

## Direct WebRTC `RTCDataChannel` Carrier

`WebRTCDataChannelCarrier` lets peers deliver encrypted `LNM1` datagrams directly over WebRTC while keeping all authentication, replay protection, and `LNC1` ordering/retransmission inside `leynet-wasm`. When attached and open, `LeyNetWebClient` prefers the direct carrier and falls back automatically to `/v1/meet` if the data channel closes.

```ts
import { LeyNetWebClient, WebRTCDataChannelCarrier } from "./dist/index.js";

const webrtc = new WebRTCDataChannelCarrier();
client.registerCarrier(webrtc);

// Once your RTCPeerConnection negotiates a binary RTCDataChannel for `peerId`:
webrtc.attachPeer(peerId, dataChannel);
await client.waitForPeerOnline(peerId);
```

## Security Notes

- **Secret zeroization:** Temporary buffers passed into WASM linear memory are zeroized in `wasm_dealloc`, and the shared result buffer is backed by `Zeroizing` and cleared immediately on read (`leynet_wasm_clear_result`).
- **Browser `Origin` header on `/v1/meet`:** Per `specs/leynet-v1.md` §7.1, native `leynet-meet` and Cloudflare `switch.mjs` reject WebSocket upgrade requests carrying an `Origin` header (`404`) to block cross-site browser upgrades. Node.js, Deno, Bun, Electron, and native runtimes omit `Origin` and connect directly; browser web apps should either exchange `LNM1` frames over `WebRTCDataChannelCarrier` or terminate browser WebSockets at an origin-allowlisting reverse proxy/Worker that strips/validates `Origin` before forwarding to `/v1/meet`.
- **Fail closed:** All untrusted frame lengths, JSON inputs, contact cards, and handle IDs are bounds-checked before allocation, and non-zero `AppScope` grants are always explicit.

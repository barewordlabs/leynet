# `leynet-wasm` (`@barewordlabs/leynet-wasm`)

Standalone WebAssembly (`wasm32-unknown-unknown`) crate and zero-dependency TypeScript/ESM SDK for LeyNet's sans-I/O v1 protocol core.

## What It Provides

- **Pure `wasm32-unknown-unknown` binary** with a single host import (`env.leynet_random` backed by `crypto.getRandomValues`) — zero WASI, zero `wasm-bindgen`, and zero external npm dependencies.
- **Identity & Contact Cards:** X25519 key generation, profile derivation (`HKDF-SHA256`), and strict canonical `lyn1-<64hex>` validation.
- **One-Time Code SPAKE2 Pairing (`LNJ1` + `LNR1`):** Offerer (`ROLE_RESERVE` / `ROLE_OFFERER`) and Joiner (`ROLE_JOINER`) state machines, plus `lyn1/<endpoint>/<8digits>` and `leynet://pair/<hex>` deep-link formatting and parsing.
- **Authenticated Noise KK Mesh (`LNM1`) + Bilateral Relay (`LNR1`):** Peer roster management, JSON state export/import, bilateral `/v1/meet` data-channel room registration frames, and a transport-agnostic datagram pump.
- **Reliable Ordered Channels (`LNC1`):** Explicit `AppScope(1..=255)` authorization, CUBIC congestion control, SACK fast-retransmit and timeout recovery, and monotonic `path_revision` reset fencing.
- **Services on top of channels:** streaming RPC with flow control (`RpcClient` / `RpcServer`), verified and resumable files of any size (`sendFile` / `receiveFile`), resumable blobs (`sendBlob` / `receiveBlob`), updates that expire or replace each other (`DatagramChannel`), and `WebRTCSignaling`, which also settles two offers made at the same time.
- **Pluggable Transports:** Works over `/v1/meet` WebSocket relays (both Rust `leynet-meet` and Cloudflare Workers `switch.mjs`) and direct peer-to-peer WebRTC `RTCDataChannel`s via `WebRTCDataChannelCarrier`.

## Who It Can Talk To

Pairing and connecting work with every LeyNet peer: browser, Node.js or native. What you can exchange after that depends on the other side.

| Other side | What works |
|---|---|
| Another `leynet-wasm` client | Everything in this package |
| Native code that runs its own `LNC1` session on the same `AppScope`, like [this example](https://github.com/barewordlabs/leynet/blob/main/crates/leynet-host/examples/wasm_interop.rs) | Messages, and files or RPC if that code reads and writes those records itself |
| The native application API (`peer.channel(...)`, `send_file`, services) and the `leynet` CLI | Nothing yet. They wrap their channels in an `LNE1` envelope, which this package does not speak |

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
import { readFile } from "node:fs/promises";
import { LeyNetWebClient, loadLeyNetWasm } from "@barewordlabs/leynet-wasm";

// The package contains the WebAssembly file. In Node.js:
const file = new URL(import.meta.resolve("@barewordlabs/leynet-wasm/leynet_wasm.wasm"));
const wasm = await loadLeyNetWasm(await readFile(file));
// In a browser with Vite, or with the address of your own copy of the file:
//   import url from "@barewordlabs/leynet-wasm/leynet_wasm.wasm?url";
//   const wasm = await loadLeyNetWasm(fetch(url));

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

## Direct WebRTC `RTCDataChannel` Carrier & Signaling

`WebRTCDataChannelCarrier` lets peers deliver encrypted `LNM1` datagrams directly over WebRTC while keeping all authentication, replay protection, and `LNC1` ordering/retransmission inside `leynet-wasm`. Pair it with `WebRTCSignaling` to negotiate SDP offers/answers and ICE candidates over an already-authenticated `LNC1` channel with built-in polite/impolite glare resolution. When attached and open, `LeyNetWebClient` prefers the direct carrier and falls back automatically to `/v1/meet` if the data channel closes.

```ts
import { WebRTCDataChannelCarrier, WebRTCSignaling } from "@barewordlabs/leynet-wasm";

const webrtc = new WebRTCDataChannelCarrier();
client.registerCarrier(webrtc);

// Negotiate an RTCDataChannel over an authenticated LNC1 signaling channel, or
// attach your own negotiated binary RTCDataChannel directly:
const signaling = new WebRTCSignaling(client, peerId, 240, 1, {
  peerConnection: pc,
  carrier: webrtc,
});
await signaling.start();
await signaling.waitReady();
await client.waitForPeerOnline(peerId);
```

## Files and Datagrams

`sendFile` and `receiveFile` handle files of any size with little memory. The digest is computed while the data passes, the sender reads its source in pieces, and the receiver hands each piece to `onChunk` or `writable`. If those are slow, the sender waits. A new attempt can continue after the part that the receiver kept (`existingPrefix`). The records are the ones of native LeyNet transfers (`LFT1`).

`DatagramChannel` sends `LND1` records of up to 1,200 bytes. `sequenced`, `latest` and a time limit drop what is out of date on arrival. The channel below stays reliable, so a lost packet still delays the ones behind it.

If your own `onMessage()` handler falls behind, call `client.setChannelUnread(peerId, scope, channelId, bytes)` with the amount that is waiting, and with 0 once it has caught up. The other side then slows down instead of filling the memory here.

## Security Notes

- **Secret zeroization:** Temporary buffers passed into WASM linear memory are zeroized in `wasm_dealloc`, and the shared result buffer is backed by `Zeroizing` and cleared immediately on read (`leynet_wasm_clear_result`).
- **Browser `Origin` header on `/v1/meet`:** Per `specs/leynet-v1.md` §7.1, native `leynet-meet` and Cloudflare `switch.mjs` reject WebSocket upgrade requests carrying an `Origin` header (`404`) to block cross-site browser upgrades. Node.js, Deno, Bun, Electron, and native runtimes omit `Origin` and connect directly; browser web apps should either exchange `LNM1` frames over `WebRTCDataChannelCarrier` or terminate browser WebSockets at an origin-allowlisting reverse proxy/Worker that strips/validates `Origin` before forwarding to `/v1/meet`.
- **Fail closed:** All untrusted frame lengths, JSON inputs, contact cards, and handle IDs are bounds-checked before allocation, and non-zero `AppScope` grants are always explicit.

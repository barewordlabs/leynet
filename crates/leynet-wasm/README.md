# `leynet-wasm` (`@barewordlabs/leynet-wasm`)

Standalone WebAssembly (`wasm32-unknown-unknown`) crate and zero-dependency TypeScript/ESM SDK for LeyNet's sans-I/O v1 protocol core.

## What It Provides

- **Pure `wasm32-unknown-unknown` binary** with a single host import (`env.leynet_random` backed by `crypto.getRandomValues`) — zero WASI, zero `wasm-bindgen`, and zero external npm dependencies.
- **Identity & Contact Cards:** X25519 key generation, profile derivation (`HKDF-SHA256`), and strict canonical `lyn1-<64hex>` validation.
- **One-Time Code SPAKE2 Pairing (`LNJ1` + `LNR1`):** Offerer (`ROLE_RESERVE` / `ROLE_OFFERER`) and Joiner (`ROLE_JOINER`) state machines, plus `lyn1/<endpoint>/<8digits>` and `leynet://pair/<hex>` deep-link formatting and parsing.
- **Authenticated Noise KK Mesh (`LNM1`) + Bilateral Relay (`LNR1`):** Peer roster management, JSON state export/import, bilateral `/v1/meet` data-channel room registration frames, and a transport-agnostic datagram pump.
- **Named channels (`LNE1`):** Messages, files, streaming calls and updates with native LeyNet applications and other clients (`client.peer(id)`), on the same state machine from `leynet-core` that native applications use.
- **Raw channels (`LNC1`):** Explicit `AppScope(1..=255)` authorization, CUBIC congestion control, SACK fast-retransmit and timeout recovery, and monotonic `path_revision` reset fencing. On top of them there are streaming RPC (`RpcClient` / `RpcServer`), files (`sendFile` / `receiveFile`), blobs (`sendBlob` / `receiveBlob`), `DatagramChannel` and `WebRTCSignaling`, which also settles two offers made at the same time.
- **Pluggable Transports:** Works over `/v1/meet` WebSocket relays (both Rust `leynet-meet` and Cloudflare Workers `switch.mjs`) and direct peer-to-peer WebRTC `RTCDataChannel`s via `WebRTCDataChannelCarrier`.

## Who It Can Talk To

Pairing and connecting work with every LeyNet peer: browser, Node.js or native. What you can exchange after that depends on the other side.

| Other side | What works |
|---|---|
| A native application that uses the LeyNet API, in Rust, C, Swift, Kotlin, Python or Node.js | Messages, files, streaming calls and updates, in both directions, [by name](#messages-files-calls-and-updates) |
| Another `leynet-wasm` client | The same, and everything else in this package |
| Native code that runs its own `LNC1` session on the same `AppScope`, like [this example](https://github.com/barewordlabs/leynet/blob/main/crates/leynet-host/examples/wasm_interop.rs) | Messages on [raw channels](#raw-channels), and files or RPC if that code reads and writes those records itself |
| The commands of the `leynet` CLI | Nothing. They have protocols of their own on top of named channels |

With a native application, keep in mind:

- **The native owner issues the code.** Call `joinManagedNetwork` with the same namespace as the owner. The browser authenticates the owner, connects automatically, and learns the peers the owner admits to its directory.
- **Use `client.status().peers` to find members.** Pass a peer ID to `client.peer(id)` to open a named channel. The owner's directory controls which peers have service access. The client ends affected channels when it receives a withdrawal or the directory expires.
- **Managed traffic travels through the meeting point.** The owner relays encrypted traffic between members while connected. If the owner publishes an offline window, a running browser client can use bilateral meeting rooms within that window. WebRTC is available between bilateral web clients.
- **A web page needs a proxy in front of the meeting point,** because meeting points refuse browsers. See [Security Notes](#security-notes). Node.js, Deno and Bun do not need one.

Pass the browser-facing proxy as `meetingEndpoint` when joining. For membership that survives a page reload, use `generateIdentity` before creating the first client and pass in its `secret_hex` as `secretHex`. Store that secret securely along with the enrolled `peerCard` and meeting endpoint. On reload, create the client with the same namespace and `secretHex`, pass the saved card as `managedOwnerCard`, and supply `meetingEndpoint`. The client reacquires the current directory using its existing membership.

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
  onApprove: (peer) => confirm(`Trust ${peer.peerCard}?`),
});
console.log("Share out-of-band:", offer.pairCode, offer.deepLink);

// On the joining device:
// const paired = await bob.joinPairing(offer.deepLink, { purpose: 1 });
const paired = await offer.waitForJoiner();

// 2. Connect through the meeting point and open a channel that both sides call "chat"
alice.connectPeer(paired.peerId);
const chat = await alice.peer(paired.peerId).channel("chat");
await chat.send("hello");
for await (const message of chat) {
  console.log("Received", new TextDecoder().decode(message.payload));
}
```

## Messages, Files, Calls and Updates

`client.peer(id)` offers what the native application API offers. Both sides choose the same name and the same kind of channel. A name has 1 to 128 printable ASCII characters without spaces.

```ts
// The native owner shows this code.
const { peerId } = await client.joinManagedNetwork(code);
await client.waitForPeerOnline(peerId);
const peer = client.peer(peerId);

// Messages of up to 64 KiB. `send` resolves when the other device has the message.
const documents = await peer.channel("documents");
await documents.send("hello");
const reply = await documents.receive();

// Files of any size
await peer.sendFile("report", {
  size: file.size,
  openStream: (offset) => file.slice(offset).stream(),
});
const photo = await peer.receiveFile("photo", { maxBytes: 50_000_000 });

// Calls whose replies come in pieces
const history = await peer.serviceClient("history");
for await (const page of await history.call("today")) show(page);
const clock = peer.serve("clock", (call) => call.respond(new Date().toISOString()));

// Updates of up to 1,200 bytes that may get lost. Only the newest one waits.
const cursor = await peer.channel("cursor", { kind: "latest" });
await cursor.send(`${x},${y}`);
```

| Here | In the native application, for example in Rust |
|---|---|
| `client.joinManagedNetwork(code)` | `network.invite()`, then `network.accept()` |
| `peer.channel(name)` | `peer.channel(name).open()`, or `network.listen(name)` |
| `peer.channel(name, { kind: "service" })` | `peer.service(name).open()` |
| `peer.channel(name, { kind: "stream", stream: 3 })` | `peer.open_stream(name, 3)` |
| `kind: "datagram"`, `"sequenced"` or `"latest"` | `.unreliable()`, and then `.sequenced()` or `.latest_only()` |
| `peer.sendFile(name, …)` and `peer.receiveFile(name, …)` | `peer.receive_file(name, …)` and `peer.send_file(name, …)` |
| `peer.serviceClient(name)` and `peer.serve(name, …)` | `network.serve(name)` and `peer.service_client(name)` |

What to expect when something goes wrong:

- **The other side is not there.** Opening a name waits for it, for 30 seconds by default, and then fails with `unavailable`. With `passive: true` a channel waits for as long as it takes.
- **The connection breaks.** An idle channel goes on when the connection is back, and new messages wait until then. If a message was on its way, the channel can end, and `send` fails with `delivery_uncertain`: the message may have arrived or not. Open the channel again and ask the other side. Calls that are running fail, and the next one works again.
- **A file transfer stops.** Both sides call it again. The native side goes on where it stopped. In the browser, pass the part that you kept as `existingPrefix`.
- **The same identity is open twice,** for example in two tabs. The first one keeps its connections, and the second one gets them once the first one has left.
- **You leave.** `client.close()` ends the channels on the other side as well. If a page just disappears, they wait for it to come back, so call it on `pagehide`.
- **Somebody reads too slowly.** The sender waits instead of filling the memory. After 30 seconds without progress it gives up, and the channel ends.

A `LeyNetWasmError` says in its `machineCode` what happened: `unavailable`, `delivery_uncertain`, or `state` if the channel has ended.

When you pair, `onApprove` can take its time, but the meeting point ends the exchange 26 seconds after the other device has entered the code. After that `waitForJoiner()` fails and adds no contact, whatever the answer is, and you need a new code.

The client sends at most three quarters of what a meeting point accepts from one connection, which is 4 MiB per second by default. It also keeps track of what has arrived there, so that nothing piles up beyond the limit when the network stands still for a moment. If yours has another limit (`leynet-meet --bytes-per-second`), pass it as `relayBytesPerSecond`.

Some meeting points only serve devices with a pass from their operator. Pass it as `meetingPass`. One of two devices needs one, and whoever calls `offerPairing()`. Without a valid one, `offerPairing()` fails with the `machineCode` `pass_missing` or `pass_refused`, and `client.meetingRefusal` says the same about running connections.

## Direct WebRTC `RTCDataChannel` Carrier & Signaling

`WebRTCDataChannelCarrier` lets peers deliver encrypted `LNM1` datagrams directly over WebRTC while keeping all authentication, replay protection, and `LNC1` ordering/retransmission inside `leynet-wasm`. Pair it with `WebRTCSignaling` to negotiate SDP offers/answers and ICE candidates over an already-authenticated `LNC1` channel with built-in polite/impolite glare resolution. `LeyNetWebClient` prefers the direct carrier while it works and falls back to `/v1/meet` by itself. A data channel can stay open although nothing arrives any more, for example after a change of network, so both ends ask each other for a sign of life while they send. After five seconds of silence everything goes over the meeting point, until the path works again.

```ts
import { WebRTCDataChannelCarrier, WebRTCSignaling } from "@barewordlabs/leynet-wasm";

const webrtc = new WebRTCDataChannelCarrier();
client.registerCarrier(webrtc);

// Both devices run this, with a scope and a channel ID that they agree on.
const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.example.org" }] });
client.grantScope(peerId, 240);
const signaling = new WebRTCSignaling(client, peerId, 240, 1, {
  peerConnection: pc,
  carrier: webrtc,
});
await client.waitForPeerOnline(peerId);

// One of the two opens the channel and makes the offer.
if (!signaling.polite) client.openChannel(peerId, 240, 1);
await signaling.start();
await signaling.waitReady();
```

Create `WebRTCSignaling` before you wait for the other device, as shown, so that it does not miss the offer. It uses the data channel with the label `leynet`, or the one that you set as `channelLabel` on both sides. Other data channels of the same connection stay yours. If you negotiate the connection yourself, pass your `RTCDataChannel` to `webrtc.attachPeer(peerId, channel)` instead.

## Files

`sendFile` and `receiveFile` handle files of any size with little memory. The digest is computed while the data passes, the sender reads its source in pieces, and the receiver hands each piece to `onChunk` or `writable`. If those are slow, the sender waits. A new attempt can continue after the part that the receiver kept (`existingPrefix`). The records are the ones of native LeyNet transfers (`LFT1`).

## Raw Channels

Named channels are the simple way. Use a raw `LNC1` channel for `WebRTCSignaling`, `sendBlob`, and native code with its own `LNC1` session. Both sides grant the same scope and agree on a channel ID:

```ts
client.grantScope(peerId, 7);
await client.waitForPeerOnline(peerId);
client.openChannel(peerId, 7, 1);
client.onMessage((msg) => console.log(msg.channelId, new TextDecoder().decode(msg.payload)));
client.sendMessage(peerId, 7, 1, "hello over Noise KK + LNC1");
```

- Use `nextMessage()` instead of `onMessage()` to read messages one at a time. It returns them in order, including those that arrived since the last call, unless an `onMessage()` subscriber already took them. Neither of them gets the messages of your named channels, services and transfers.
- `RpcClient`, `RpcServer`, `client.sendFile` and `client.receiveFile` take the scope and the ID of the channel. Closing either end of the calls fails those that are still running.
- A message that is longer than the receiver allows (`maxMessageBytes`, 256 KiB by default) ends the channel. The receiver gets the event `channel_failed` with the error `packet`, and the sender `channel_remote_error`.
- `DatagramChannel` sends `LND1` records of up to 1,200 bytes. `sequenced`, `latest` and a time limit drop what is out of date on arrival. The channel below stays reliable, so a lost packet still delays the ones behind it. The updates of a named channel do not have that problem.
- If your own `onMessage()` handler falls behind, call `client.setChannelUnread(peerId, scope, channelId, bytes)` with the amount that is waiting, and with 0 once it has caught up. The other side then slows down instead of filling the memory here.
- A named channel uses one of the 255 scopes too, which follows from its name. If a raw channel to the same peer already has that scope, opening the name fails with `state`.

## Security Notes

- **Secret zeroization:** Temporary buffers passed into WASM linear memory are zeroized in `wasm_dealloc`, and the shared result buffer is backed by `Zeroizing` and cleared immediately on read (`leynet_wasm_clear_result`).
- **Browser `Origin` header on `/v1/meet`:** Per `specs/leynet-v1.md` §7.1, native `leynet-meet` and Cloudflare `switch.mjs` reject WebSocket upgrade requests carrying an `Origin` header (`404`) to block cross-site browser upgrades. Node.js, Deno, Bun, Electron, and native runtimes omit `Origin` and connect directly; browser web apps should either exchange `LNM1` frames over `WebRTCDataChannelCarrier` or terminate browser WebSockets at an origin-allowlisting reverse proxy/Worker that strips/validates `Origin` before forwarding to `/v1/meet`. For a `wss` address with the path `/v1/meet` or none, the client asks for `/v1/meet/<two hex digits>`, so forward the path as it is. An address with another path stays unchanged.
- **Fail closed:** All untrusted frame lengths, JSON inputs, contact cards, and handle IDs are bounds-checked before allocation. A peer can only use a scope that you granted, or a name that you have open.

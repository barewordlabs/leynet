# LeyNet for Node.js & TypeScript (`@barewordlabs/leynet`)

Zero-npm-dependency native Node.js C Node-API (`NAPI_VERSION 8`) addon + strict TypeScript/ESM bindings over LeyNet's application C ABI (`crates/leynet-ffi/include/leynet.h`).

- Zero external npm packages (`node-gyp`, `ffi-napi`, and `@types/node` are NOT required).
- All blocking FFI operations run off the JavaScript event loop on the addon's own threads, not on libuv's small shared pool. Calls that wait for a message, an event or a device never hold up other calls, `fs` or `dns`.
- All thrown/rejected errors are `LeyNetError` instances with `.status`, `.statusName`, and redacted `.detail` from `leynet_last_error()`.
- Full `leynet.h` parity: every application handle (`Network`, `Channel`, `Listener`, `Service`, `Call`, `Events`, `Group`, `Topic`, `Subscriber`, `Approval`, `RecoveryWatch`, `TransferControl`, `Transport`) plus low-level packet-plane `Host` and `RawChannel` supports idempotent `close()` plus GC finalization with active-operation guards to prevent double-free or use-after-free.

## Install

```bash
npm install @barewordlabs/leynet
```

The package has prebuilt native code for these platforms and needs Node.js 20 or newer:

| Platform | Processors |
|---|---|
| macOS 12 or newer | Apple silicon |
| Linux with glibc 2.35 or newer | x86-64, ARM64 |

Anywhere else the first call throws a `LeyNetError` that names the platform. On Windows and Intel Macs, [build the addon](#build) from a checkout and set `LEYNET_NODE_ADDON`. Alpine Linux and other musl systems are not supported.

## Build

```bash
# 1. Build the Rust C ABI shared library
cargo build --locked -p leynet-ffi

# 2. Build the native Node-API addon (uses your local C compiler and Node's bundled headers)
python3 crates/leynet-ffi/node/build.py

# 3. Compile the strict TypeScript wrapper to ESM
tsc -p crates/leynet-ffi/node/tsconfig.json --strict

# 4. Run the Node.js test suite
node --test crates/leynet-ffi/node/test.mjs
```

Set `LEYNET_NODE_ADDON=/path/to/leynet_node.node` to load a compiled addon from a custom path.

## TypeScript / ESM Quickstart

```ts
import { randomBytes } from "node:crypto";
import { Access, Network } from "@barewordlabs/leynet";

const owner = new Network({
  secret32: randomBytes(32),
  namespace: "com.example.demo",
});
const guest = new Network({
  secret32: randomBytes(32),
  namespace: "com.example.demo",
});

// Treat invitation codes, deep links, and QR strings as secrets — never log them.
const code = await owner.invite(Access.FULL);
const link = Network.invitation(code);

const [guestId, ownerId] = await Promise.all([
  owner.accept(),
  guest.pair(link),
]);

const listener = owner.listen("chat", [guestId]);
const [serverCh, clientCh] = await Promise.all([
  listener.accept(),
  guest.peer(ownerId).channel("chat"),
]);

await Promise.all([
  clientCh.send(new TextEncoder().encode("hello from node")),
  serverCh.receive().then((msg) => console.log("received bytes:", msg.data.byteLength)),
]);

serverCh.close();
clientCh.close();
listener.close();
await Promise.all([owner.shutdown(), guest.shutdown()]);
owner.close();
guest.close();
```

## Callbacks

`keyStore`, `extensions` and `networkIo` contain functions that LeyNet calls on the JavaScript thread.

- They answer right away. A promise counts as a failure.
- LeyNet can hold a lock until it has the answer, so do not use the same network inside them. Start further work with `setImmediate`. A call that waits for its own callback fails with `state` after five seconds. `close()` is allowed, and takes effect when the current call has returned.
- `networkIo` hands over open sockets, which LeyNet then owns and closes. Node.js has no API for that, so your application needs native code of its own that opens them.

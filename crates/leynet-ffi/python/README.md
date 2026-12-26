# LeyNet for Python

Zero-dependency native Python bindings (`ctypes`) for LeyNet's application C ABI (`crates/leynet-ffi/include/leynet.h`).

- Requires Python 3.10+ and zero external packages (ships PEP 561 `py.typed` type annotations).
- Loads `libleynet_ffi.{dylib,so}` / `leynet_ffi.dll` automatically from `LEYNET_LIB_PATH`, `CARGO_TARGET_DIR`, workspace `target/{debug,release}`, or standard library directories.
- Full `leynet.h` parity: synchronous handles (`Network`, `Channel`, `Listener`, `Service`, `Call`, `Events`, `Group`, `Topic`, `Subscriber`, `Approval`, `RecoveryWatch`, `TransferControl`, `Transport`), native `asyncio` wrappers (`leynet.aio.AsyncNetwork` and friends), and the low-level packet-plane `Host` / `RawChannel` API — all context managers with idempotent `close()`.
- All errors raise `LeyNetError` carrying `.status`, `.status_name`, and the redacted `.detail` from `leynet_last_error()`.

## Build the native library

```bash
cargo build --locked -p leynet-ffi
export LEYNET_LIB_PATH="$PWD/target/debug/libleynet_ffi.dylib" # or .so / .dll
export PYTHONPATH="$PWD/crates/leynet-ffi/python"
```

## Pairing & encrypted channels

`Network` methods are blocking; run opposite ends on separate threads or processes.

```python
import os
import threading
from leynet import Access, Network

owner_key = os.urandom(32)
guest_key = os.urandom(32)

with Network(owner_key, "com.example.demo") as owner, Network(guest_key, "com.example.demo") as guest:
    # Treat invitation codes, deep links, and QR codes as secrets — never log them.
    code = owner.invite(Access.FULL)
    link = Network.invitation(code)

    accepted: list[str] = []
    t = threading.Thread(target=lambda: accepted.append(owner.accept()))
    t.start()
    owner_id = guest.pair(link)
    t.join()

    # Open a channel from the guest while the owner listens.
    with owner.listen("chat") as listener:
        received: list[tuple[int, bytes]] = []
        def serve_chat() -> None:
            with listener.accept() as ch:
                received.append(ch.receive())
                ch.send(b"pong")

        t = threading.Thread(target=serve_chat)
        t.start()
        with guest.peer(owner_id).channel("chat") as ch:
            ch.queue(b"ping")
            ch.flush()
            stream_id, reply = ch.receive()
        t.join()
```

## Streaming RPC

```python
with owner.serve("echo") as server:
    def handle() -> None:
        with server.accept() as incoming:
            req = incoming.next()
            incoming.reply(b"echo:" + (req or b""))
            incoming.finish()

    t = threading.Thread(target=handle)
    t.start()
    with guest.peer(owner_id).rpc("echo") as client, client.call(b"hello") as call:
        chunks = list(call)
    t.join()
```

## Verified file transfers

```python
# Thread 1 (sender):
send_receipt = owner.peer(guest_id).send_file("backup", "/path/to/source.bin")

# Thread 2 (receiver):
recv_receipt = guest.peer(owner_id).receive_file("backup", "/path/to/dest.bin", limit=10 * 1024 * 1024)
assert send_receipt.sha256 == recv_receipt.sha256
```

## Health, events, and graceful shutdown

```python
report = owner.health()
print(report["state"], report["key_protection"], report["devices"])

with owner.events() as ev:
    owner.shutdown()
    event = ev.next(timeout_ms=2000)
```

## Native `asyncio` API (`leynet.aio`)

For async applications, `leynet.aio` exposes `AsyncNetwork`, `AsyncPeer`, `AsyncChannel`, `AsyncListener`, `AsyncService`, `AsyncCall`, `AsyncEvents`, `AsyncGroup`, `AsyncTopic`, `AsyncSubscriber`, `AsyncApproval`, and `AsyncRecoveryWatch` with `async with`, `async for`, and prompt task cancellation:

```python
import asyncio, os
from leynet.aio import AsyncNetwork

async def main() -> None:
    async with await AsyncNetwork.open(os.urandom(32), "com.example.demo") as owner, \
               await AsyncNetwork.open(os.urandom(32), "com.example.demo") as guest:
        code = await owner.invite()
        guest_peer, owner_peer = await asyncio.gather(owner.accept(), guest.pair(code))
        async with await owner.listen("chat", [guest_peer.id]) as listener:
            server_ch, client_ch = await asyncio.gather(
                listener.accept(),
                owner_peer.channel("chat"),
            )
            async with server_ch, client_ch:
                await client_ch.send(b"hello async")
                _, msg = await server_ch.receive()
                assert msg == b"hello async"

asyncio.run(main())
```

Cancelling `accept()` or `review()`, for example with `asyncio.wait_for`, withdraws the invitation. Call `invite()` again afterwards. A cancelled wait for a message, an incoming channel or call, or an event loses nothing: what arrives later is for the next one.

Closing a channel or a group ends the calls that still wait on it, also a `send()` to a device that is away. It does not wait for messages from `queue()`, so call `flush()` first.

## Callbacks

`KeyStore`, `Extensions` and `NetworkIo` hold functions that LeyNet calls on its own threads, in the middle of its work. They must not call the same network. Close a network that uses them when you are done. One that is still open when Python exits is closed then, so that its last save reaches you.

## Low-level packet `Host` API

For VPN/TUN extensions or custom packet planes, `leynet.Host` and `leynet.RawChannel` wrap `leynet_host_*` and `leynet_channel_*` directly.

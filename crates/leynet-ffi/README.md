# LeyNet for Swift, Kotlin, Python, Node.js and C

These bindings give an app its own private network between devices. They wrap
[`leynet-host`](https://github.com/barewordlabs/leynet/tree/main/crates/leynet-host).
Use the client and the native library from the same package.

| | Client | Get it |
|---|---|---|
| Swift | [`swift`](https://github.com/barewordlabs/leynet/tree/main/crates/leynet-ffi/swift) | [Build the iOS package](#build-an-ios-swift-package) or use the desktop SDK |
| Kotlin | [`kotlin`](https://github.com/barewordlabs/leynet/tree/main/crates/leynet-ffi/kotlin) | [Build the Android library](#build-an-android-library) or use the desktop SDK |
| Python | [`python`](https://github.com/barewordlabs/leynet/tree/main/crates/leynet-ffi/python) | Zero-dependency `ctypes` package + `KeyStore`/`Extensions` callbacks ([guide](https://github.com/barewordlabs/leynet/blob/main/crates/leynet-ffi/python/README.md)) or relocatable wheel (`infra/scripts/package-python-wheel.py`) |
| Node.js / TypeScript | [`node`](https://github.com/barewordlabs/leynet/tree/main/crates/leynet-ffi/node) | Zero-dependency Node-API addon + `KeyStore`/`Extensions` callbacks & ESM SDK ([guide](https://github.com/barewordlabs/leynet/blob/main/crates/leynet-ffi/node/README.md)) or relocatable tarball (`infra/scripts/package-node.py`) |
| C | [`leynet.h`](https://github.com/barewordlabs/leynet/blob/main/crates/leynet-ffi/include/leynet.h) | [Desktop SDK](#build-a-desktop-sdk) |

## Pair and send

One device invites, the other pairs with the code. Create the identity key once,
keep it in the platform's secure storage and pass a private directory so that
the network survives a restart.

```swift
let network = try LeyNetNetworkHandle(
    secret32: key, namespace: "com.example.workspace", directory: path,
    meeting: "meet.example.com")
let peer = try await network.pairPeer(code)
let channel = try await peer.channel("documents")
try await channel.send(document)
```

```kotlin
val network = Network(key, "com.example.workspace", directory = path,
    meeting = "meet.example.com")
val peer = network.pairPeer(code)
peer.channel("documents").use { it.sendAsync(document) }
```

The C example sends one document and then shuts down. Its receiver reads the
document on stream 1 and replies on that stream with one byte of value 1
after processing it. Both sides must agree on this application receipt.

```c
#include "leynet.h"

LeyNetStatus send_document(const uint8_t key[32], const char *path,
                           const char *meeting, const char *code,
                           const uint8_t *data, size_t length) {
    LeyNetOptions options = {.size = sizeof options, .secret32 = key,
        .app_namespace = "com.example.workspace", .directory = path,
        .meeting = meeting};
    LeyNetNetwork *network = NULL;
    LeyNetStatus result = leynet_network_create(&options, &network);
    if (result != LEYNET_OK) return result;

    char *peer = NULL;
    result = leynet_network_pair(network, code, &peer);
    if (result == LEYNET_OK) {
        LeyNetChannelOptions open = {.size = sizeof open, .peer = peer,
            .name = "documents", .timeout_ms = 30000};
        LeyNetMessages *channel = NULL;
        result = leynet_messages_open(network, &open, &channel);
        leynet_string_free(peer);
        if (result == LEYNET_OK) {
            result = leynet_messages_send(channel, 1, data, length, 30000);
            if (result == LEYNET_OK) {
                uint32_t stream;
                uint8_t *reply = NULL;
                size_t size;
                result = leynet_messages_receive(channel, 30000, &stream, &reply, &size);
                if (result == LEYNET_OK) {
                    if (stream != 1 || size != 1 || reply[0] != 1) result = LEYNET_PACKET;
                    leynet_bytes_free(reply, size);
                }
            }
            leynet_messages_free(channel);
        }
    }
    LeyNetStatus shutdown = leynet_network_shutdown(network);
    leynet_network_free(network);
    return result == LEYNET_OK ? shutdown : result;
}
```

In C, check the returned status with `leynet_status_name`. The function
preserves the first error. If you need its detailed explanation, copy
`leynet_last_error()` before cleanup calls can replace it.

The receiving device opens the same name, or listens for it with
`network.listen("documents", allow: [id])` in Swift and
`network.listen("documents", listOf(id))` in Kotlin. Leave the list out, or
pass nil or `NULL`, to accept every member. Waiting devices use no channel.

`send` on an ordered channel waits for the other device's transport to
acknowledge the bytes. Its application may still be waiting to read them.
Shutting down can invalidate unread data. Wait for an application receipt
before disconnecting when processing matters. To move many, call
`queue` for each and `flush` once at the end, so that you do not wait a round
trip per message. In C these are `leynet_messages_queue` and
`leynet_messages_flush`.

Closing a channel ends the calls that still wait on it, also a `send` to a device
that is away. It does not wait for queued messages, so call `flush` first. Swift
has `cancel()` for this and C `leynet_messages_cancel`. Groups work the same way,
in C with `leynet_group_cancel`.

Complete programs: [Swift](https://github.com/barewordlabs/leynet/blob/main/infra/scripts/fixtures/main.swift),
[Kotlin](https://github.com/barewordlabs/leynet/blob/main/infra/scripts/fixtures/Consumer.kt),
[C](https://github.com/barewordlabs/leynet/blob/main/infra/scripts/fixtures/messages.c) and an
[iOS client](https://github.com/barewordlabs/leynet/blob/main/infra/scripts/fixtures/Mobile.swift).

## Rules for C

- Set every options structure's `size` to its `sizeof` and leave unused fields
  zero. The library refuses a size it does not know.
- Calls block. Do not make them from a Tokio runtime thread, and do not free a
  handle that is in use. To end the calls that wait on a channel, a group, a call
  or a recovery watch, use `leynet_messages_cancel`, `leynet_group_cancel`,
  `leynet_call_cancel` or `leynet_recovery_cancel`.
- Free returned strings, bytes and codes with the function that the header
  names. Never log a code.
- Call `leynet_last_error()` immediately after a non-`LEYNET_OK` return on the
  same thread for a redacted explanation (never contains keys, codes or
  payloads), and `leynet_status_name(status)` for a stable ASCII status name.
  Do not free either returned pointer. In Swift every thrown `LeyNetError`
  carries its own race-free `detail` (and `localizedDescription`, `statusName`)
  while `catch LeyNetError.configuration` continues to match by `code`; in
  Kotlin read `LeyNetException.detail` or `Network.statusName(status)`.
- Call `leynet_network_shutdown`, Swift `await network.shutdown()` or Kotlin
  `network.shutdown()` to flush relays off the UI thread before freeing the
  handle. It is idempotent.
- Supply `LeyNetOptions.network_io` (Swift `LeyNetNetworkIo`, Kotlin and
  Python `NetworkIo`, Node.js `networkIo`) to bind DNS, UDP and TCP sockets to a specific platform
  interface generation (such as iOS `NEPacketTunnelProvider` or Android
  `VpnService`), and call `leynet_network_migrate` / `migrate(networkIo:)` /
  `migrate(networkIo)` on interface change.
- If only one thread of your runtime can run callbacks, name a function with
  `leynet_thread_serve` on that thread. LeyNet calls it whenever the thread waits
  for a lock, so a callback and a call can never block each other. A callback that
  calls LeyNet can still wait for itself, so that function can also give up. The
  Node.js client does all this for you.
- A timeout of zero means no limit when you open a channel, send or flush.
  Everywhere else it means no time: a function that waits for something to
  arrive looks once, and a request to another device fails.
- A failed send that had started may still have arrived. Check before you
  repeat something with an effect.

`leynet_network_*` is the application interface. `leynet_host_*` moves raw
packets for VPN extensions, and leaves storage and retries to you.

## Tell people how it is going

`try await network.health()` in Swift, `network.health()` in Kotlin and
`leynet_network_health` in C return one report: a summary, notices with a title
and what to do, and the fields behind them. Decide by the state and notice
codes. The [guide](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#explain-a-network-to-people)
lists them.

## When the owner is away

`snapshot().directory` in Swift and `snapshotAsync().directory` in Kotlin say
whether the list of devices is current, saved and for how long, or missing. Set
the time with `offline_window_seconds` in the configuration JSON of the
owner. A custom profile store should also implement `loadDirectory` and
`commitDirectory`, so that a member can restart while the owner is away. See
[the guide](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#when-the-owner-is-away) for the
tradeoff.

## Groups, recovery and diagnostics

For sparse rosters call `setOnDemand(true)` before pairing in Swift or
Kotlin, or `leynet_network_set_on_demand(network, 1)` in C. New directory
contacts wait for application interest or an authenticated incoming handshake.

Open an ordinary passive channel on each subscriber. On the publisher,
use `openGroup` with a list of peer IDs. C callers pass a comma-separated
list to `leynet_group_open`. Each send returns one delivery state per ID.
Inspect `acknowledged`, `pending` and `uncertain` even on a successful call.
A send waits for members that are away. If you close or cancel the group
meanwhile, there is no receipt. Some members can have the message by then, so
check with each before you send it again. For a stored publication they are all
`uncertain`.
Swift and Kotlin's `sendAsync` and `deliverAsync` return a typed `GroupReceipt`.
C returns JSON.

To deliver later, stage the publication under a key of your choice. Read
`receipt` before calling `deliver`. The job skips uncertain and acknowledged
entries. Verify any ambiguous outcome with the recipient before calling
`reconcile`. In C these are the `leynet_recovery_*` functions. Release strings
with `leynet_string_free` and handles with `leynet_group_free`.

Check the proposed identity in Swift's `replace(_:approving:)` or Kotlin's
`replaceAsync` before accepting. In C, pass the old ID to
`leynet_approval_confirm` after review. Match the previous access grant. All three bindings can revoke,
list blocked IDs, allow re-enrollment and read the redacted diagnostics
timeline. Channel counter `observation_id` matches timeline field `channel`.
See the [application guide](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#replace-or-revoke-a-device).

## Independent streams and files

Set `stream` in `LeyNetChannelOptions` to a nonzero number, or use Swift
`openStream` and Kotlin `stream`. Both peers open the same name and number.
Each stream has its own order and flow control. The stream argument of an
ordinary `send` only labels messages that share one order.

`leynet_transfer_run` sends or receives a file and blocks until the receiver
has verified and saved it. The receipt has the byte count, the offset it
resumed from and the SHA-256 digest. Use a destination in a directory that only
your app writes to, on a filesystem with hard links. Give the transfer a `key`
to record it in the network, so that it can continue after a restart. The
[application guide](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#transfer-a-file) describes
retries and storage.

```swift
let receipt = try await network.sendFile("archive", peer: peer, source: fileURL)
```

On the receiving endpoint, choose the byte limit explicitly.

```swift
let receipt = try await network.receiveFile(
    "archive", peer: peer, destination: outputURL, limit: 512 * 1024 * 1024
)
```

## Application bindings

| Operation | C | Swift | Kotlin/JVM |
|---|---|---|---|
| Deployment | `LeyNetOptions.profile` | `DeploymentProfile` | `DeploymentProfile` |
| Network owner | `leynet_network_owner` | `owner()` | `owner()` |
| Terminal QR code | `leynet_code_format(..., LEYNET_QR_UNICODE, ...)` | `LeyNetNetworkHandle.qrUnicode(_:)` | `Network.qrUnicode(code)` |
| Interactive approval | `leynet_network_review`, `leynet_approval_confirm` | `accept(approving:)` | `acceptAsync` |
| Recovery | `leynet_network_pending`, `leynet_network_reconcile` | `pendingEnrollments`, `reconcile` | `pendingEnrollments`, `reconcile` |
| Durable file | `leynet_transfer_run` with a key | `transferJob(..., key:)` | `Transfer.job` |
| Sequential command | `leynet_service_commit` | `commit` | `commit` |
| Call cancellation | `leynet_call_cancel` | `cancel()` | `cancel()` |
| Channel and group cancellation | `leynet_messages_cancel`, `leynet_group_cancel` | `cancel()` | `close()` |
| Discovery and approval | `leynet_network_discover`, `leynet_network_pair_verified` | `discover`, `pair(_:verified:)` | `discover`, `pairVerified` |
| Delivery mode | `LeyNetChannelOptions` | `connect` | `channel` |
| Many messages | `leynet_messages_queue`, `leynet_messages_flush` | `queue`, `flush` | `queueAsync`, `flushAsync` |
| Deadline | Last argument of `leynet_messages_send` | `send(_:timeoutMilliseconds:)` | `send(bytes, timeoutMs = ...)` |
| Serve many devices | `leynet_serve`, `leynet_call_peer` | `serve`, `caller()` | `serve`, `caller()` |
| Streaming calls | `leynet_service_open`, `leynet_service_call` | `service`, `call` | `rpc`, `call` |
| Responses | `leynet_call_next`, `leynet_call_reply` | `next`, `chunk`, `finish` | `next`, `chunk`, `finish` |
| File controls | `leynet_transfer_command` | `TransferControl` | `Transfer` |
| Network state | `leynet_events_open`, `leynet_network_lifecycle` | `eventSubscription()`, `lifecycle` | `eventSubscription()`, `lifecycle` |

Treat code, link and QR outputs as secrets. The Swift and JVM runtimes may
retain string copies. Verify the full device card independently before
pinning discovery JSON. Keep the service alive through its calls. Consume
each call serially. Distinct calls can run concurrently. End of stream
returns `LEYNET_EMPTY`, Swift `nil` or Kotlin `null`. An empty chunk is data.

On a desktop JVM, Kotlin needs JNA 5.17.0, kotlinx-coroutines-core-jvm 1.6.4,
org.json:json:20250517, a 64-bit JVM and the native library on
`jna.library.path`. Run blocking operations on IO threads. Use `use` to close
handles in reverse order. The client does not configure an Android VPN or
install a platform service.

### Streaming and recovery

Swift `for try await page in call.replies` and Kotlin
`call.replies().collect { page -> ... }` pull chunks as the consumer
advances. Keep a single reader per stream. Swift task cancellation during
a read or reply requests native cancellation. On an early loop exit call
`cancel()` or release the handle. Kotlin `Flow` collection cancels the
call on exit. End native operations before freeing their handles. Kotlin
`pairAsync`, `acceptAsync`, `sendAsync`, `messages()` and `events()` move
blocking work off the caller's dispatcher. The existing blocking API is
available for worker threads. In Swift and Kotlin, calls that wait for another
device have threads of their own, up to 1,024 in a process. They hold up neither
short calls nor `shutdown()`.

Confirm only a verified enrollment card within the 12-second decision
window. Free an undecided C approval to decline. Cancelling a Swift task, a
Kotlin coroutine or a Python `asyncio` task that waits for the invited device
withdraws the invitation. On uncertain completion check pending IDs.
Reconciliation waits for an authenticated peer.
Kotlin exposes typed `pendingDevices`, `submitReceipt` and `commitReceipt`
alongside the original JSON methods. Swift decodes
them into typed values.

To answer such commands durably, call `apply` on the incoming call with a
private directory for that service and peer. The closure gets the stored state
and the command and returns the next state, which is stored before the caller
hears about it. A repeated command is answered without calling the closure.
In C, `leynet_call_begin` returns both buffers and `leynet_call_commit` takes
the next state. The [command contract](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#durable-sequential-commands)
is the same in every language.

```swift
let isNew = try await call.apply(directory: folder) { state, command in
    try Ledger(state).applying(command).encoded()
}
```

On Apple platforms the optional `wrappedIdentity` initializer uses a
caller-provisioned Security framework `SecKey` with
`eciesEncryptionCofactorX963SHA256AESGCM`. Provision and protect that
wrapping key using platform policy. The networking library still handles
the 32-byte plaintext identity in process. Test the exact key type and
user presence policy on each target device.

## Serve multiple devices

Use `try await network.serve("history", allow: [id])` in Swift or
`network.serve("history", listOf(id))` in Kotlin. Omit the list to admit all
eligible members, including future joins. C accepts a comma-separated list
or NULL. An empty list is invalid. Start accepting before clients open the
service. Use the existing service handle and call `caller()` on the incoming
call before replying or applying a command. Use a separate state directory
for each caller and service. Free the ID from `leynet_call_peer` with
`leynet_string_free`.

Pass `{"relay_fallback":"backup.example.com"}` through the configuration JSON
on every device to enable [data relay failover](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#use-a-backup-relay).

If the meeting point asks for a [pass](https://github.com/barewordlabs/leynet/blob/main/infra/README.md#only-serve-your-own-customers),
add it in the same way as `{"meeting_pass":"4c4e5031…"}` on the device that invites
the others. Keep it out of logs.

## Build a desktop SDK

```sh
target=aarch64-apple-darwin
cargo build --release --locked -p leynet-ffi --target "$target"
python3 infra/scripts/package.py "$target" --kind sdk
```

The archive in `dist` has `include/leynet.h`, `include/leynet_pkcs11.h`, the
static and shared libraries, a relocatable `lib/pkgconfig/leynet.pc` file, the
Swift package sources, the Kotlin sources, the Python `ctypes` package, the
Node.js/TypeScript Node-API binding, notices and a bill of materials.
Targets are Linux (glibc), macOS and Windows, on x86-64 and ARM64. On macOS the
shared library is found through `@rpath`. Compile the Kotlin source into your
app, or run `python3 infra/scripts/check-kotlin.py --jar leynet.jar` for a
tested JAR.

### Build an iOS Swift package

On Apple silicon with Xcode, Python 3.11 or newer and an iOS 18 or newer
simulator runtime, run these from the repository root.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
python3 infra/scripts/package-ios.py dist/LeyNet-iOS
```

Add the folder in Xcode as a local package, select the `LeyNet` product and
`import LeyNet`. It has an optimized `CLeyNet.xcframework` for arm64 devices
and simulators and targets iOS 16 and later. The script tests a separate client
through a restart on a temporary simulator before it writes the package.

### Build an Android library

Set `ANDROID_NDK_HOME` and use Java 17.

```sh
rustup target add aarch64-linux-android x86_64-linux-android
python3 infra/scripts/package-android.py dist/maven
```

The output is a Maven repository with `dev.bareword:leynet` as an AAR for
64-bit ARM and x86, from Android 8. Its libraries support 16 KiB pages. This
package has not been tested on a device yet.

## Hardware identities

Set `LeyNetOptions.keys` to the table in [`leynet.h`](https://github.com/barewordlabs/leynet/blob/main/crates/leynet-ffi/include/leynet.h) and
leave `secret32` empty. The C library retains the context once
and releases it when the last slot is dropped. The caller owns its original
reference. Callbacks can run on different threads after the network handle
has been freed. Keep the context and callback code alive through release.

- Swift applications implement `LeyNetStaticKeys` and call
  `LeyNetNetworkHandle(keyStore: device, namespace: namespace)`. The output
  buffer is borrowed for the duration of the agreement call.
- Kotlin/JVM applications implement `StaticKeys` and call
  `Network(keyStore = device, namespace = namespace)`. Return a fresh array
  for each agreement. The adapter overwrites it after copying the result.
- Set `wrapped: true` in Swift or `wrapped = true` in Kotlin (or
  `LeyNetOptions.wrapped` in C) when a software root is encrypted at rest by a
  platform key such as Secure Enclave or Android Keystore.
- The existing `wrappedIdentity` Swift constructor still decrypts a software
  root. Use the slot API when the static key must stay on the device.

See [key storage and recovery](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#non-exportable-identities)
for the salt mapping, key checks and data that still reaches process memory.
Set `isHardware`, or `hardware` in C, only if you verified that the keys cannot
leave the device. Pass `requiring:` in Swift, `requiring` in Kotlin or
`require_protection` in C to refuse [a weaker key](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#require-a-protected-key).

### PKCS #11

Include the vendor's PKCS #11 v3 header before
[`leynet_pkcs11.h`](https://github.com/barewordlabs/leynet/blob/main/crates/leynet-ffi/include/leynet_pkcs11.h). No vendor library is linked
into LeyNet. The application supplies a trusted module and authenticated
session pool. Put `LeyNetPkcs11` first in the reference-counted context
so its address also identifies the context.

```c
LeyNetStatus open_workspace(LeyNetPkcs11 *device, const char *directory,
                            LeyNetNetwork **network) {
    LeyNetKeyStore keys = leynet_pkcs11_store(device);
    LeyNetOptions options = {.size = sizeof options, .keys = &keys,
        .app_namespace = "com.example.workspace", .directory = directory};
    return leynet_network_create(&options, network);
}
```

Implement `resolve` to lease an exclusive session and return the module
function table, session, static private object handle and raw 32-byte
public key for the supplied salt. Provision X25519 keys on the token with
derive enabled. The adapter requires a hardware derive mechanism, a
locally generated Montgomery private key, sensitive and always-sensitive
attributes, and both non-extractability and never-extractable history.
The callback must check the slot still maps to the expected object.
Use `finish` to return the session or close it when discard is true.

Use persistent private token objects. The adapter verifies the reported
length of each attribute and rejects session-only keys. Before enrollment,
call `leynet_key_store_check`, Swift `LeyNetNetworkHandle.checkKeyStore`
or Kotlin `Network.checkKeyStore`. Pass zero to seven distinct existing
16-byte profile salts. For C, concatenate the salts in a single buffer.
Use only known salts because a provider may provision missing slots.
The check resolves each slot twice in reverse order on the second pass,
verifies agreement and rejects aliasing. It never opens a network or
reports key material. It cannot attest a token's origin or persistence
across resets. Test those properties on the target device separately.

The device must support `CKM_ECDH1_DERIVE` with `CKD_NULL`, raw X25519
peer input and a readable 32-byte agreement result in an ephemeral session
object. The adapter reads only this result and destroys the temporary
object before returning success. Failure to destroy it invalidates the
operation and requires session disposal. A device restricted to signing,
P-256 or sealed derived secrets cannot implement this interface. There
is no automatic curve change or key export. The module reports its own
attributes. Validate the module and hardware independently.

The [test double](https://github.com/barewordlabs/leynet/blob/main/infra/scripts/fixtures/pkcs11.c) implements the
token operations with OpenSSL. The [Swift](https://github.com/barewordlabs/leynet/blob/main/infra/scripts/fixtures/main.swift)
and [Kotlin](https://github.com/barewordlabs/leynet/blob/main/infra/scripts/fixtures/Consumer.kt) fixtures each use
one disposable profile slot. Production implementations need distinct
slots for distinct salts.

## Managed application extensions

| Workflow | C | Swift | Kotlin |
|---|---|---|---|
| Attach a bounded carrier | `leynet_transport_open`, `leynet_transport_path`, `leynet_transport_egress`, `leynet_transport_ingest` | `transport(links:)` | `transport(links)` |
| Control traffic | `LeyNetChannelOptions`, `leynet_network_rate_limit` | `realtime`, `background`, `setRateLimit` | `realtime`, `background`, `setRateLimit` |
| Select discovery edges | `leynet_network_interests` | `setInterests` | `setInterests` |
| List confirmed devices | `leynet_network_devices` | `devices` | `devices` |
| Auto-sequence a command | `leynet_service_submit` | `submit` | `submit` |
| Delegate enrollment | `leynet_network_bind_device`, `leynet_network_vote`, `leynet_approval_confirm` with a threshold | `bindDevice`, `vote`, `delegated` | `bindDevice`, `vote`, `delegated` |
| Serve an ordered log | `leynet_topic_start` | `broadcast` | `broadcast` |
| Read or write the log | `leynet_subscriber_open`, `leynet_subscriber_publish`, `leynet_subscriber_next`, `leynet_subscriber_acknowledge` | `subscribe`, `send`, `next`, `acknowledge` | Same as Swift |
| Inspect or change a drained topic | `leynet_topic_lag`, `leynet_topic_advance` | `lag()`, `advance(peers:)` | `lag()`, `advance(peers)` |
| Stage and deliver from the profile | `leynet_recovery_stage`, `leynet_recovery_deliver` | `stagePublication(..., key:)`, `receipt(key:)`, `deliver(key:)` | `stage`, `receipt`, `deliver(network, key)` |
| Resume a file from the profile | `leynet_transfer_run` with a key | `transferJob(..., key:)` | `Transfer.job` |
| Record a confirmed outcome or retire a completed job | `leynet_recovery_reconcile`, `leynet_recovery_retire` | `reconcile(key:peer:received:)`, `retire(key:)` | `reconcile`, `retire` |
| Inspect profile operations | `leynet_network_unresolved` | `unresolved()` | `unresolvedOperations()` |
| Inspect pressure and failures | `leynet_network_pressure`, `leynet_network_diagnostics` | `pressure()`, `diagnostics()` | `pressure()`, `diagnosticReport()` |
| Choose an account device | `leynet_network_account_peer` | `accountPeer` | `accountPeer`, `devicesFor` |
| Withdraw a reader | `leynet_topic_evict` | `evict` | `evict` |
| Transfer ownership | `leynet_network_contact_card`, `leynet_network_retire_owner`, `leynet_network_assume_ownership`, `leynet_network_follow_owner` | `contactCard`, `retireOwner`, `assumeOwnership`, `followOwner` | Same as Swift |

Follow the [administrator handoff procedure](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#transfer-workspace-ownership).
Retirement permanently closes the source network. Use a trusted directory
and verify the successor card independently. Kotlin also provides typed
`networkEvents`, `channelStatistics`, `transferProgress`,
`deliveryReceipt` and topic `progress`, plus suspending `sendAsync`,
`nextAsync`, `acknowledgeAsync` and `advanceAsync`. For owner changes, command writes and topic mutations the
SDK checks cancellation before dispatch. Once admitted these calls wait for
the native result. Cancellation after submission cannot roll back a commit.
Check the durable receipt, epoch or recovery inventory before resubmitting.

Use an opaque, stable key for each profile job. Reopen with the same key
and arguments after a restart. A recovery delivery with a null group
reads the receipt without submitting work.

Retain the topic handle until service shutdown. Check lag for the
current epoch, position and outstanding count per peer. Stop writers and
acknowledge through the final position before changing membership.
Advancing a drained topic returns the new epoch and restarts service.
Reconnect clients at that epoch using stable or fresh writer keys.
A rejected roster leaves the old service running. An explicitly evicted
reader relinquishes outstanding rows without an ACK. If an advance fails,
recheck lag. A stopped service returns a state error and requires
reopening the authoritative log. Never create a replacement log to
recover from an uncertain write.

Free the subscriber and
topic handles after their last call. Supply a stable writer ID unique to
each stream and keep the payload until the receipt arrives. Empty reads
leave C outputs untouched. Each transport link has two 64-packet queues.
Poll egress for the destination ID and ciphertext, deliver over a carrier
of your choice and feed inbound bytes to ingest. Zero-based link indices
are scoped to this transport. Keep the handle while in use. Freeing it
discards queued ciphertext and causes new sends on those links to refuse
immediately so the host can fall back. A replacement remains attached.

Trustees must independently verify the full candidate card, access and
optional previous ID before voting. Only an exact match approves a request.
Kotlin blocking calls belong on an IO dispatcher. The Rust API also
offers arbitrary scheduler and path-policy callbacks, and per-recipient
review closures.

## Recovery and policy across languages

| Intent | C | Swift | Kotlin |
|---|---|---|---|
| Check the current roster | `leynet_network_snapshot` | `try await network.snapshot()` | `network.snapshotAsync()` |
| Update managed path costs | `leynet_network_path_preferences` | `setPathPreferences` or `updatePaths` | `setPathPreferences` or `updatePaths` |
| Check a write from an earlier epoch | `leynet_subscriber_reconcile` | `reconcileEpoch(writer:epoch:)` | `reconcileEpoch(writer, epoch)` |
| Discard local recovery | `leynet_recovery_abandon` | `abandon(key:)` | `abandon(key)` |

Use the same topic and authority, and pass the original epoch. Choose how many
epochs a topic retains, 1 to 32, with `leynet_topic_advance`,
`advance(peers:history:)` or `advanceAsync(peers, history)`. The default is eight, or zero in C. Success returns a confirmed prior position or
a definitive non-commit (C zero, Swift nil, Kotlin null). An error
does not authorize replay. After an uncertain local write, reopen the
profile before deciding. Use the unresolved operation's `epoch`,
`canRetire` and `canAbandon` to present choices. Abandon permanently
seals a pending writer's generation. Never infer non-delivery from discard.

For file-backed profiles, copy the whole private directory while the
writer is closed. Large publications are stored in separate immutable
objects beside the record.

Swift's `messages` sequence and Kotlin's `messages()` flow pull on demand.
Use one receiver per channel. Idle reads check cancellation between
native waits of at most 100 ms. Kotlin's `channelAsync`, `streamAsync`, `serviceAsync`,
`rpcAsync`, `openGroupAsync`, `broadcastAsync`, `subscribeAsync` and
service `callAsync` and `acceptAsync` move blocking opens off the caller
and close unclaimed handles after cancellation. Wrap returned handles
in `use`. Native opens can still take their configured timeout. Durable
mutations check cancellation at admission and finish a started operation.
Cancellation cannot roll back remote delivery. RPC reply streams and file
transfers also have explicit native cancellation.

Both SDKs can compute a policy from a typed snapshot with `updatePaths`.
The closure runs outside native locks. Only copied values reach the
worker. A failed closure or invalid policy leaves the old policy installed.
Use route bits 1 for primary, 2 for custom carrier and 4 for direct. Supply
additive microsecond costs and a history bound of 16 to 4,096. See
[transport extension contracts](https://github.com/barewordlabs/leynet/blob/main/specs/architecture-and-boundaries.md#transport-extensions).

### Independent observers and local administration

| Intent | C | Swift | Kotlin |
|---|---|---|---|
| Attach before starting work | `leynet_events_open/next/free` | `eventSubscription().next()` | `eventSubscription().use { it.nextAsync() }` |
| Inspect all work and writer fences | `leynet_network_inventory` | `inventory()` | `inventory()` |
| Compact a completed job | `leynet_recovery_archive` | `archive(key:)` | `archive(key)` |
| Set receipt retention | `leynet_network_archive_limit` | `setArchiveLimit(_:)` | `setArchiveLimit(count)` |
| Identify pressure by peer or topic | `leynet_network_resources` | `resources()` | `resources()` |
| Apply platform policy | `leynet_network_conditions` | `setConditions` or `adapt` | `setConditions` or `adapt` |

Each Swift `events` access and each Kotlin `networkEvents()` collection
has a new cursor. Open an explicit subscription for deterministic attachment before a mutation.
After lag, refresh the network snapshot and resume the explicit cursor.
Shutdown is the last event. C must finish reads before freeing a cursor.
Swift releases on deinit and Kotlin closes the cursor when collection ends.
Swift and Kotlin async message and event reads check cancellation between
native waits of at most 100 ms against one monotonic deadline. A successful
dequeue wins the race. Direct blocking calls can take the full timeout. Cancellation before admission skips the call. After
admission a mutation can commit, so check its receipt before retrying.

The [recovery guide](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#find-and-reconcile-outstanding-work)
covers sensitive metadata, eviction and key reuse. The [platform policy
guide](https://github.com/barewordlabs/leynet/blob/main/specs/application-api.md#platform-signals) defines generation,
weights and channel masks. The platform adaptation closures run outside Rust locks.

## Application adapters

| Operation | C | Swift and Kotlin |
|---|---|---|
| Explain readiness for a channel kind | `leynet_network_connectivity` | `connectivity` |
| Narrow admission and cap a live peer | `leynet_network_peer_limits` | `setLimits` with `PeerLimits` |
| Run one bounded recovery pass | `leynet_network_resume_safe` | `resumeSafe` |
| Install storage and admission callbacks | `LeyNetOptions.extensions` | `NetworkExtensions` |
| Scope DNS/UDP/TCP to an interface generation | `LeyNetOptions.network_io`, `leynet_network_migrate` | `LeyNetNetworkIo` / `NetworkIo`, `migrate` |
| Validate an app scan against lifecycle changes | `leynet_network_discovery_generation`, `leynet_network_validate_discovery` | `discover` with a scan closure |
| Read observations after a sequence | Filter the diagnostics snapshot | `exportTelemetry` |

A custom store replaces directory storage. Give it exclusive ownership of
one profile, protect its contents and atomically replace the full record.
Return nil or null only when absent. Throw on errors. For C, see the
two-call load and retain/release contract in the header. Storage and
admission callbacks can run on native worker threads. Keep them synchronous,
thread-safe and non-reentrant. Kotlin callbacks require a 64-bit JVM.
Both identity constructors support adapters. A scan validates candidate
format and generation. Verify the selected card during pairing.
Telemetry uses a bounded local history. Track the returned cursor per
network instance and refresh the snapshot if sequence numbers skip.

Recovery only retries eligible pending destinations and confirms online
enrollments. Inspect the returned actions and receipts before further retries.
No files are opened implicitly. Swift `maintain` and Kotlin `recoveryPasses`
subscribe before the initial pass. They wake on queued work, re-enabled
message admission and lifecycle signals. The interval covers missed
opportunities such as a remote listener becoming available. Own one task
or collector per network. Cancellation interrupts an idle wait. A started
pass can finish its bounded work.

C consumers call `leynet_recovery_watch` before the first pass, then
`leynet_recovery_wait` between passes. `LEYNET_OK` means check again,
including on timer expiry. `LEYNET_EMPTY` ends the loop on shutdown.
Call `leynet_recovery_cancel` to interrupt a waiter, join that thread,
then call `leynet_recovery_watch_free`. Cancellation is permanent.
Each watch is independent. A staged publication accepts up to 128
recipients even when the profile has fewer live channels.

Reopen a transfer with the original
path. In C, call `leynet_transfer_run` with the key and no peer or name. In
Swift use `reopenTransfer` and in Kotlin `Transfer.reopen`. A completed job returns the saved receipt by
default. Use reconciliation only after checking the remote outcome.
Keep the language bindings and library from the same SDK.

### Peer and listener handles

Swift `pairPeer` and Kotlin `pairPeer` return a peer reference. Use
`network.peer(id)` for a known ID. A reference never grants access.

On the receiving side call Swift `network.listen("documents", allow: [id])`
or Kotlin `network.listen("documents", listOf(id))`. Call `accept()` on
that listener, then read `peerID` in Swift or `peerId` in Kotlin from the
returned channel. Kotlin callers close both channel and listener with
`use`. One caller can await the listener at a time. Cancellation or timeout
leaves it armed. The default waits through temporary policy and capacity
limits. Set `whenReady` to false to surface an immediate refusal. Close
the channel before expecting another one from the same peer.

C exposes `leynet_listener_open`, `leynet_listener_accept`,
`leynet_messages_peer` and `leynet_listener_free`. Keep the network alive
while using its listener. Release the returned peer string and channel
independently. Use finite accept timeouts for cooperative cancellation.

## License

MIT. See [LICENSE](https://github.com/barewordlabs/leynet/blob/main/LICENSE).

# LeyNet Kotlin / JVM & Android Bindings

Idiomatic Kotlin coroutines + JNA bindings for LeyNet (`crates/leynet-ffi/include/leynet.h`), covering:

- **Application Network (`Network`, `Peer`, `Channel`, `Listener`, `Service`, `Call`, `Transfer`, `Group`, `Topic`, `Subscriber`, `Events`, `Transport`):** One-time SPAKE2 pairing, ordered/datagram/sequenced/latest channels, resumable SHA-256 verified file transfers, multiplexed streaming RPC, durable command reducers, broadcast topics, and offline recovery.
- **Hardware Key Protection & Custom Storage (`StaticKeys`, `ProfileStore`, `NetworkExtensions`):** Delegate static X25519 keys to JCA / Android Keystore / HSM tokens and supply custom atomic storage or channel admission callbacks.
- **Android `VpnService` Socket Provider (`NetworkIo` + `Network.migrate`):** Bind UDP/TCP sockets and DNS lookups to platform-scoped network generations and migrate cleanly across interface handovers.
- **Lower-Level Packet Host (`Host`, `RawChannel`):** Direct access to the `leynet_host_*` and `leynet_channel_*` packet & raw `LNC1` frame ABI for VPN extensions and custom network stacks.

## Build & Integration

Build the native `leynet-ffi` library first:

```bash
cargo build --release --locked -p leynet-ffi
```

Then include this directory in your Gradle build. It needs Java 17 or newer.

```kotlin
// settings.gradle.kts
includeBuild("path/to/crates/leynet-ffi/kotlin")

// build.gradle.kts
dependencies {
    implementation("dev.bareword:leynet:0.1.0")
}
```

To compile the client and test it against the library without Gradle, run:

```bash
python3 infra/scripts/check-kotlin.py
```

At runtime, pass `-Djna.library.path=<dir-containing-libleynet_ffi>` (or bundle `libleynet_ffi.so` inside `jniLibs/<abi>/` on Android).

## Quickstart

```kotlin
import dev.bareword.leynet.*
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking

fun main() = runBlocking {
    Network(ByteArray(32) { 1 }, "com.example.app").use { a ->
        Network(ByteArray(32) { 2 }, "com.example.app").use { b ->
            val code = a.invite()
            val guest = async { a.acceptAsync() }
            val owner = b.pairPeer(code)
            val peerId = guest.await()

            val rxJob = async { a.channelAsync(peerId, "chat", passive = true) }
            b.channelAsync(owner.id, "chat").use { tx ->
                rxJob.await().use { rx ->
                    tx.send("hello".toByteArray())
                    val (_, payload) = rx.receiveAsync()
                    println(payload.decodeToString())
                }
            }
        }
    }
}
```

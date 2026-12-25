// Key protection, hardware key slots, and custom storage/admission adapters.
package dev.bareword.leynet

import com.sun.jna.Callback
import com.sun.jna.CallbackReference
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

enum class DeploymentProfile { DESKTOP, CONSTRAINED, MOBILE, SERVER }

/** Who can get at a device's key, weakest first. HARDWARE is the key store's own statement. */
enum class KeyProtection { SOFTWARE, WRAPPED, DELEGATED, HARDWARE }

/** Thread-safe device operations. Null selects the root. Return a fresh
 * raw agreement array, which the binding erases immediately after use. */
interface StaticKeys {
    /** Return true only if you verified that the keys cannot leave the device. */
    val isHardware: Boolean get() = false
    fun publicKey(salt: ByteArray?): ByteArray
    fun agree(salt: ByteArray?, publicKey: ByteArray, peer: ByteArray): ByteArray
}

interface ProfileStore {
    fun load(): ByteArray?
    fun commit(profile: ByteArray)
    /** A member's copy of the owner's directory, at most 4 MiB. Storing it lets
     * the member restart while the owner is away. */
    fun loadDirectory(): ByteArray? = null
    fun commitDirectory(directory: ByteArray) {}
}

data class NetworkExtensions(
    val storage: ProfileStore? = null,
    val allow: ((String, String, ChannelKind) -> Boolean)? = null
)

/**
 * Externally scoped network generation for platform interface binding (such as
 * Android `VpnService`). Callbacks must be thread-safe and non-reentrant.
 * [bindUdp] and [connectTcp] return an owned OS socket handle (`fd` on Unix,
 * `SOCKET` on Windows), or `-1` on error; ownership transfers to LeyNet on success.
 */
interface NetworkIo {
    fun isValid(): Boolean
    fun resolve(host: String, port: Int): List<String>
    fun bindUdp(localAddress: String): Long
    fun connectTcp(remoteAddress: String, timeoutMs: Int): Long
    fun localIpv4(): String? = null
    fun localIpv6(): String? = null
}

// C99 bool is one byte. Keep JNA callbacks alive independently of Network:
// a worker may still own its slot when the final application handle closes.
internal object Slots {
    private fun interface Lifetime : Callback { fun invoke(id: Pointer) }
    private fun interface Public : Callback { fun invoke(id: Pointer, salt: Pointer?, out: Pointer): Byte }
    private fun interface Agree : Callback {
        fun invoke(id: Pointer, salt: Pointer?, card: Pointer, peer: Pointer, out: Pointer): Byte
    }
    private class Entry(val device: StaticKeys, val refs: AtomicInteger = AtomicInteger(1))
    private val next = AtomicLong(1)
    private val live = ConcurrentHashMap<Long, Entry>()
    private val retain = Lifetime { id ->
        live[Pointer.nativeValue(id)]?.refs?.incrementAndGet()
    }
    private val release = Lifetime { id ->
        releaseId(Pointer.nativeValue(id))
    }

    private fun releaseId(id: Long) {
        val entry = live[id] ?: return
        if (entry.refs.decrementAndGet() <= 0) {
            live.remove(id, entry)
        }
    }

    private fun write(out: Pointer, secret: Boolean, operation: () -> ByteArray): Byte = try {
        val bytes = operation()
        try {
            require(bytes.size == 32)
            out.write(0, bytes, 0, 32)
            1
        } finally {
            if (secret) bytes.fill(0)
        }
    } catch (_: Throwable) {
        0
    }

    private val publicKey = Public { id, salt, out ->
        write(out, false) { live.getValue(Pointer.nativeValue(id)).device.publicKey(salt?.getByteArray(0, 16)) }
    }
    private val agree = Agree { id, salt, card, peer, out ->
        write(out, true) {
            live.getValue(Pointer.nativeValue(id)).device.agree(
                salt?.getByteArray(0, 16),
                card.getByteArray(0, 32),
                peer.getByteArray(0, 32)
            )
        }
    }

    fun open(
        device: StaticKeys,
        namespace: String,
        directory: String?,
        meeting: String?,
        config: String?,
        profile: DeploymentProfile,
        required: KeyProtection,
        hooks: NetworkExtensions? = null,
        networkIo: NetworkIo? = null
    ): Pointer = withTable(device) { table ->
        NetworkIos.withOptional(networkIo) { ioTable ->
            if (hooks != null) {
                Adapters.open(hooks, null, false, table, ioTable, namespace, directory, meeting, config, profile, required)
            } else {
                create(namespace, directory, meeting, config, profile, null, required, false, table, null, ioTable)
            }
        }
    }

    fun checkSlots(device: StaticKeys, salts: List<ByteArray>) {
        require(salts.size <= 7)
        val data = ByteArray(salts.size * 16)
        salts.forEachIndexed { index, salt ->
            require(salt.size == 16)
            salt.copyInto(data, index * 16)
        }
        withTable(device) { table ->
            checked(api.leynet_key_store_check(table, data.takeIf { it.isNotEmpty() }, salts.size.toLong()))
        }
    }

    private fun <T> withTable(device: StaticKeys, operation: (Pointer) -> T): T {
        val id = next.getAndIncrement()
        require(id > 0 && Native.POINTER_SIZE == 8)
        val tableSize = 7L * Native.POINTER_SIZE
        return Memory(tableSize).use { table ->
            table.clear()
            table.setLong(0, tableSize)
            table.setPointer(1L * Native.POINTER_SIZE, Pointer(id))
            table.setByte(6L * Native.POINTER_SIZE, device.isHardware.byte())
            listOf<Callback>(retain, release, publicKey, agree).forEachIndexed { i, cb ->
                table.setPointer((i + 2L) * Native.POINTER_SIZE, CallbackReference.getFunctionPointer(cb))
            }
            live[id] = Entry(device)
            try {
                operation(table)
            } finally {
                releaseId(id)
            }
        }
    }
}

internal object Adapters {
    private class Context(
        val hooks: NetworkExtensions,
        val refs: AtomicInteger = AtomicInteger(1),
        val lock: Any = Any(),
        var pendingProfile: ByteArray? = null,
        var pendingDirectory: ByteArray? = null
    )
    private val next = AtomicLong(1)
    private val live = ConcurrentHashMap<Long, Context>()
    private fun interface Lifetime : Callback { fun invoke(id: Pointer) }
    private fun interface Load : Callback { fun invoke(id: Pointer, buffer: Pointer?, length: Long): Long }
    private fun interface Commit : Callback { fun invoke(id: Pointer, buffer: Pointer?, length: Long): Byte }
    private fun interface Allow : Callback { fun invoke(id: Pointer, peer: Pointer, name: Pointer, kind: Byte): Byte }
    private val retain = Lifetime { id ->
        live[Pointer.nativeValue(id)]?.refs?.incrementAndGet()
    }
    private val release = Lifetime { id ->
        releaseId(Pointer.nativeValue(id))
    }

    private fun releaseId(id: Long) {
        val ctx = live[id] ?: return
        if (ctx.refs.decrementAndGet() <= 0) {
            live.remove(id, ctx)
        }
    }

    private fun reader(directory: Boolean, read: (ProfileStore) -> ByteArray?) = Load { id, buffer, length ->
        try {
            val ctx = live.getValue(Pointer.nativeValue(id))
            synchronized(ctx.lock) {
                if (buffer == null) {
                    val data = ctx.hooks.storage?.let(read)
                    if (data == null || data.isEmpty()) {
                        if (directory) ctx.pendingDirectory = null else ctx.pendingProfile = null
                        return@Load 0L
                    }
                    if (directory) ctx.pendingDirectory = data else ctx.pendingProfile = data
                    data.size.toLong()
                } else {
                    val data = if (directory) {
                        val value = ctx.pendingDirectory
                        ctx.pendingDirectory = null
                        value
                    } else {
                        val value = ctx.pendingProfile
                        ctx.pendingProfile = null
                        value
                    }
                    val nonNull = checkNotNull(data)
                    require(nonNull.size.toLong() == length)
                    buffer.write(0, nonNull, 0, nonNull.size)
                    length
                }
            }
        } catch (_: Throwable) {
            -1L
        }
    }

    private fun writer(write: (ProfileStore, ByteArray) -> Unit) = Commit { id, buffer, length ->
        try {
            val storage = checkNotNull(live.getValue(Pointer.nativeValue(id)).hooks.storage)
            val bytes = if (length == 0L) {
                byteArrayOf()
            } else {
                checkNotNull(buffer).getByteArray(0, Math.toIntExact(length))
            }
            write(storage, bytes)
            1
        } catch (_: Throwable) {
            0
        }
    }

    private val load = reader(false, ProfileStore::load)
    private val commit = writer(ProfileStore::commit)
    private val loadDirectory = reader(true, ProfileStore::loadDirectory)
    private val commitDirectory = writer(ProfileStore::commitDirectory)
    private val allow = Allow { id, peer, name, kind ->
        try {
            val action = checkNotNull(live.getValue(Pointer.nativeValue(id)).hooks.allow)
            val channelKind = ChannelKind.entries.getOrNull(kind.toInt() and 0xFF) ?: return@Allow 0
            action(peer.getString(0, "UTF-8"), name.getString(0, "UTF-8"), channelKind).byte()
        } catch (_: Throwable) {
            0
        }
    }

    fun open(
        hooks: NetworkExtensions,
        key: ByteArray?,
        wrapped: Boolean,
        keys: Pointer?,
        networkIo: Pointer?,
        namespace: String,
        directory: String?,
        meeting: String?,
        config: String?,
        profile: DeploymentProfile,
        required: KeyProtection
    ): Pointer {
        val id = next.getAndIncrement()
        require(id > 0 && Native.POINTER_SIZE == 8)
        val tableSize = 9L * Native.POINTER_SIZE
        return Memory(tableSize).use { table ->
            table.clear()
            table.setLong(0, tableSize)
            table.setPointer(1L * Native.POINTER_SIZE, Pointer(id))
            val callbacks = listOf<Callback?>(
                retain,
                release,
                load.takeIf { hooks.storage != null },
                commit.takeIf { hooks.storage != null },
                allow.takeIf { hooks.allow != null },
                loadDirectory.takeIf { hooks.storage != null },
                commitDirectory.takeIf { hooks.storage != null }
            )
            callbacks.forEachIndexed { i, cb ->
                if (cb != null) table.setPointer((i + 2L) * Native.POINTER_SIZE, CallbackReference.getFunctionPointer(cb))
            }
            live[id] = Context(hooks)
            try {
                create(namespace, directory, meeting, config, profile, key, required, wrapped, keys, table, networkIo)
            } finally {
                releaseId(id)
            }
        }
    }
}

internal object NetworkIos {
    private class Entry(val provider: NetworkIo, val refs: AtomicInteger = AtomicInteger(1))
    private val next = AtomicLong(1)
    private val live = ConcurrentHashMap<Long, Entry>()
    private fun interface Lifetime : Callback { fun invoke(id: Pointer) }
    private fun interface Valid : Callback { fun invoke(id: Pointer): Byte }
    private fun interface Resolve : Callback {
        fun invoke(id: Pointer, host: Pointer, port: Short, out: Pointer, capacity: Long): Long
    }
    private fun interface BindUdp : Callback { fun invoke(id: Pointer, addr: Pointer): Long }
    private fun interface ConnectTcp : Callback { fun invoke(id: Pointer, addr: Pointer, timeoutMs: Int): Long }
    private fun interface LocalIp : Callback { fun invoke(id: Pointer, out: Pointer, capacity: Long): Long }

    private val retain = Lifetime { id ->
        live[Pointer.nativeValue(id)]?.refs?.incrementAndGet()
    }
    private val release = Lifetime { id ->
        releaseId(Pointer.nativeValue(id))
    }

    private fun releaseId(id: Long) {
        val entry = live[id] ?: return
        if (entry.refs.decrementAndGet() <= 0) {
            live.remove(id, entry)
        }
    }

    private val valid = Valid { id ->
        try {
            live.getValue(Pointer.nativeValue(id)).provider.isValid().byte()
        } catch (_: Throwable) {
            0
        }
    }
    private fun writeUtf8(text: String?, out: Pointer, capacity: Long): Long {
        if (text.isNullOrEmpty()) return 0L
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (bytes.size.toLong() > capacity) return -1L
        out.write(0, bytes, 0, bytes.size)
        return bytes.size.toLong()
    }
    private val resolve = Resolve { id, host, port, out, capacity ->
        try {
            val addrs = live.getValue(Pointer.nativeValue(id)).provider
                .resolve(host.getString(0, "UTF-8"), port.toInt() and 0xFFFF)
            writeUtf8(addrs.joinToString("\n"), out, capacity)
        } catch (_: Throwable) {
            -1L
        }
    }
    private val bindUdp = BindUdp { id, addr ->
        try {
            live.getValue(Pointer.nativeValue(id)).provider.bindUdp(addr.getString(0, "UTF-8"))
        } catch (_: Throwable) {
            -1L
        }
    }
    private val connectTcp = ConnectTcp { id, addr, timeout ->
        try {
            live.getValue(Pointer.nativeValue(id)).provider.connectTcp(addr.getString(0, "UTF-8"), timeout)
        } catch (_: Throwable) {
            -1L
        }
    }
    private val localIpv4 = LocalIp { id, out, capacity ->
        try {
            writeUtf8(live.getValue(Pointer.nativeValue(id)).provider.localIpv4(), out, capacity)
        } catch (_: Throwable) {
            0L
        }
    }
    private val localIpv6 = LocalIp { id, out, capacity ->
        try {
            writeUtf8(live.getValue(Pointer.nativeValue(id)).provider.localIpv6(), out, capacity)
        } catch (_: Throwable) {
            0L
        }
    }

    fun <T> withOptional(provider: NetworkIo?, operation: (Pointer?) -> T): T =
        if (provider == null) operation(null) else withTable(provider, operation)

    fun <T> withTable(provider: NetworkIo, operation: (Pointer) -> T): T {
        val id = next.getAndIncrement()
        require(id > 0 && Native.POINTER_SIZE == 8)
        val tableSize = 10L * Native.POINTER_SIZE
        return Memory(tableSize).use { table ->
            table.clear()
            table.setLong(0, tableSize)
            table.setPointer(1L * Native.POINTER_SIZE, Pointer(id))
            listOf<Callback>(retain, release, valid, resolve, bindUdp, connectTcp, localIpv4, localIpv6)
                .forEachIndexed { i, cb ->
                    table.setPointer((i + 2L) * Native.POINTER_SIZE, CallbackReference.getFunctionPointer(cb))
                }
            live[id] = Entry(provider)
            try {
                operation(table)
            } finally {
                releaseId(id)
            }
        }
    }
}

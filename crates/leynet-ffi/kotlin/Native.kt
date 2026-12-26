// JVM/Android JNA bridge and coroutine helpers for the LeyNet C ABI.
package dev.bareword.leynet

import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.Structure
import com.sun.jna.ptr.ByteByReference
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.LongByReference
import com.sun.jna.ptr.PointerByReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * LeyNet takes UTF-8. JNA encodes the strings of a structure as the computer does,
 * unless the library was loaded before the first one was made.
 */
internal abstract class TextStructure : Structure() {
    init {
        setStringEncoding("UTF-8")
    }
}

internal interface Api : Library {
    @Structure.FieldOrder(
        "structSize", "secret32", "keys", "namespace", "directory", "meeting", "config",
        "extensions", "networkIo", "profile", "wrapped", "required"
    )
    class Options : TextStructure() {
        @JvmField var structSize = 0L
        @JvmField var secret32: Pointer? = null
        @JvmField var keys: Pointer? = null
        @JvmField var namespace: String? = null
        @JvmField var directory: String? = null
        @JvmField var meeting: String? = null
        @JvmField var config: String? = null
        @JvmField var extensions: Pointer? = null
        @JvmField var networkIo: Pointer? = null
        @JvmField var profile: Byte = 0
        @JvmField var wrapped: Byte = 0
        @JvmField var required: Byte = 0
    }

    @Structure.FieldOrder(
        "structSize", "peer", "name", "stream", "ttl", "timeout", "mode", "priority",
        "service", "passive"
    )
    class ChannelOptions : TextStructure() {
        @JvmField var structSize = 0L
        @JvmField var peer: String? = null
        @JvmField var name: String? = null
        @JvmField var stream = 0
        @JvmField var ttl = 0
        @JvmField var timeout = 0
        @JvmField var mode: Byte = 0
        @JvmField var priority: Byte = 0
        @JvmField var service: Byte = 0
        @JvmField var passive: Byte = 0
    }

    @Structure.FieldOrder("structSize", "peer", "name", "path", "key", "limit", "receive", "attempts", "reconcile")
    class TransferOptions : TextStructure() {
        @JvmField var structSize = 0L
        @JvmField var peer: String? = null
        @JvmField var name: String? = null
        @JvmField var path: String? = null
        @JvmField var key: String? = null
        @JvmField var limit = 0L
        @JvmField var receive: Byte = 0
        @JvmField var attempts: Byte = 0
        @JvmField var reconcile: Byte = 0
    }

    fun leynet_version(): Pointer
    fun leynet_contact_validate(card: String): Int
    fun leynet_last_error(): Pointer
    fun leynet_status_name(status: Int): Pointer
    fun leynet_network_create(options: Options, out: PointerByReference): Int
    fun leynet_network_owner(n: Pointer, out: PointerByReference): Int
    fun leynet_network_migrate(n: Pointer, io: Pointer): Int
    fun leynet_network_shutdown(n: Pointer): Int
    fun leynet_network_inject(n: Pointer, layer: Byte, data: ByteArray, size: Long): Int
    fun leynet_network_read(n: Pointer, layer: ByteByReference, data: PointerByReference, size: LongByReference): Int
    fun leynet_approval_confirm(a: Pointer, threshold: Byte, previous: String?, id: PointerByReference): Int
    fun leynet_messages_open(n: Pointer, options: ChannelOptions, out: PointerByReference): Int
    fun leynet_messages_send(c: Pointer, stream: Int, data: ByteArray, size: Long, timeout: Int): Int
    fun leynet_messages_queue(c: Pointer, stream: Int, data: ByteArray, size: Long): Int
    fun leynet_messages_flush(c: Pointer, timeout: Int): Int
    fun leynet_transfer_run(t: Pointer?, n: Pointer, options: TransferOptions, receipt: Pointer): Int
    fun leynet_listener_open(n: Pointer, name: String, peers: String?, out: PointerByReference): Int
    fun leynet_listener_accept(l: Pointer, wait: Byte, ms: Int, out: PointerByReference): Int
    fun leynet_listener_free(l: Pointer)
    fun leynet_messages_peer(c: Pointer, out: PointerByReference): Int
    fun leynet_key_store_check(keys: Pointer, salts: ByteArray?, count: Long): Int
    fun leynet_recovery_abandon(n: Pointer, key: String): Int
    fun leynet_network_health(n: Pointer, out: PointerByReference): Int
    fun leynet_network_connectivity(n: Pointer, peer: String, kind: Byte, out: PointerByReference): Int
    fun leynet_network_peer_limits(n: Pointer, peer: String, kinds: Byte, rate: Int): Int
    fun leynet_recovery_watch(n: Pointer, out: PointerByReference): Int
    fun leynet_recovery_wait(w: Pointer, timeout: Int): Int
    fun leynet_recovery_cancel(w: Pointer)
    fun leynet_recovery_watch_free(w: Pointer)
    fun leynet_network_resume_safe(n: Pointer, timeout: Int, out: PointerByReference): Int
    fun leynet_network_discovery_generation(n: Pointer, out: LongByReference): Int
    fun leynet_network_validate_discovery(n: Pointer, generation: Long, devices: String): Int
    fun leynet_network_path_preferences(
        n: Pointer, allowed: Byte, metered: Byte, lowPower: Byte,
        history: Int, primary: Int, carrier: Int, direct: Int
    ): Int
    fun leynet_events_open(n: Pointer, out: PointerByReference): Int
    fun leynet_events_next(s: Pointer, timeout: Int, out: PointerByReference): Int
    fun leynet_events_free(s: Pointer)
    fun leynet_network_inventory(n: Pointer, out: PointerByReference): Int
    fun leynet_network_resources(n: Pointer, out: PointerByReference): Int
    fun leynet_recovery_archive(n: Pointer, key: String): Int
    fun leynet_network_archive_limit(n: Pointer, limit: Int): Int
    fun leynet_network_conditions(
        n: Pointer, generation: Long, metered: Byte, flags: Byte, bg: Byte, normal: Byte,
        interactive: Byte, kinds: Byte
    ): Int
    fun leynet_topic_advance(t: Pointer, peers: String, depth: Int, epoch: LongByReference): Int
    fun leynet_subscriber_reconcile(s: Pointer, key: String, epoch: Long, position: LongByReference): Int
    fun leynet_network_pressure(n: Pointer, out: PointerByReference): Int
    fun leynet_network_contact_card(n: Pointer, out: PointerByReference): Int
    fun leynet_network_account_peer(n: Pointer, account: String, out: PointerByReference): Int
    fun leynet_network_retire_owner(n: Pointer, successor: String): Int
    fun leynet_network_assume_ownership(n: Pointer, directory: String): Int
    fun leynet_network_follow_owner(n: Pointer, previous: String, card: String): Int
    fun leynet_topic_evict(t: Pointer, reader: String): Int
    fun leynet_network_unresolved(n: Pointer, out: PointerByReference): Int
    fun leynet_network_bind_device(n: Pointer, account: String, peer: String, delegate: Byte): Int
    fun leynet_network_vote(n: Pointer, owner: String, card: String, access: Byte, previous: String?, timeout: Int): Int
    fun leynet_topic_start(n: Pointer, peers: String, name: String, epoch: Long, directory: String, out: PointerByReference): Int
    fun leynet_topic_lag(t: Pointer, out: PointerByReference): Int
    fun leynet_recovery_retire(n: Pointer, key: String): Int
    fun leynet_recovery_stage(n: Pointer, key: String, peers: String, name: String, data: ByteArray, size: Long): Int
    fun leynet_recovery_deliver(n: Pointer, key: String, group: Pointer?, receipt: PointerByReference): Int
    fun leynet_recovery_reconcile(n: Pointer, key: String, peer: String, received: Byte): Int
    fun leynet_topic_free(t: Pointer)
    fun leynet_subscriber_open(n: Pointer, owner: String, name: String, epoch: Long, out: PointerByReference): Int
    fun leynet_subscriber_publish(s: Pointer, key: String, bytes: ByteArray, length: Long, position: LongByReference): Int
    fun leynet_subscriber_next(
        s: Pointer, position: LongByReference, author: PointerByReference,
        sequence: LongByReference, bytes: PointerByReference, length: LongByReference
    ): Int
    fun leynet_subscriber_acknowledge(s: Pointer, position: Long): Int
    fun leynet_subscriber_free(s: Pointer)
    fun leynet_transport_open(n: Pointer, count: Byte, out: PointerByReference): Int
    fun leynet_transport_path(t: Pointer, index: Byte, mtu: Short, rtt: Int, loss: Short, metered: Byte): Int
    fun leynet_transport_ingest(t: Pointer, index: Byte, bytes: ByteArray, length: Long): Int
    fun leynet_transport_egress(
        t: Pointer, index: Byte, peer: PointerByReference, bytes: PointerByReference, length: LongByReference
    ): Int
    fun leynet_transport_free(t: Pointer)
    fun leynet_network_rate_limit(n: Pointer, limit: Int): Int
    fun leynet_network_review(n: Pointer, card: PointerByReference, access: ByteByReference, out: PointerByReference): Int
    fun leynet_network_set_on_demand(n: Pointer, enabled: Byte): Int
    fun leynet_network_revoke(n: Pointer, peer: String): Int
    fun leynet_network_allow_reenrollment(n: Pointer, peer: String): Int
    fun leynet_network_revoked(n: Pointer, out: PointerByReference): Int
    fun leynet_network_diagnostics(n: Pointer, out: PointerByReference): Int
    fun leynet_group_open(n: Pointer, peers: String, name: String, out: PointerByReference): Int
    fun leynet_group_send(g: Pointer, data: ByteArray, size: Long, receipt: PointerByReference): Int
    fun leynet_group_cancel(g: Pointer): Int
    fun leynet_group_free(g: Pointer)
    fun leynet_approval_free(a: Pointer)
    fun leynet_network_pending(n: Pointer, out: PointerByReference): Int
    fun leynet_network_reconcile(n: Pointer, peer: String, timeout: Int): Int
    fun leynet_call_cancel(c: Pointer): Int
    fun leynet_network_invite(n: Pointer, access: Byte, out: PointerByReference): Int
    fun leynet_network_accept(n: Pointer, out: PointerByReference): Int
    fun leynet_network_cancel_invite(n: Pointer): Int
    fun leynet_network_pair(n: Pointer, code: String, out: PointerByReference): Int
    fun leynet_network_forget(n: Pointer, peer: String): Int
    fun leynet_network_set_member(n: Pointer, peer: String, name: String, access: Byte): Int
    fun leynet_network_snapshot(n: Pointer, out: PointerByReference): Int
    fun leynet_network_lifecycle(n: Pointer, op: Byte): Int
    fun leynet_network_announce(n: Pointer, name: String, destination: String): Int
    fun leynet_network_discover(n: Pointer, bind: String, timeout: Int, out: PointerByReference): Int
    fun leynet_network_pair_verified(n: Pointer, code: String, deviceJson: String, out: PointerByReference): Int
    fun leynet_serve(n: Pointer, name: String, peers: String?, out: PointerByReference): Int
    fun leynet_call_peer(c: Pointer, out: PointerByReference): Int
    fun leynet_service_open(n: Pointer, peer: String, name: String, listen: Byte, timeout: Int, out: PointerByReference): Int
    fun leynet_service_call(s: Pointer, bytes: ByteArray, size: Long, timeout: Int, out: PointerByReference): Int
    fun leynet_network_devices(n: Pointer, account: String, out: PointerByReference): Int
    fun leynet_network_interests(n: Pointer, pairs: String): Int
    fun leynet_service_submit(s: Pointer, key: String, bytes: ByteArray, size: Long, timeout: Int, out: PointerByReference): Int
    fun leynet_service_commit(s: Pointer, sequence: Long, bytes: ByteArray, size: Long, timeout: Int, out: PointerByReference): Int
    fun leynet_service_accept(s: Pointer, timeout: Int, out: PointerByReference): Int
    fun leynet_call_next(c: Pointer, data: PointerByReference, size: LongByReference): Int
    fun leynet_call_begin(
        c: Pointer, directory: String, state: PointerByReference, stateSize: LongByReference,
        command: PointerByReference, commandSize: LongByReference
    ): Int
    fun leynet_call_commit(c: Pointer, state: ByteArray, size: Long): Int
    fun leynet_call_reply(c: Pointer, bytes: ByteArray?, size: Long, finish: Byte): Int
    fun leynet_call_free(c: Pointer)
    fun leynet_service_free(s: Pointer)
    fun leynet_network_free(n: Pointer)
    fun leynet_code_format(code: String, format: Byte, out: PointerByReference): Int
    fun leynet_code_free(s: Pointer)
    fun leynet_string_free(s: Pointer)
    fun leynet_bytes_free(p: Pointer, size: Long)
    fun leynet_messages_receive(
        n: Pointer, timeout: Int, stream: IntByReference, data: PointerByReference, size: LongByReference
    ): Int
    fun leynet_messages_stats(n: Pointer, out: PointerByReference): Int
    fun leynet_messages_cancel(c: Pointer): Int
    fun leynet_messages_free(n: Pointer)
    fun leynet_transfer_create(): Pointer
    fun leynet_transfer_command(t: Pointer, op: Byte): Int
    fun leynet_transfer_progress(t: Pointer, out: PointerByReference): Int
    fun leynet_transfer_free(t: Pointer)

    fun leynet_host_create(secret32: Pointer, config: String?, profiles: String?, out: PointerByReference): Int
    fun leynet_host_free(h: Pointer)
    fun leynet_host_snapshot_json(h: Pointer, out: PointerByReference): Int
    fun leynet_host_profiles_json(h: Pointer, out: PointerByReference): Int
    fun leynet_host_start(h: Pointer, options: String?): Int
    fun leynet_host_stop(h: Pointer): Int
    fun leynet_host_trust_contact(h: Pointer, contact: String, outProfiles: PointerByReference): Int
    fun leynet_host_forget_peer(h: Pointer, peerId: String, outProfiles: PointerByReference): Int
    fun leynet_host_nearby(h: Pointer, peerId: String, endpoint: String?): Int
    fun leynet_host_inject(h: Pointer, layer: Byte, data: ByteArray, size: Long): Int
    fun leynet_host_read_packet(h: Pointer, layer: ByteByReference, data: PointerByReference, size: LongByReference): Int
    fun leynet_host_grant_scope(h: Pointer, peerId: String, scope: Byte): Int
    fun leynet_host_revoke_scope(h: Pointer, peerId: String, scope: Byte): Int
    fun leynet_host_open_channel(h: Pointer, peerId: String, scope: Byte, out: PointerByReference): Int
    fun leynet_channel_path_revision(ch: Pointer): Long
    fun leynet_channel_send(ch: Pointer, frame: ByteArray, size: Long): Int
    fun leynet_channel_recv(
        ch: Pointer,
        timeoutMs: Int,
        isReset: ByteByReference,
        pathRevision: LongByReference,
        data: PointerByReference,
        size: LongByReference
    ): Int
    fun leynet_channel_free(ch: Pointer)
}

internal val api by lazy {
    require(Native.SIZE_T_SIZE == 8) { "LeyNet JVM requires a 64-bit ABI" }
    Native.load("leynet_ffi", Api::class.java, mapOf(Library.OPTION_STRING_ENCODING to "UTF-8"))
}

enum class Status {
    OK, INVALID_ARGUMENT, CONFIGURATION, AUTHENTICATION, UNAVAILABLE, STATE,
    DENIED, CAPACITY, NO_ROUTE, PACKET, TIMEOUT, EMPTY, IO, INTERNAL,
    DELIVERY_UNCERTAIN, EXPIRED, CANCELLED, SUPERSEDED
}

class LeyNetException(val status: Status, val detail: String = "") :
    Exception(if (detail.isEmpty()) status.name else "${status.name}: $detail")

internal fun checked(code: Int) {
    if (code != 0) {
        val detail = api.leynet_last_error().getString(0, "UTF-8")
        throw LeyNetException(Status.entries.getOrNull(code) ?: Status.INTERNAL, detail)
    }
}

internal fun String.valid(): String = apply { require('\u0000' !in this) }
internal fun Int.duration(): Int = apply { require(this >= 0) }
internal fun Boolean.byte(): Byte = if (this) 1 else 0

internal fun pointer(call: (PointerByReference) -> Int): Pointer {
    val out = PointerByReference()
    checked(call(out))
    return checkNotNull(out.value)
}

internal fun string(secret: Boolean = false, call: (PointerByReference) -> Int): String {
    val p = pointer(call)
    return try {
        p.getString(0, "UTF-8")
    } finally {
        if (secret) api.leynet_code_free(p) else api.leynet_string_free(p)
    }
}

internal fun packet(call: (PointerByReference, PointerByReference, LongByReference) -> Int): Pair<String, ByteArray>? {
    val peer = PointerByReference()
    val data = PointerByReference()
    val len = LongByReference()
    val status = call(peer, data, len)
    if (status == Status.EMPTY.ordinal) return null
    checked(status)
    return try {
        peer.value.getString(0, "UTF-8") to (data.value?.getByteArray(0, Math.toIntExact(len.value)) ?: byteArrayOf())
    } finally {
        api.leynet_string_free(peer.value)
        data.value?.let { api.leynet_bytes_free(it, len.value) }
    }
}

internal fun create(
    namespace: String,
    directory: String?,
    meeting: String?,
    config: String?,
    profile: DeploymentProfile,
    key: ByteArray?,
    required: KeyProtection,
    wrapped: Boolean = false,
    keys: Pointer? = null,
    extensions: Pointer? = null,
    networkIo: Pointer? = null
): Pointer {
    require(key == null || key.size == 32)
    val secret = key?.let { Memory(32).apply { write(0, it, 0, 32) } }
    try {
        val options = Api.Options()
        options.structSize = options.size().toLong()
        options.secret32 = secret
        options.wrapped = wrapped.byte()
        options.required = required.ordinal.toByte()
        options.keys = keys
        options.namespace = namespace.valid()
        options.directory = directory?.valid()
        options.meeting = meeting?.valid()
        options.config = config?.valid()
        options.extensions = extensions
        options.networkIo = networkIo
        options.profile = profile.ordinal.toByte()
        return pointer { api.leynet_network_create(options, it) }
    } finally {
        secret?.clear()
    }
}

// Calls may overlap. The native object must outlive all of them, so closing
// first interrupts the ones that could take long and then waits.
internal class Handle(
    private var raw: Pointer?,
    private val free: (Pointer) -> Unit,
    private val interrupt: ((Pointer) -> Unit)? = null
) {
    private val lock = ReentrantLock()
    private val idle = lock.newCondition()
    private var calls = 0
    private var closing = false

    fun <T> access(block: (Pointer) -> T): T {
        val pointer = lock.withLock {
            check(!closing) { "This handle is closed." }
            calls++
            checkNotNull(raw)
        }
        return use(pointer, block)
    }

    // For stopping another call. Works while close() waits for that call, and
    // does nothing once it is over.
    fun signal(block: (Pointer) -> Unit) {
        val pointer = lock.withLock { raw?.also { calls++ } } ?: return
        use(pointer, block)
    }

    fun close() {
        val busy = lock.withLock {
            val first = !closing
            closing = true
            first && calls > 0
        }
        if (busy) interrupt?.let(::signal)
        val last = lock.withLock {
            while (calls > 0) idle.awaitUninterruptibly()
            raw.also { raw = null }
        }
        last?.let(free)
    }

    private fun <T> use(pointer: Pointer, block: (Pointer) -> T): T = try {
        block(pointer)
    } finally {
        lock.withLock { if (--calls == 0) idle.signalAll() }
    }
}

/**
 * Calls into LeyNet block a thread. Dispatchers.IO has 64 for the whole
 * application, which is enough for calls that answer in a moment.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal object Workers {
    /**
     * For calls that wait for another device, some of them without a limit. Up
     * to 1,024 run at the same time. Any more begin when others end.
     */
    val waiting: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1024)

    /** For shutting down, which ends those. It gets through however many wait. */
    val ending: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(8)
}

// Check cancellation at admission. Once a durable operation starts, return
// its definitive native result even if the surrounding scope was cancelled.
internal suspend fun <T> durableIO(on: CoroutineDispatcher = Dispatchers.IO, operation: () -> T): T {
    currentCoroutineContext().ensureActive()
    return withContext(NonCancellable) { withContext(on) { operation() } }
}

// If dispatch back to a cancelled caller loses the result, close the
// acquired native resource after the worker exits and before propagating cancellation.
internal suspend fun <T : AutoCloseable> openIO(on: CoroutineDispatcher = Workers.waiting, operation: () -> T): T {
    var acquired: T? = null
    return try {
        withContext(on) {
            currentCoroutineContext().ensureActive()
            operation().also { acquired = it }
        }.also { currentCoroutineContext().ensureActive(); acquired = null }
    } finally {
        acquired?.close()
    }
}

// Wait for the native worker to exit before allowing the caller to free its handle.
internal suspend fun <T> cancellableIO(cancel: () -> Unit, operation: () -> T): T = coroutineScope {
    val worker = async(Workers.waiting) { operation() }
    try {
        worker.await()
    } catch (e: CancellationException) {
        cancel()
        throw e
    }
}

// Preserve the first successful dequeue. Between idle polls respect
// cancellation and one monotonic deadline across dispatcher hops.
internal suspend fun <T> pollRead(timeoutMs: Int, read: (Int) -> T): T {
    val start = System.nanoTime()
    val budget = timeoutMs.duration() * 1_000_000L
    while (true) {
        currentCoroutineContext().ensureActive()
        val remaining = (budget - (System.nanoTime() - start)).coerceAtLeast(0)
        val slice = minOf(100, ((remaining + 999999) / 1000000).toInt())
        try {
            return durableIO(Workers.waiting) { read(slice) }
        } catch (failure: LeyNetException) {
            if (failure.status != Status.TIMEOUT) throw failure
            currentCoroutineContext().ensureActive()
            if (System.nanoTime() - start >= budget) throw failure
        }
    }
}

internal fun JSONObject.unsigned(name: String) = get(name).toString().toULong()
internal fun JSONObject.maybeUnsigned(name: String) = if (isNull(name)) null else unsigned(name)
internal fun JSONObject.optional(name: String) = if (isNull(name)) null else getString(name)
internal fun JSONObject.kind() = OperationKind.valueOf(getString("operation").uppercase())
internal fun JSONObject.retry() = RetryStrategy.valueOf(getString("retry").uppercase())
internal fun <T> JSONArray.records(parse: (JSONObject) -> T) = List(length()) { parse(getJSONObject(it)) }

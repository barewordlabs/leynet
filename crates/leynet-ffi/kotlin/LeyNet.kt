// JVM bindings for the same C ABI as Swift. Blocking operations belong on an IO dispatcher.
package labs.bareword.leynet

import org.json.JSONArray
import org.json.JSONObject
import com.sun.jna.Library
import com.sun.jna.Callback
import com.sun.jna.CallbackReference
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.Structure
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.LongByReference
import com.sun.jna.ptr.PointerByReference
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write
import com.sun.jna.ptr.ByteByReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.withContext

private interface Api : Library {
    @Structure.FieldOrder("structSize", "secret32", "keys", "namespace", "directory", "meeting", "config",
                          "extensions", "profile", "wrapped", "required")
    class Options : Structure() {
        @JvmField var structSize = 0L
        @JvmField var secret32: Pointer? = null
        @JvmField var keys: Pointer? = null
        @JvmField var namespace: String? = null
        @JvmField var directory: String? = null
        @JvmField var meeting: String? = null
        @JvmField var config: String? = null
        @JvmField var extensions: Pointer? = null
        @JvmField var profile: Byte = 0
        @JvmField var wrapped: Byte = 0
        @JvmField var required: Byte = 0
    }
    @Structure.FieldOrder("structSize", "peer", "name", "stream", "ttl", "timeout", "mode", "priority",
                          "service", "passive")
    class ChannelOptions : Structure() {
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
    class TransferOptions : Structure() {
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
    fun leynet_network_create(options: Options, out: PointerByReference): Int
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
    fun leynet_network_path_preferences(n: Pointer, allowed: Byte, metered: Byte, lowPower: Byte,
                                history: Int, primary: Int, carrier: Int, direct: Int): Int
    fun leynet_events_open(n: Pointer, out: PointerByReference): Int
    fun leynet_events_next(s: Pointer, timeout: Int, out: PointerByReference): Int
    fun leynet_events_free(s: Pointer)
    fun leynet_network_inventory(n: Pointer, out: PointerByReference): Int
    fun leynet_network_resources(n: Pointer, out: PointerByReference): Int
    fun leynet_recovery_archive(n: Pointer, key: String): Int
    fun leynet_network_archive_limit(n: Pointer, limit: Int): Int
    fun leynet_network_conditions(n: Pointer, generation: Long, metered: Byte, flags: Byte, bg: Byte, normal: Byte,
                          interactive: Byte, kinds: Byte): Int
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
    fun leynet_subscriber_next(s: Pointer, position: LongByReference, author: PointerByReference, sequence: LongByReference, bytes: PointerByReference, length: LongByReference): Int
    fun leynet_subscriber_acknowledge(s: Pointer, position: Long): Int
    fun leynet_subscriber_free(s: Pointer)
    fun leynet_transport_open(n: Pointer, count: Byte, out: PointerByReference): Int
    fun leynet_transport_path(t: Pointer, index: Byte, mtu: Short, rtt: Int, loss: Short, metered: Byte): Int
    fun leynet_transport_ingest(t: Pointer, index: Byte, bytes: ByteArray, length: Long): Int
    fun leynet_transport_egress(t: Pointer, index: Byte, peer: PointerByReference, bytes: PointerByReference, length: LongByReference): Int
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
    fun leynet_call_begin(c: Pointer, directory: String, state: PointerByReference, stateSize: LongByReference,
                          command: PointerByReference, commandSize: LongByReference): Int
    fun leynet_call_commit(c: Pointer, state: ByteArray, size: Long): Int
    fun leynet_call_reply(c: Pointer, bytes: ByteArray?, size: Long, finish: Byte): Int
    fun leynet_call_free(c: Pointer)
    fun leynet_service_free(s: Pointer)
    fun leynet_network_free(n: Pointer)
    fun leynet_code_format(code: String, format: Byte, out: PointerByReference): Int
    fun leynet_code_free(s: Pointer)
    fun leynet_string_free(s: Pointer)
    fun leynet_bytes_free(p: Pointer, size: Long)
    fun leynet_messages_receive(n: Pointer, timeout: Int, stream: IntByReference, data: PointerByReference, size: LongByReference): Int
    fun leynet_messages_stats(n: Pointer, out: PointerByReference): Int
    fun leynet_messages_free(n: Pointer)
    fun leynet_transfer_create(): Pointer
    fun leynet_transfer_command(t: Pointer, op: Byte): Int
    fun leynet_transfer_progress(t: Pointer, out: PointerByReference): Int
    fun leynet_transfer_free(t: Pointer)
}

private val api by lazy {
    require(Native.SIZE_T_SIZE == 8) { "LeyNet JVM requires a 64-bit ABI" }
    Native.load("leynet_ffi", Api::class.java, mapOf(Library.OPTION_STRING_ENCODING to "UTF-8"))
}
enum class Status {
    OK, INVALID_ARGUMENT, CONFIGURATION, AUTHENTICATION, UNAVAILABLE, STATE,
    DENIED, CAPACITY, NO_ROUTE, PACKET, TIMEOUT, EMPTY, IO, INTERNAL,
    DELIVERY_UNCERTAIN, EXPIRED, CANCELLED, SUPERSEDED
}
class LeyNetException(val status: Status) : Exception(status.name)
enum class DeploymentProfile { DESKTOP, CONSTRAINED, MOBILE, SERVER }
class Enrollment(val card: String, val access: Access)
enum class Access { FULL, SERVICES, PACKETS }
enum class Delivery { ORDERED, DATAGRAM, SEQUENCED, LATEST }
enum class Priority { NORMAL, BACKGROUND, INTERACTIVE }
enum class Lifecycle { SUSPEND, RESUME, REBIND }
private fun checked(code: Int) {
    if (code != 0) throw LeyNetException(Status.entries.getOrNull(code) ?: Status.INTERNAL)
}
private fun String.valid(): String = apply { require('\u0000' !in this) }
private fun Int.duration(): Int = apply { require(this >= 0) }
private fun Boolean.byte(): Byte = if (this) 1 else 0
private fun pointer(call: (PointerByReference) -> Int): Pointer {
    val out = PointerByReference()
    checked(call(out))
    return checkNotNull(out.value)
}
private fun string(secret: Boolean = false, call: (PointerByReference) -> Int): String {
    val p = pointer(call)
    return try { p.getString(0, "UTF-8") } finally {
        if (secret) api.leynet_code_free(p) else api.leynet_string_free(p)
    }
}
private fun create(namespace: String, directory: String?, meeting: String?, config: String?, profile: DeploymentProfile,
                   key: ByteArray?, required: KeyProtection, keys: Pointer? = null, extensions: Pointer? = null): Pointer {
    require(key == null || key.size == 32)
    val secret = key?.let { Memory(32).apply { write(0, it, 0, 32) } }
    try {
        val options = Api.Options()
        options.structSize = options.size().toLong()
        options.secret32 = secret
        options.required = required.ordinal.toByte()
        options.keys = keys
        options.namespace = namespace.valid()
        options.directory = directory?.valid()
        options.meeting = meeting?.valid()
        options.config = config?.valid()
        options.extensions = extensions
        options.profile = profile.ordinal.toByte()
        return pointer { api.leynet_network_create(options, it) }
    } finally { secret?.clear() }
}
private class Handle(private var raw: Pointer?, val free: (Pointer) -> Unit) {
    private val lock = ReentrantReadWriteLock()
    fun <T> access(block: (Pointer) -> T): T = lock.read { block(checkNotNull(raw)) }
    fun close() = lock.write { raw?.let(free); raw = null }
}
/** Thread-safe device operations. Null selects the root. Return a fresh
 * raw agreement array, which the binding erases immediately after use. */
interface StaticKeys {
    /** Return true only if you verified that the keys cannot leave the device. */
    val isHardware: Boolean get() = false
    fun publicKey(salt: ByteArray?): ByteArray
    fun agree(salt: ByteArray?, publicKey: ByteArray, peer: ByteArray): ByteArray
}

// C99 bool is one byte. Keep JNA callbacks alive independently of Network:
// a worker may still own its slot when the final application handle closes.
private object Slots {
    private fun interface Lifetime : Callback { fun invoke(id: Pointer) }
    private fun interface Public : Callback { fun invoke(id: Pointer, salt: Pointer?, out: Pointer): Byte }
    private fun interface Agree : Callback {
        fun invoke(id: Pointer, salt: Pointer?, card: Pointer, peer: Pointer, out: Pointer): Byte
    }
    private val next = AtomicLong(1)
    private val live = ConcurrentHashMap<Long, StaticKeys>()
    private val retain = Lifetime { /* inserted before create, held through release */ }
    private val release = Lifetime { live.remove(Pointer.nativeValue(it)) }
    private fun write(out: Pointer, secret: Boolean, operation: () -> ByteArray): Byte = try {
        val bytes = operation()
        try {
            require(bytes.size == 32)
            out.write(0, bytes, 0, 32)
            1
        } finally {
            if (secret) bytes.fill(0)
        }
    } catch (_: Throwable) { 0 }
    private val publicKey = Public { id, salt, out ->
        write(out, false) { live.getValue(Pointer.nativeValue(id)).publicKey(salt?.getByteArray(0, 16)) }
    }
    private val agree = Agree { id, salt, card, peer, out ->
        write(out, true) {
            live.getValue(Pointer.nativeValue(id)).agree(salt?.getByteArray(0, 16),
                card.getByteArray(0, 32), peer.getByteArray(0, 32))
        }
    }
    fun open(device: StaticKeys, namespace: String, directory: String?, meeting: String?, config: String?,
             profile: DeploymentProfile, required: KeyProtection, hooks: NetworkExtensions? = null): Pointer =
        withTable(device) { table ->
            if (hooks != null) Adapters.open(hooks, null, table, namespace, directory, meeting, config, profile, required)
            else create(namespace, directory, meeting, config, profile, null, required, table)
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
        return Memory(6L * Native.POINTER_SIZE).use { table ->
            table.clear()
            table.setPointer(0, Pointer(id))
            table.setByte(5L * Native.POINTER_SIZE, device.isHardware.byte())
            listOf<Callback>(retain, release, publicKey, agree).forEachIndexed { i, cb ->
                table.setPointer((i+1L) * Native.POINTER_SIZE, CallbackReference.getFunctionPointer(cb))
            }
            live[id] = device
            try {
                operation(table)
            } catch (failure: Throwable) {
                live.remove(id)
                throw failure
            }
        }
    }
}

enum class EventKind { ENROLLMENT_PENDING, PAIRED, MEMBER_UPDATED, FORGOTTEN, SUSPENDED, RESUMED, SHUTDOWN, CHANNEL }
enum class ChannelState { OPENING, READY, RECONNECTING, DENIED, UNAVAILABLE, CLOSED, DELIVERY_UNCERTAIN }
enum class ChannelKind { MESSAGES, SERVICE, STREAM, FILE, DATAGRAM, SEQUENCED, LATEST, RPC }
data class NetworkEvent(val event: EventKind, val peer: String?, val route: String?, val state: ChannelState?, val kind: ChannelKind?)
data class ChannelStatistics(val state: ChannelState, val ready: Boolean, val observationId: ULong,
                             val sent: ULong, val received: ULong, val dropped: ULong, val retransmittedFrames: ULong,
                             val fastRetransmittedFrames: ULong, val queueCapacity: Int, val peerWindowBytes: Int,
                             val pacingQueue: Int, val deliveredBytesPerSecond: ULong, val pacingBytesPerSecond: ULong)
data class TransferProgress(val bytes: ULong, val total: ULong, val resumedFrom: ULong, val published: Boolean)
data class OperationReceipt(val sequence: ULong, val commandSha256: List<UByte>, val stateSha256: List<UByte>)
enum class OperationKind { ENROLLMENT, PUBLICATION, TRANSFER, COMMAND, BROADCAST, CHANNEL }
enum class RetryStrategy { RESUME, SAME_REQUEST, VERIFY_RECEIPT, NEVER }
enum class RecipientState { PENDING, ACKNOWLEDGED, UNCERTAIN, REVOKED }
data class GroupReceipt(val recipients: Map<String, RecipientState>)
data class TopicLag(val epoch: ULong, val position: ULong, val lag: Map<String, ULong>)
data class UnresolvedOperation(val key: String, val operation: OperationKind, val retry: RetryStrategy, val action: String,
                               val epoch: ULong? = null, val canAbandon: Boolean = false, val canRetire: Boolean = false)
data class OperationProblem(val operation: OperationKind, val retry: RetryStrategy, val resource: String,
                            val cause: String, val action: String)
data class Observation(val sequence: ULong, val elapsedMs: ULong, val channel: ULong?, val cause: String, val guidance: String)
data class Diagnostics(val channelsInUse: Int, val channelLimit: Int, val suspended: Boolean,
                       val problems: List<OperationProblem>, val observations: List<Observation>)
data class PathPreferences(val allowed: Int = 7, val metered: Int = 0, val lowPower: Boolean = false,
                           val history: Int = 256, val primary: UInt = 0u, val carrier: UInt = 0u, val direct: UInt = 0u)
data class PeerSnapshot(val id: String, val name: String, val state: String, val access: Access, val online: Boolean,
                        val relayed: Boolean, val pathRevision: ULong, val latencyMs: ULong?)
data class NetworkSnapshot(val id: String, val owner: Boolean?, val running: Boolean, val reconnecting: Boolean,
                           val inviting: Boolean, val forwarded: ULong, val dropped: ULong, val peers: List<PeerSnapshot>,
                           val directory: DirectoryStatus)
enum class HealthState { NOT_JOINED, PAUSED, WAITING_FOR_OWNER, WORKING_OFFLINE, READY }
enum class RestartReadiness { NOT_APPLICABLE, UNSUPPORTED, PENDING, SAVED, FAILING }
/** Who can get at a device's key, weakest first. HARDWARE is the key store's own statement. */
enum class KeyProtection { SOFTWARE, WRAPPED, DELEGATED, HARDWARE }
/** Decide by code. Show title and detail to people. */
data class Notice(val code: String, val title: String, val detail: String)
data class OfflineReadiness(val windowSeconds: ULong, val remainingSeconds: ULong?, val restart: RestartReadiness,
                            val savedSecondsAgo: ULong?)
data class Health(val state: HealthState, val summary: String, val devices: Int, val online: Int, val relayed: Int,
                  val offline: OfflineReadiness, val keyProtection: KeyProtection, val notices: List<Notice>)
/** CURRENT comes from the owner. OFFLINE is a saved copy that expires. MISSING
 * means that no other member can connect until the owner returns. */
enum class DirectoryState { CURRENT, OFFLINE, MISSING }
data class DirectoryStatus(val state: DirectoryState, val remainingSeconds: ULong?)
data class PathUsage(val tracked: Int, val limit: Int, val evictions: ULong)
data class ResourcePressure(val activeChannels: Int, val channelLimit: Int, val queuedWrites: Int,
                            val inFlightBytes: Long, val writeLimitPerPeer: Int, val jobs: Int, val jobLimit: Int,
                            val blocked: Int, val writerStreams: Int, val paths: PathUsage,
                            val preferences: PathPreferences = PathPreferences(),
                            val conditions: NetworkConditions = NetworkConditions(), val rateLimit: UInt = 0u,
                            val basePreferences: PathPreferences = preferences)

private fun JSONObject.unsigned(name: String) = get(name).toString().toULong()
private fun JSONObject.optional(name: String) = if (isNull(name)) null else getString(name)
private fun networkEvent(json: String) = JSONObject(json).run {
    NetworkEvent(EventKind.valueOf(getString("event").uppercase()), optional("peer"), optional("route"),
        optional("state")?.let { ChannelState.valueOf(it.uppercase()) },
        optional("kind")?.let { ChannelKind.valueOf(it.uppercase()) })
}
private fun operationReceipt(json: String) = JSONObject(json).run {
    fun digest(field: String): List<UByte> {
        val values = getJSONArray(field)
        require(values.length() == 32)
        return List(32) { values.getInt(it).also { value -> require(value in 0..255) }.toUByte() }
    }
    OperationReceipt(unsigned("sequence"), digest("command_sha256"), digest("state_sha256"))
}
// Check cancellation at admission. Once a durable operation starts, return
// its definitive native result even if the surrounding scope was cancelled.
private suspend fun <T> durableIO(operation: () -> T): T {
    currentCoroutineContext().ensureActive()
    return withContext(NonCancellable) { withContext(Dispatchers.IO) { operation() } }
}
// If dispatch back to a cancelled caller loses the result, close the
// acquired native resource after the worker exits and before propagating cancellation.
private suspend fun <T : AutoCloseable> openIO(operation: () -> T): T {
    var acquired: T? = null
    return try {
        withContext(Dispatchers.IO) {
            currentCoroutineContext().ensureActive()
            operation().also { acquired = it }
        }.also { currentCoroutineContext().ensureActive(); acquired = null }
    } finally { acquired?.close() }
}
private fun JSONObject.kind() = OperationKind.valueOf(getString("operation").uppercase())
private fun JSONObject.retry() = RetryStrategy.valueOf(getString("retry").uppercase())
private fun <T> JSONArray.records(parse: (JSONObject) -> T) = List(length()) { parse(getJSONObject(it)) }
private fun groupReceipt(json: String): GroupReceipt {
    val data = JSONObject(json).getJSONObject("recipients")
    return GroupReceipt(data.keys().asSequence().associateWith { RecipientState.valueOf(data.getString(it).uppercase()) })
}

class Network private constructor(private val handle: Handle) : AutoCloseable {
    /** config is the JSON that leynet.h documents for leynet_host_create. */
    constructor(key: ByteArray, namespace: String, extensions: NetworkExtensions? = null, directory: String? = null,
                meeting: String? = null, config: String? = null, profile: DeploymentProfile = DeploymentProfile.DESKTOP,
                requiring: KeyProtection = KeyProtection.SOFTWARE) :
        this(Handle(if (extensions == null) create(namespace, directory, meeting, config, profile, key, requiring)
                    else Adapters.open(extensions, key, null, namespace, directory, meeting, config, profile, requiring),
            api::leynet_network_free))
    constructor(keyStore: StaticKeys, namespace: String, extensions: NetworkExtensions? = null, directory: String? = null,
                meeting: String? = null, config: String? = null, profile: DeploymentProfile = DeploymentProfile.DESKTOP,
                requiring: KeyProtection = KeyProtection.SOFTWARE) :
        this(Handle(Slots.open(keyStore, namespace, directory, meeting, config, profile, requiring, extensions),
            api::leynet_network_free))

    suspend fun connectivity(peer: String, kind: ChannelKind = ChannelKind.MESSAGES) = withContext(Dispatchers.IO) {
        JSONObject(handle.access { n -> string { api.leynet_network_connectivity(n, peer.valid(), kind.ordinal.toByte(), it) } }).run {
            Connectivity(ConnectionState.valueOf(getString("state").uppercase()), getString("reason"), getString("action"),
                getBoolean("online"), getBoolean("relayed"), maybeUnsigned("latency_ms"), unsigned("path_revision"),
                unsigned("generation"), getInt("available_channels"), getInt("permitted_kinds"), getLong("rate_ceiling").toUInt(),
                getJSONObject("limits").run { PeerLimits(getInt("channel_kinds"), getLong("bytes_per_second").toUInt()) })
        }
    }
    suspend fun setLimits(peer: String, limits: PeerLimits) = durableIO {
        require(limits.channelKinds in 0..255)
        handle.access { checked(api.leynet_network_peer_limits(it, peer.valid(), limits.channelKinds.toByte(), limits.bytesPerSecond.toInt())) }
    }
    suspend fun resumeSafe(timeoutMs: Int = 5000) = durableIO {
        JSONArray(handle.access { n -> string { api.leynet_network_resume_safe(n, timeoutMs.duration(), it) } }).records {
            RecoveryResult(it.getString("key"), it.kind(), RecoveryOutcome.valueOf(it.getString("outcome").uppercase()), it.getString("action"))
        }
    }
    suspend fun discover(scan: suspend () -> List<NearbyDevice>): List<NearbyDevice> {
        currentCoroutineContext().ensureActive()
        val epoch = LongByReference()
        handle.access { checked(api.leynet_network_discovery_generation(it, epoch)) }
        val devices = scan().toList()
        currentCoroutineContext().ensureActive()
        require(devices.size <= 1024)
        val json = JSONArray(devices.map { it.json() }).toString()
        handle.access { checked(api.leynet_network_validate_discovery(it, epoch.value, json)) }
        return devices
    }
    suspend fun pairVerified(code: String, device: NearbyDevice) = durableIO { pairVerified(code, device.json().toString()) }
    suspend fun exportTelemetry(after: ULong, sink: (Observation) -> Unit): ULong {
        val report = withContext(Dispatchers.IO) { diagnosticReport() }
        var cursor = after
        for (item in report.observations) if (item.sequence > after) {
            currentCoroutineContext().ensureActive()
            sink(item)
            cursor = item.sequence
        }
        return cursor
    }
    fun invite(access: Access = Access.SERVICES) = handle.access { n ->
        string(true) { api.leynet_network_invite(n, access.ordinal.toByte(), it) }
    }
    fun pendingEnrollments() = handle.access { n -> string { api.leynet_network_pending(n, it) } }
    suspend fun reconcile(peer: String, timeoutMs: Int = 15000) = withContext(Dispatchers.IO) {
        handle.access { checked(api.leynet_network_reconcile(it, peer.valid(), timeoutMs.duration())) }
    }
    suspend fun acceptAsync(decide: suspend (Enrollment) -> Boolean): String = approve(null, decide)
    suspend fun replaceAsync(previous: String, decide: suspend (Enrollment) -> Boolean): String = approve(previous.valid(), decide)
    suspend fun delegated(threshold: Int, previous: String? = null): String {
        require(threshold in 1..16)
        return approve(previous?.valid(), { true }, threshold)
    }
    fun vote(owner: String, verifiedCard: String, access: Access, previous: String? = null, timeoutMs: Int = 30000) = handle.access {
        checked(api.leynet_network_vote(it, owner.valid(), verifiedCard.valid(), access.ordinal.toByte(), previous?.valid(), timeoutMs.duration()))
    }
    private suspend fun approve(previous: String?, decide: suspend (Enrollment) -> Boolean, threshold: Int = 0): String {
        val mode = ByteByReference()
        val approval = PointerByReference()
        try {
            val card = cancellableIO(::cancelInvite) {
                handle.access { n -> string { api.leynet_network_review(n, it, mode, approval) } }
            }
            if (!decide(Enrollment(card, Access.entries[mode.value.toInt()]))) throw LeyNetException(Status.DENIED)
            return durableIO { string {
                api.leynet_approval_confirm(approval.value, threshold.toByte(), previous, it)
            } }
        } finally { approval.value?.let(api::leynet_approval_free) }
    }
    suspend fun pairAsync(code: String) = durableIO { pair(code) }
    suspend fun pairPeer(code: String) = peer(pairAsync(code))
    fun peer(id: String) = Peer(this, id)
    /** Allow the given devices, or every present and future member if null. */
    suspend fun serve(name: String, allow: List<String>? = null): Service = openIO {
        require(allow == null || allow.isNotEmpty() && allow.all { it.length == 16 && ',' !in it })
        handle.access { n -> Service(pointer {
            api.leynet_serve(n, name.valid(), allow?.joinToString(",")?.valid(), it)
        }) }
    }
    suspend fun listen(name: String, allow: List<String>? = null): Listener = openIO {
        require(allow == null || allow.isNotEmpty() && allow.all { it.length == 16 && ',' !in it })
        handle.access { n -> Listener(pointer {
            api.leynet_listener_open(n, name.valid(), allow?.joinToString(",")?.valid(), it)
        }) }
    }
    /** Cold flow. Each collector opts in to its own recovery passes. */
    fun recoveryPasses(intervalSeconds: Int = 30, timeoutMs: Int = 5000): Flow<List<RecoveryResult>> = flow {
        require(intervalSeconds in 1..86400)
        val cursor = handle.access { n -> pointer { api.leynet_recovery_watch(n, it) } }
        try {
            while (true) {
                emit(resumeSafe(timeoutMs))
                // Do not keep the network's read lock while waiting. The
                // scope joins the native call even if the collector cancels.
                val status = coroutineScope {
                    val wait = async(Dispatchers.IO) { api.leynet_recovery_wait(cursor, intervalSeconds * 1000) }
                    try { wait.await() } catch (e: CancellationException) {
                        api.leynet_recovery_cancel(cursor)
                        throw e
                    }
                }
                if (status == Status.EMPTY.ordinal) break
                checked(status)
            }
        } finally {
            api.leynet_recovery_watch_free(cursor)
        }
    }
    /** How this network is doing, in words and in fields. */
    suspend fun health(): Health = withContext(Dispatchers.IO) {
        JSONObject(handle.access { n -> string { api.leynet_network_health(n, it) } }).run {
            fun JSONObject.optional(name: String) = if (isNull(name)) null else unsigned(name)
            Health(HealthState.valueOf(getString("state").uppercase()), getString("summary"),
                getInt("devices"), getInt("online"), getInt("relayed"),
                getJSONObject("offline").run {
                    OfflineReadiness(unsigned("window_seconds"), optional("remaining_seconds"),
                        RestartReadiness.valueOf(getString("restart").uppercase()), optional("saved_seconds_ago"))
                },
                KeyProtection.valueOf(getString("key_protection").uppercase()),
                getJSONArray("notices").let { rows ->
                    List(rows.length()) { rows.getJSONObject(it).run {
                        Notice(getString("code"), getString("title"), getString("detail"))
                    } }
                })
        }
    }
    suspend fun snapshotAsync(): NetworkSnapshot = withContext(Dispatchers.IO) {
        JSONObject(snapshot()).run {
            NetworkSnapshot(getString("id"), if (isNull("owner")) null else getBoolean("owner"),
                getBoolean("running"), getBoolean("reconnecting"), getBoolean("inviting"),
                unsigned("forwarded"), unsigned("dropped"), getJSONArray("peers").records {
                    PeerSnapshot(it.getString("id"), it.getString("name"), it.getString("state"),
                        Access.valueOf(it.getString("access").uppercase()), it.getBoolean("online"),
                        it.getBoolean("relayed"), it.unsigned("path_revision"),
                        if (it.isNull("latency_ms")) null else it.unsigned("latency_ms"))
                }, getJSONObject("directory").run {
                    DirectoryStatus(DirectoryState.valueOf(getString("state").uppercase()),
                        if (has("remaining_seconds")) unsigned("remaining_seconds") else null)
                })
        }
    }
    suspend fun setPathPreferences(p: PathPreferences) = durableIO {
        require(p.allowed in 1..7 && p.metered in 0..7 && p.history in 16..4096)
        handle.access { checked(api.leynet_network_path_preferences(it, p.allowed.toByte(), p.metered.toByte(),
            p.lowPower.byte(), p.history, p.primary.toInt(), p.carrier.toInt(), p.direct.toInt())) }
    }
    suspend fun updatePaths(policy: suspend (NetworkSnapshot) -> PathPreferences) =
        setPathPreferences(policy(snapshotAsync()))
    suspend fun lifecycleAsync(op: Lifecycle) = durableIO { lifecycle(op) }
    suspend fun channelAsync(peer: String, name: String, delivery: Delivery = Delivery.ORDERED,
                             priority: Priority = Priority.NORMAL, expiryMs: Int = 0, passive: Boolean = false,
                             timeoutMs: Int = 30000) = openIO { channel(peer, name, delivery, priority, expiryMs, passive, timeoutMs) }
    suspend fun streamAsync(peer: String, name: String, stream: UInt) = openIO { stream(peer, name, stream) }
    suspend fun serviceAsync(peer: String, name: String) = openIO { service(peer, name) }
    suspend fun rpcAsync(peer: String, name: String, listen: Boolean = false, timeoutMs: Int = 30000) =
        openIO { rpc(peer, name, listen, timeoutMs) }
    suspend fun openGroupAsync(name: String, peers: List<String>) = openIO { openGroup(name, peers) }
    suspend fun broadcastAsync(name: String, peers: List<String>, directory: String, epoch: ULong = 0uL) =
        openIO { broadcast(name, peers, directory, epoch) }
    suspend fun subscribeAsync(name: String, owner: String, epoch: ULong = 0uL) =
        openIO { subscribe(name, owner, epoch) }
    suspend fun stageAsync(key: String, name: String, peers: List<String>, bytes: ByteArray) =
        durableIO { stage(key, name, peers, bytes) }
    suspend fun retireAsync(key: String) = durableIO { retire(key) }
    suspend fun abandon(key: String) = durableIO { handle.access { checked(api.leynet_recovery_abandon(it, key.valid())) } }
    suspend fun reconcileAsync(key: String, peer: String, received: Boolean) = durableIO { reconcile(key, peer, received) }
    fun networkEvents(): Flow<NetworkEvent> = events().map(::networkEvent)
    fun pendingDevices() = JSONArray(pendingEnrollments()).run { List(length()) { getString(it) } }
    fun revokedDevices() = JSONArray(revoked()).run { List(length()) { getString(it) } }
    fun eventSubscription() = handle.access { n ->
        val output = PointerByReference()
        checked(api.leynet_events_open(n, output))
        EventSubscription(checkNotNull(output.value))
    }
    fun events(): Flow<String> = flow {
        eventSubscription().use { cursor ->
            while (true) {
                val next = try { pollRead(250, cursor::event) }
                catch (e: LeyNetException) { if (e.status == Status.TIMEOUT) continue else throw e }
                emit(next)
                if (networkEvent(next).event == EventKind.SHUTDOWN) break
            }
        }
    }
    suspend fun inventory() = withContext(Dispatchers.IO) {
        inventoryFrom(handle.access { n -> string { api.leynet_network_inventory(n, it) } })
    }
    suspend fun resources() = withContext(Dispatchers.IO) {
        JSONArray(handle.access { n -> string { api.leynet_network_resources(n, it) } }).records { row -> row.run {
            ResourceUse(ResourceKind.valueOf(getString("resource").uppercase()), optional("peer"), optional("topic"),
                unsigned("used"), unsigned("limit"), getBoolean("saturated"), getString("action"))
        } }
    }
    suspend fun archive(key: String) = durableIO { handle.access { checked(api.leynet_recovery_archive(it, key.valid())) } }
    suspend fun setArchiveLimit(count: Int) = durableIO {
        require(count in 0..128)
        handle.access { checked(api.leynet_network_archive_limit(it, count)) }
    }
    suspend fun setConditions(value: NetworkConditions) {
        val weights = value.weights.toList()
        require(value.metered in 0..7 && value.channelKinds in 0..255 && weights.size == 3 && weights.all { it in 0..16 })
        val flags = (if (value.lowBattery) 1 else 0) + (if (value.thermalPressure) 2 else 0) + (if (value.background) 4 else 0)
        durableIO { handle.access {
            checked(api.leynet_network_conditions(it, value.generation.toLong(), value.metered.toByte(), flags.toByte(),
                weights[0].toByte(), weights[1].toByte(), weights[2].toByte(), value.channelKinds.toByte()))
        } }
    }
    suspend fun adapt(policy: (ResourcePressure, List<ResourceUse>) -> NetworkConditions?) {
        val report = resources()
        policy(pressure(), report)?.let { setConditions(it) }
    }
    suspend fun inviteAsync(access: Access = Access.SERVICES) = durableIO { invite(access) }
    suspend fun setMemberAsync(peer: String, name: String, access: Access) = durableIO { setMember(peer, name, access) }
    suspend fun forgetAsync(peer: String) = durableIO { forget(peer) }
    suspend fun revokeAsync(peer: String) = durableIO { revoke(peer) }
    suspend fun bindDeviceAsync(peer: String, account: String, delegate: Boolean = false) =
        durableIO { bindDevice(peer, account, delegate) }
    fun cancelInvite() = handle.access { checked(api.leynet_network_cancel_invite(it)) }
    fun accept() = handle.access { n -> string { api.leynet_network_accept(n, it) } }
    fun pair(code: String) = handle.access { n -> string { api.leynet_network_pair(n, code.valid(), it) } }
    fun setMember(peer: String, name: String, access: Access) = handle.access {
        checked(api.leynet_network_set_member(it, peer.valid(), name.valid(), access.ordinal.toByte()))
    }
    fun forget(peer: String) = handle.access { checked(api.leynet_network_forget(it, peer.valid())) }
    fun announce(name: String, destination: String) = handle.access {
        checked(api.leynet_network_announce(it, name.valid(), destination.valid()))
    }
    fun discover(bind: String, timeoutMs: Int = 1000) = handle.access { n ->
        string { api.leynet_network_discover(n, bind.valid(), timeoutMs.duration(), it) }
    }
    fun pairVerified(code: String, deviceJson: String) = handle.access { n ->
        string { api.leynet_network_pair_verified(n, code.valid(), deviceJson.valid(), it) }
    }
    fun rpc(peer: String, name: String, listen: Boolean = false, timeoutMs: Int = 30000) = handle.access { n ->
        Service(pointer { api.leynet_service_open(n, peer.valid(), name.valid(), listen.byte(), timeoutMs.duration(), it) })
    }
    fun setOnDemand(enabled: Boolean) = handle.access { checked(api.leynet_network_set_on_demand(it, enabled.byte())) }
    fun revoke(peer: String) = handle.access { checked(api.leynet_network_revoke(it, peer.valid())) }
    fun allowReenrollment(peer: String) = handle.access { checked(api.leynet_network_allow_reenrollment(it, peer.valid())) }
    fun revoked() = handle.access { n -> string { api.leynet_network_revoked(n, it) } }
    fun diagnosticReport(): Diagnostics = JSONObject(diagnostics()).run {
        Diagnostics(getInt("channels_in_use"), getInt("channel_limit"), getBoolean("suspended"),
            getJSONArray("problems").records {
                OperationProblem(it.kind(), it.retry(), it.getString("resource"), it.getString("cause"), it.getString("action"))
            }, getJSONArray("observations").records {
                Observation(it.unsigned("sequence"), it.unsigned("elapsed_ms"),
                    if (it.isNull("channel")) null else it.unsigned("channel"), it.getString("cause"), it.getString("guidance"))
            })
    }
    fun pressure(): ResourcePressure = JSONObject(handle.access { n -> string { api.leynet_network_pressure(n, it) } }).run {
        val paths = getJSONObject("paths")
        ResourcePressure(getInt("active_channels"), getInt("channel_limit"), getInt("queued_writes"),
            getLong("in_flight_bytes"), getInt("write_limit_per_peer"), getInt("jobs"), getInt("job_limit"),
            getInt("blocked"), getInt("writer_streams"),
            PathUsage(paths.getInt("tracked"), paths.getInt("limit"), paths.unsigned("evictions")),
            getJSONObject("preferences").run {
                val costs = getJSONArray("costs")
                PathPreferences(getInt("allowed"), getInt("metered"), getBoolean("low_power"), getInt("history"),
                    costs.getLong(0).toUInt(), costs.getLong(1).toUInt(), costs.getLong(2).toUInt())
            }, getJSONObject("conditions").run {
                val weights = getJSONArray("weights")
                NetworkConditions(unsigned("generation"), getInt("metered"), getBoolean("low_battery"),
                    getBoolean("thermal_pressure"), getBoolean("background"), List(3) { weights.getInt(it) },
                    getInt("channel_kinds"))
            }, getLong("rate_limit").toUInt(), getJSONObject("base_preferences").run {
                val costs = getJSONArray("costs")
                PathPreferences(getInt("allowed"), getInt("metered"), getBoolean("low_power"), getInt("history"),
                    costs.getLong(0).toUInt(), costs.getLong(1).toUInt(), costs.getLong(2).toUInt())
            })
    }
    fun contactCard() = handle.access { n -> string { api.leynet_network_contact_card(n, it) } }
    fun accountPeer(account: String) = handle.access { n -> string { api.leynet_network_account_peer(n, account.valid(), it) } }
    fun devicesFor(account: String) = JSONArray(devices(account)).run { List(length()) { getString(it) } }
    suspend fun retireOwner(successor: String) = durableIO {
        handle.access { checked(api.leynet_network_retire_owner(it, successor.valid())) }
    }
    suspend fun assumeOwnership(trustedDirectory: String) = durableIO {
        handle.access { checked(api.leynet_network_assume_ownership(it, trustedDirectory.valid())) }
    }
    suspend fun followOwner(previous: String, verifiedCard: String) = durableIO {
        handle.access { checked(api.leynet_network_follow_owner(it, previous.valid(), verifiedCard.valid())) }
    }
    suspend fun unresolvedOperations() = withContext(Dispatchers.IO) {
        JSONArray(unresolved()).records { UnresolvedOperation(it.getString("key"), it.kind(), it.retry(), it.getString("action"),
            if (it.isNull("epoch")) null else it.unsigned("epoch"), it.getBoolean("can_abandon"), it.getBoolean("can_retire")) }
    }
    suspend fun deliveryReceipt(key: String) = withContext(Dispatchers.IO) { groupReceipt(receipt(key)) }
    fun diagnostics() = handle.access { n -> string { api.leynet_network_diagnostics(n, it) } }
    fun stage(key: String, name: String, peers: List<String>, bytes: ByteArray) = handle.access { n ->
        require(peers.none { ',' in it })
        checked(api.leynet_recovery_stage(n, key.valid(), peers.joinToString(",").valid(), name.valid(), bytes, bytes.size.toLong()))
    }
    fun receipt(key: String) = handle.access { n -> string { api.leynet_recovery_deliver(n, key.valid(), null, it) } }
    fun reconcile(key: String, peer: String, received: Boolean) = handle.access {
        checked(api.leynet_recovery_reconcile(it, key.valid(), peer.valid(), received.byte()))
    }
    fun retire(key: String) = handle.access { checked(api.leynet_recovery_retire(it, key.valid())) }
    fun unresolved() = handle.access { n -> string { api.leynet_network_unresolved(n, it) } }
    fun devices(account: String) = handle.access { n -> string { api.leynet_network_devices(n, account.valid(), it) } }
    fun setInterests(pairs: List<Pair<String, String>>) = handle.access { n ->
        val ids = pairs.flatMap { listOf(it.first, it.second) }
        require(ids.none { it.isEmpty() || ',' in it })
        checked(api.leynet_network_interests(n, ids.joinToString(",").valid()))
    }
    fun bindDevice(peer: String, account: String, delegate: Boolean = false) = handle.access {
        checked(api.leynet_network_bind_device(it, account.valid(), peer.valid(), delegate.byte()))
    }
    fun realtime(peer: String, name: String, passive: Boolean = false) =
        channel(peer, name, Delivery.SEQUENCED, Priority.INTERACTIVE, 150, passive)
    fun background(peer: String, name: String, passive: Boolean = false) =
        channel(peer, name, priority = Priority.BACKGROUND, passive = passive)
    fun setRateLimit(bytesPerSecond: Int) = handle.access { checked(api.leynet_network_rate_limit(it, bytesPerSecond.duration())) }
    fun transport(links: Int = 1) = handle.access { n ->
        require(links in 1..8)
        ManagedTransport(pointer { api.leynet_transport_open(n, links.toByte(), it) })
    }
    fun broadcast(name: String, peers: List<String>, directory: String, epoch: ULong = 0uL) = handle.access { n ->
        require(peers.none { ',' in it })
        OrderedTopic(pointer { api.leynet_topic_start(n, peers.joinToString(",").valid(), name.valid(), epoch.toLong(), directory.valid(), it) })
    }
    fun subscribe(name: String, owner: String, epoch: ULong = 0uL) = handle.access { n ->
        TopicClient(pointer { api.leynet_subscriber_open(n, owner.valid(), name.valid(), epoch.toLong(), it) })
    }
    fun openGroup(name: String, peers: List<String>) = handle.access { n ->
        require(peers.none { ',' in it })
        GroupChannel(pointer { api.leynet_group_open(n, peers.joinToString(",").valid(), name.valid(), it) })
    }
    fun snapshot() = handle.access { n -> string { api.leynet_network_snapshot(n, it) } }
    fun lifecycle(op: Lifecycle) = handle.access { checked(api.leynet_network_lifecycle(it, op.ordinal.toByte())) }
    fun channel(peer: String, name: String, delivery: Delivery = Delivery.ORDERED,
                priority: Priority = Priority.NORMAL, expiryMs: Int = 0, passive: Boolean = false,
                timeoutMs: Int = 30000) = open(peer, name) {
        mode = delivery.ordinal.toByte()
        this.priority = priority.ordinal.toByte()
        ttl = expiryMs.duration()
        this.passive = passive.byte()
        timeout = timeoutMs.duration()
    }
    fun stream(peer: String, name: String, stream: UInt): Channel {
        require(stream != 0u)
        return open(peer, name) { this.stream = stream.toInt() }
    }
    fun service(peer: String, name: String) = open(peer, name) { service = 1 }
    private fun open(peer: String, name: String, configure: Api.ChannelOptions.() -> Unit) = handle.access { n ->
        val options = Api.ChannelOptions()
        options.structSize = options.size().toLong()
        options.peer = peer.valid()
        options.name = name.valid()
        options.configure()
        Channel(pointer { api.leynet_messages_open(n, options, it) })
    }
    internal fun <T> access(block: (Pointer) -> T) = handle.access(block)
    override fun close() = handle.close()
    companion object {
        suspend fun checkKeyStore(device: StaticKeys, salts: List<ByteArray> = emptyList()) =
            withContext(Dispatchers.IO) { Slots.checkSlots(device, salts) }
        fun invitation(code: String, svg: Boolean = false) = string(true) {
            api.leynet_code_format(code.valid(), if (svg) 2 else 1, it)
        }
    }
}
class GroupChannel internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_group_free)
    suspend fun deliverAsync(network: Network, key: String) = durableIO { groupReceipt(deliver(network, key)) }
    suspend fun sendAsync(bytes: ByteArray) = durableIO { groupReceipt(send(bytes)) }
    fun deliver(network: Network, key: String) = network.access { n ->
        handle.access { g -> string { api.leynet_recovery_deliver(n, key.valid(), g, it) } }
    }
    fun send(bytes: ByteArray) = handle.access { g ->
        string { api.leynet_group_send(g, bytes, bytes.size.toLong(), it) }
    }
    override fun close() = handle.close()
}
class Peer internal constructor(private val network: Network, val id: String) {
    suspend fun channel(name: String, delivery: Delivery = Delivery.ORDERED, priority: Priority = Priority.NORMAL,
                        expiryMs: Int = 0, timeoutMs: Int = 30000): Channel =
        network.channelAsync(id, name, delivery, priority, expiryMs, timeoutMs = timeoutMs)
    suspend fun connectivity(kind: ChannelKind = ChannelKind.MESSAGES) = network.connectivity(id, kind)
    suspend fun setLimits(limits: PeerLimits) = network.setLimits(id, limits)
}

class Listener internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_listener_free)
    suspend fun accept(whenReady: Boolean = true, timeoutMs: Int = 30000): Channel {
        var acquired: Channel? = null
        try {
            val channel = pollRead(timeoutMs) { slice ->
                handle.access { l -> Channel(pointer { api.leynet_listener_accept(l, whenReady.byte(), slice, it) }) }
                    .also { acquired = it }
            }
            currentCoroutineContext().ensureActive()
            acquired = null
            return channel
        } finally { acquired?.close() }
    }
    override fun close() = handle.close()
}

class Channel internal constructor(raw: Pointer) : AutoCloseable {
    val peerId: String get() = handle.access { c -> string { api.leynet_messages_peer(c, it) } }
    private val handle = Handle(raw, api::leynet_messages_free)
    /** Returns once the peer has the message. A timeout of 0 waits without a limit. */
    fun send(bytes: ByteArray, stream: Int = 1, timeoutMs: Int = 0) = handle.access {
        checked(api.leynet_messages_send(it, stream, bytes, bytes.size.toLong(), timeoutMs.duration()))
    }
    /** Send many messages without waiting a round trip for each. Call [flush]
     * to learn that the peer has them, and before closing the channel. */
    fun queue(bytes: ByteArray, stream: Int = 1) = handle.access {
        checked(api.leynet_messages_queue(it, stream, bytes, bytes.size.toLong()))
    }
    fun flush(timeoutMs: Int = 0) = handle.access { checked(api.leynet_messages_flush(it, timeoutMs.duration())) }
    suspend fun queueAsync(bytes: ByteArray, stream: Int = 1) = durableIO { queue(bytes, stream) }
    suspend fun flushAsync(timeoutMs: Int = 0) = durableIO { flush(timeoutMs) }
    fun receive(timeoutMs: Int = 30000): Pair<Int, ByteArray> = handle.access {
        val stream = IntByReference()
        val data = PointerByReference()
        val size = LongByReference()
        checked(api.leynet_messages_receive(it, timeoutMs.duration(), stream, data, size))
        val p = data.value
        stream.value to if (p == null) byteArrayOf() else try {
            p.getByteArray(0, Math.toIntExact(size.value))
        } finally { api.leynet_bytes_free(p, size.value) }
    }
    suspend fun sendAsync(bytes: ByteArray, timeoutMs: Int = 30000) = durableIO { send(bytes, timeoutMs = timeoutMs) }
    suspend fun receiveAsync(timeoutMs: Int = 30000) = pollRead(timeoutMs, ::receive)
    fun messages(): Flow<Pair<Int, ByteArray>> = flow {
        while (true) {
            val next = try { receiveAsync(250) }
            catch (e: LeyNetException) { if (e.status == Status.TIMEOUT) continue else throw e }
            emit(next)
        }
    }
    fun channelStatistics(): ChannelStatistics = JSONObject(statistics()).run {
        ChannelStatistics(ChannelState.valueOf(getString("state").uppercase()), getBoolean("ready"), unsigned("observation_id"),
            unsigned("sent"), unsigned("received"), unsigned("dropped"),
            unsigned("retransmitted_frames"), unsigned("fast_retransmitted_frames"), getInt("queue_capacity"),
            getInt("peer_window_bytes"), getInt("pacing_queue"), unsigned("delivered_bytes_per_second"), unsigned("pacing_bytes_per_second"))
    }
    fun statistics() = handle.access { n -> string { api.leynet_messages_stats(n, it) } }
    override fun close() = handle.close()
}
class Receipt(val bytes: Long, val resumedFrom: Long, val sha256: ByteArray)
class Transfer : AutoCloseable {
    private val handle = Handle(api.leynet_transfer_create(), api::leynet_transfer_free)
    fun pause() = handle.access { checked(api.leynet_transfer_command(it, 0)) }
    fun resume() = handle.access { checked(api.leynet_transfer_command(it, 1)) }
    fun cancel() = handle.access { checked(api.leynet_transfer_command(it, 2)) }
    fun transferProgress(): TransferProgress = JSONObject(progress()).run {
        TransferProgress(unsigned("bytes"), unsigned("total"), unsigned("resumed_from"), getBoolean("published"))
    }
    fun progress() = handle.access { t -> string { api.leynet_transfer_progress(t, it) } }
    fun send(network: Network, peer: String, name: String, source: String) = run(network, source) {
        this.peer = peer.valid()
        this.name = name.valid()
    }
    fun receive(network: Network, peer: String, name: String, destination: String, limit: Long) =
        run(network, destination) {
            this.peer = peer.valid()
            this.name = name.valid()
            receive = 1
            this.limit = limit
        }
    /** The network records this transfer under key, so it survives a restart. */
    suspend fun job(network: Network, peer: String, name: String, path: String, key: String,
                    receiveLimit: Long? = null, attempts: Int = 3, reconcile: Boolean = false): Receipt =
        cancellableIO(::cancel) { run(network, path) {
            this.peer = peer.valid()
            this.name = name.valid()
            this.key = key.valid()
            receive = (receiveLimit != null).byte()
            limit = receiveLimit ?: 0L
            retry(attempts, reconcile)
        } }
    suspend fun reopen(network: Network, key: String, path: String, attempts: Int = 3,
                       reconcile: Boolean = false): Receipt =
        cancellableIO(::cancel) { run(network, path) {
            this.key = key.valid()
            retry(attempts, reconcile)
        } }
    private fun Api.TransferOptions.retry(attempts: Int, reconcile: Boolean) {
        require(attempts in 1..10)
        this.attempts = attempts.toByte()
        this.reconcile = reconcile.byte()
    }
    private fun run(network: Network, path: String, configure: Api.TransferOptions.() -> Unit): Receipt {
        val options = Api.TransferOptions()
        options.structSize = options.size().toLong()
        options.path = path.valid()
        options.configure()
        require(options.limit >= 0)
        return network.access { n -> handle.access { t ->
            Memory(48).use { out ->
                checked(api.leynet_transfer_run(t, n, options, out))
                Receipt(out.getLong(0), out.getLong(8), out.getByteArray(16, 32))
            }
        } }
    }
    override fun close() = handle.close()
}
class Service internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_service_free)
    suspend fun submitReceipt(writer: String, data: ByteArray, timeoutMs: Int = 30000) =
        operationReceipt(submit(writer, data, timeoutMs))
    suspend fun commitReceipt(sequence: ULong, data: ByteArray, timeoutMs: Int = 30000) =
        operationReceipt(commit(sequence, data, timeoutMs))
    suspend fun submit(writer: String, data: ByteArray, timeoutMs: Int = 30000): String = durableIO {
        handle.access { s -> string { api.leynet_service_submit(s, writer.valid(), data, data.size.toLong(), timeoutMs.duration(), it) } }
    }
    suspend fun commit(sequence: ULong, data: ByteArray, timeoutMs: Int = 30000): String = durableIO {
        handle.access { s -> string { api.leynet_service_commit(s, sequence.toLong(), data, data.size.toLong(), timeoutMs.duration(), it) } }
    }
    suspend fun callAsync(data: ByteArray, timeoutMs: Int = 30000) = openIO { call(data, timeoutMs) }
    suspend fun acceptAsync(timeoutMs: Int = 30000) = openIO { accept(timeoutMs) }
    fun call(data: ByteArray, timeoutMs: Int = 30000) = handle.access { s ->
        Call(pointer { api.leynet_service_call(s, data, data.size.toLong(), timeoutMs.duration(), it) })
    }
    fun accept(timeoutMs: Int = 30000) = handle.access { s ->
        Call(pointer { api.leynet_service_accept(s, timeoutMs.duration(), it) })
    }
    override fun close() = handle.close()
}
class Call internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_call_free)
    fun caller() = handle.access { c -> string { api.leynet_call_peer(c, it) } }
    fun cancel() = handle.access { checked(api.leynet_call_cancel(it)) }
    fun replies(): Flow<ByteArray> = flow {
        try { while (true) emit(cancellableIO(::cancel) { next() } ?: break) }
        finally { cancel() }
    }
    suspend fun chunkAsync(data: ByteArray) = cancellableIO(::cancel) { chunk(data) }
    suspend fun finishAsync() = cancellableIO(::cancel) { finish() }
    fun next(): ByteArray? = handle.access {
        val data = PointerByReference()
        val size = LongByReference()
        val status = api.leynet_call_next(it, data, size)
        if (status == Status.EMPTY.ordinal) return@access null
        checked(status)
        val p = data.value ?: return@access byteArrayOf()
        try { p.getByteArray(0, Math.toIntExact(size.value)) }
        finally { api.leynet_bytes_free(p, size.value) }
    }
    /** Answer submit and commit durably. reduce gets the stored state and the
     * command and returns the next state, without outside effects. It is
     * stored before the caller hears about it. Returns false if this command
     * was applied before. Use one private directory per service and peer. */
    suspend fun apply(directory: String, reduce: (state: ByteArray, command: ByteArray) -> ByteArray): Boolean = durableIO {
        handle.access { c ->
            val state = PointerByReference(); val stateSize = LongByReference()
            val command = PointerByReference(); val commandSize = LongByReference()
            val status = api.leynet_call_begin(c, directory.valid(), state, stateSize, command, commandSize)
            if (status == Status.EMPTY.ordinal) return@access false
            checked(status)
            fun take(data: PointerByReference, size: LongByReference): ByteArray {
                val p = data.value ?: return byteArrayOf()
                return try { p.getByteArray(0, Math.toIntExact(size.value)) }
                finally { api.leynet_bytes_free(p, size.value) }
            }
            val before = take(state, stateSize)
            val next = reduce(before, take(command, commandSize))
            checked(api.leynet_call_commit(c, next, next.size.toLong()))
            true
        }
    }
    fun chunk(data: ByteArray) = handle.access { checked(api.leynet_call_reply(it, data, data.size.toLong(), 0)) }
    fun finish() = handle.access { checked(api.leynet_call_reply(it, null, 0, 1)) }
    override fun close() = handle.close()
}


// Wait for the native worker to exit before allowing the caller to free its handle.
private suspend fun <T> cancellableIO(cancel: () -> Unit, operation: () -> T): T = coroutineScope {
    val worker = async(Dispatchers.IO) { operation() }
    try { worker.await() } catch (e: CancellationException) {
        cancel()
        throw e
    }
}

class OrderedTopic internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_topic_free)
    fun progress(): TopicLag = JSONObject(lag()).run {
        val readers = getJSONObject("lag")
        TopicLag(unsigned("epoch"), unsigned("position"), readers.keys().asSequence().associateWith { readers.unsigned(it) })
    }
    suspend fun evict(reader: String) = durableIO {
        handle.access { checked(api.leynet_topic_evict(it, reader.valid())) }
    }
    fun lag() = handle.access { t -> string { api.leynet_topic_lag(t, it) } }
    suspend fun advanceAsync(peers: List<String>, history: Int = 8) = durableIO { advance(peers, history) }
    fun advance(peers: List<String>, history: Int = 8): ULong = handle.access { t ->
        require(history in 1..32 && peers.none { ',' in it })
        val epoch = LongByReference()
        checked(api.leynet_topic_advance(t, peers.joinToString(",").valid(), history, epoch))
        epoch.value.toULong()
    }
    override fun close() = handle.close()
}

private fun packet(call: (PointerByReference, PointerByReference, LongByReference) -> Int): Pair<String, ByteArray>? {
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

class Publication(val position: ULong, val author: String, val sequence: ULong, val bytes: ByteArray)
class TopicClient internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_subscriber_free)
    suspend fun sendAsync(bytes: ByteArray, writer: String) = durableIO { send(bytes, writer) }
    suspend fun nextAsync() = withContext(Dispatchers.IO) { next() }
    suspend fun reconcileEpoch(writer: String, epoch: ULong): ULong? = durableIO {
        handle.access {
            val position = LongByReference()
            checked(api.leynet_subscriber_reconcile(it, writer.valid(), epoch.toLong(), position))
            position.value.toULong().takeIf { value -> value != 0uL }
        }
    }
    suspend fun acknowledgeAsync(position: ULong) = durableIO { acknowledge(position) }
    fun send(bytes: ByteArray, writer: String): ULong = handle.access {
        val position = LongByReference()
        checked(api.leynet_subscriber_publish(it, writer.valid(), bytes, bytes.size.toLong(), position))
        position.value.toULong()
    }
    fun next(): Publication? = handle.access { s ->
        val position = LongByReference()
        val sequence = LongByReference()
        packet { author, data, len -> api.leynet_subscriber_next(s, position, author, sequence, data, len) }
            ?.let { Publication(position.value.toULong(), it.first, sequence.value.toULong(), it.second) }
    }
    fun acknowledge(position: ULong) = handle.access { checked(api.leynet_subscriber_acknowledge(it, position.toLong())) }
    override fun close() = handle.close()
}
class ManagedTransport internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_transport_free)
    fun update(link: UByte, mtu: UShort, rttMs: Int, lossPerMille: UShort, metered: Boolean) = handle.access {
        checked(api.leynet_transport_path(it, link.toByte(), mtu.toShort(), rttMs.duration(), lossPerMille.toShort(), metered.byte()))
    }
    fun ingest(link: UByte, packet: ByteArray) = handle.access {
        checked(api.leynet_transport_ingest(it, link.toByte(), packet, packet.size.toLong()))
    }
    fun egress(link: UByte) = handle.access { t ->
        packet { peer, data, len -> api.leynet_transport_egress(t, link.toByte(), peer, data, len) }
    }
    override fun close() = handle.close()
}

enum class WorkState { PENDING, UNCERTAIN, BLOCKED, COMPLETE, ARCHIVED }
data class WorkDetails(val name: String?, val peer: String?, val sha256: String?,
                       val recipients: Map<String, RecipientState>, val epoch: ULong?, val sequence: ULong?,
                       val bytes: ULong?, val receiveLimit: ULong?, val resumedFrom: ULong?)
data class WorkItem(val key: String, val operation: OperationKind, val state: WorkState, val details: WorkDetails,
                    val retry: RetryStrategy?, val action: String, val busy: Boolean, val canRetire: Boolean,
                    val canAbandon: Boolean, val canArchive: Boolean, val recordBytes: Int)
data class WriterStatus(val stream: String, val key: String?, val epoch: ULong, val sequence: ULong,
                        val sealed: Boolean, val canRetire: Boolean, val operation: OperationKind?,
                        val name: String?, val peer: String?)
data class RecoveryInventory(val items: List<WorkItem>, val writers: List<WriterStatus>, val leasedKeys: List<String>,
                             val archiveLimit: Int, val jobLimit: Int, val streamLimit: Int, val liveJobs: Int,
                             val reclaimable: Int, val profileBytes: Long, val profileLimit: Long)
enum class ResourceKind { JOBS, JOB_LEASES, PROFILE_BYTES, ARCHIVE, WRITER_STREAMS, CHANNELS, PEER_CHANNELS,
    WRITE_TICKETS, IN_FLIGHT_BYTES, TOPIC_ROWS, TOPIC_BYTES, READER_LAG, PATH_HISTORY }
data class ResourceUse(val resource: ResourceKind, val peer: String?, val topic: String?, val used: ULong,
                       val limit: ULong, val saturated: Boolean, val action: String)
data class NetworkConditions(val generation: ULong = 0uL, val metered: Int = 0, val lowBattery: Boolean = false,
                             val thermalPressure: Boolean = false, val background: Boolean = false,
                             val weights: List<Int> = listOf(0, 0, 0), val channelKinds: Int = 255)

private fun JSONObject.maybeUnsigned(name: String) = if (isNull(name)) null else unsigned(name)
private fun inventoryFrom(json: String) = JSONObject(json).run {
    val items = getJSONArray("items").records { item -> item.run {
        val details = getJSONObject("details").run {
            val peers = getJSONObject("recipients")
            WorkDetails(optional("name"), optional("peer"), optional("sha256"),
                peers.keys().asSequence().associateWith { RecipientState.valueOf(peers.getString(it).uppercase()) },
                maybeUnsigned("epoch"), maybeUnsigned("sequence"), maybeUnsigned("bytes"),
                maybeUnsigned("receive_limit"), maybeUnsigned("resumed_from"))
        }
        WorkItem(getString("key"), kind(), WorkState.valueOf(getString("state").uppercase()), details,
            if (isNull("retry")) null else retry(), getString("action"), getBoolean("busy"),
            getBoolean("can_retire"), getBoolean("can_abandon"), getBoolean("can_archive"), getInt("record_bytes"))
    } }
    val writers = getJSONArray("writers").records { writer -> writer.run {
        WriterStatus(getString("stream"), optional("key"), unsigned("epoch"), unsigned("sequence"),
            getBoolean("sealed"), getBoolean("can_retire"), if (isNull("operation")) null else kind(),
            optional("name"), optional("peer"))
    } }
    val keys = getJSONArray("leased_keys")
    RecoveryInventory(items, writers, List(keys.length()) { keys.getString(it) }, getInt("archive_limit"),
        getInt("job_limit"), getInt("stream_limit"), getInt("live_jobs"), getInt("reclaimable"),
        getLong("profile_bytes"), getLong("profile_limit"))
}

class EventSubscription internal constructor(raw: Pointer) : AutoCloseable {
    private val handle = Handle(raw, api::leynet_events_free)
    internal fun event(timeoutMs: Int) = handle.access { s -> string { api.leynet_events_next(s, timeoutMs.duration(), it) } }
    fun next(timeoutMs: Int = 1000) = networkEvent(event(timeoutMs))
    suspend fun nextAsync(timeoutMs: Int = 1000) = pollRead(timeoutMs, ::next)
    override fun close() = handle.close()
}

enum class ConnectionState { CONNECTED, RECOVERING, PAUSED, BUSY, ACTION_REQUIRED }
enum class RecoveryOutcome { COMPLETED, DEFERRED, REVIEW, BUSY }
data class RecoveryResult(val key: String, val operation: OperationKind, val outcome: RecoveryOutcome, val action: String)
data class PeerLimits(val channelKinds: Int = 255, val bytesPerSecond: UInt = 0u)
data class Connectivity(val state: ConnectionState, val reason: String, val action: String,
                        val online: Boolean, val relayed: Boolean, val latencyMs: ULong?,
                        val pathRevision: ULong, val generation: ULong, val availableChannels: Int,
                        val permittedKinds: Int, val rateCeiling: UInt, val limits: PeerLimits)
data class NearbyDevice(val name: String, val card: String, val meeting: String) {
    internal fun json(): JSONObject = JSONObject().put("name", name).put("card", card).put("meeting", meeting)
}
interface ProfileStore {
    fun load(): ByteArray?
    fun commit(profile: ByteArray)
    /** A member's copy of the owner's directory, at most 4 MiB. Storing it lets
     * the member restart while the owner is away. */
    fun loadDirectory(): ByteArray? = null
    fun commitDirectory(directory: ByteArray) {}
}
data class NetworkExtensions(val storage: ProfileStore? = null,
                             val allow: ((String, String, ChannelKind) -> Boolean)? = null)

private object Adapters {
    private class Context(val hooks: NetworkExtensions, var pending: ByteArray? = null)
    private val next = AtomicLong(1)
    private val live = ConcurrentHashMap<Long, Context>()
    private fun interface Lifetime : Callback { fun invoke(id: Pointer) }
    private fun interface Load : Callback { fun invoke(id: Pointer, buffer: Pointer?, length: Long): Long }
    private fun interface Commit : Callback { fun invoke(id: Pointer, buffer: Pointer, length: Long): Byte }
    private fun interface Allow : Callback { fun invoke(id: Pointer, peer: Pointer, name: Pointer, kind: Byte): Byte }
    private val retain = Lifetime { }
    private val release = Lifetime { live.remove(Pointer.nativeValue(it)) }
    private fun reader(read: (ProfileStore) -> ByteArray?) = Load { id, buffer, length ->
        try {
            val ctx = live.getValue(Pointer.nativeValue(id))
            if (buffer == null) {
                val data = ctx.hooks.storage?.let(read) ?: return@Load 0L
                require(data.isNotEmpty())
                ctx.pending = data
                data.size.toLong()
            } else {
                val data = checkNotNull(ctx.pending)
                ctx.pending = null
                require(data.size.toLong() == length)
                buffer.write(0, data, 0, data.size)
                length
            }
        } catch (_: Throwable) { -1L }
    }
    private fun writer(write: (ProfileStore, ByteArray) -> Unit) = Commit { id, buffer, length ->
        try {
            val storage = checkNotNull(live.getValue(Pointer.nativeValue(id)).hooks.storage)
            write(storage, buffer.getByteArray(0, Math.toIntExact(length)))
            1
        } catch (_: Throwable) { 0 }
    }
    private val load = reader(ProfileStore::load)
    private val commit = writer(ProfileStore::commit)
    private val loadDirectory = reader(ProfileStore::loadDirectory)
    private val commitDirectory = writer(ProfileStore::commitDirectory)
    private val allow = Allow { id, peer, name, kind ->
        try {
            val action = checkNotNull(live.getValue(Pointer.nativeValue(id)).hooks.allow)
            action(peer.getString(0, "UTF-8"), name.getString(0, "UTF-8"), ChannelKind.entries[kind.toInt()]).byte()
        } catch (_: Throwable) { 0 }
    }
    fun open(hooks: NetworkExtensions, key: ByteArray?, keys: Pointer?, namespace: String,
             directory: String?, meeting: String?, config: String?, profile: DeploymentProfile,
             required: KeyProtection): Pointer {
        val id = next.getAndIncrement()
        require(id > 0 && Native.POINTER_SIZE == 8)
        return Memory(8L * Native.POINTER_SIZE).use { table ->
            table.clear()
            table.setPointer(0, Pointer(id))
            val callbacks = listOf<Callback?>(retain, release, load.takeIf { hooks.storage != null },
                commit.takeIf { hooks.storage != null }, allow.takeIf { hooks.allow != null },
                loadDirectory.takeIf { hooks.storage != null }, commitDirectory.takeIf { hooks.storage != null })
            callbacks.forEachIndexed { i, cb ->
                if (cb != null) table.setPointer((i + 1L) * Native.POINTER_SIZE, CallbackReference.getFunctionPointer(cb))
            }
            live[id] = Context(hooks)
            try {
                create(namespace, directory, meeting, config, profile, key, required, keys, table)
            } catch (failure: Throwable) {
                live.remove(id)
                throw failure
            }
        }
    }
}

// Preserve the first successful dequeue. Between idle polls respect
// cancellation and one monotonic deadline across dispatcher hops.
private suspend fun <T> pollRead(timeoutMs: Int, read: (Int) -> T): T {
    val start = System.nanoTime()
    val budget = timeoutMs.duration() * 1_000_000L
    while (true) {
        currentCoroutineContext().ensureActive()
        val remaining = (budget - (System.nanoTime() - start)).coerceAtLeast(0)
        val slice = minOf(100, ((remaining + 999999) / 1000000).toInt())
        try { return durableIO { read(slice) } }
        catch (failure: LeyNetException) {
            if (failure.status != Status.TIMEOUT) throw failure
            currentCoroutineContext().ensureActive()
            if (System.nanoTime() - start >= budget) throw failure
        }
    }
}

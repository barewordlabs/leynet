// Typed data models and JSON decoders for LeyNet JVM/Android bindings.
package labs.bareword.leynet

import org.json.JSONObject

class Enrollment(val card: String, val access: Access)
enum class Access { FULL, SERVICES, PACKETS }
enum class Delivery { ORDERED, DATAGRAM, SEQUENCED, LATEST }
enum class Priority { NORMAL, BACKGROUND, INTERACTIVE }
enum class Lifecycle { SUSPEND, RESUME, REBIND }
enum class EventKind { ENROLLMENT_PENDING, PAIRED, MEMBER_UPDATED, FORGOTTEN, SUSPENDED, RESUMED, SHUTDOWN, CHANNEL }
enum class ChannelState { OPENING, READY, RECONNECTING, DENIED, UNAVAILABLE, CLOSED, DELIVERY_UNCERTAIN }
enum class ChannelKind { MESSAGES, SERVICE, STREAM, FILE, DATAGRAM, SEQUENCED, LATEST, RPC }

data class NetworkEvent(
    val event: EventKind,
    val peer: String?,
    val route: String?,
    val state: ChannelState?,
    val kind: ChannelKind?
)

data class ChannelStatistics(
    val state: ChannelState,
    val ready: Boolean,
    val observationId: ULong,
    val sent: ULong,
    val received: ULong,
    val dropped: ULong,
    val retransmittedFrames: ULong,
    val fastRetransmittedFrames: ULong,
    val queueCapacity: Int,
    val peerWindowBytes: Int,
    val pacingQueue: Int,
    val deliveredBytesPerSecond: ULong,
    val pacingBytesPerSecond: ULong
)

data class TransferProgress(val bytes: ULong, val total: ULong, val resumedFrom: ULong, val published: Boolean)
data class OperationReceipt(val sequence: ULong, val commandSha256: List<UByte>, val stateSha256: List<UByte>)
enum class OperationKind { ENROLLMENT, PUBLICATION, TRANSFER, COMMAND, BROADCAST, CHANNEL }
enum class RetryStrategy { RESUME, SAME_REQUEST, VERIFY_RECEIPT, NEVER }
enum class RecipientState { PENDING, ACKNOWLEDGED, UNCERTAIN, REVOKED }
data class GroupReceipt(val recipients: Map<String, RecipientState>)
data class TopicLag(val epoch: ULong, val position: ULong, val lag: Map<String, ULong>)

data class UnresolvedOperation(
    val key: String,
    val operation: OperationKind,
    val retry: RetryStrategy,
    val action: String,
    val epoch: ULong? = null,
    val canAbandon: Boolean = false,
    val canRetire: Boolean = false
)

data class OperationProblem(
    val operation: OperationKind,
    val retry: RetryStrategy,
    val resource: String,
    val cause: String,
    val action: String
)

data class Observation(
    val sequence: ULong,
    val elapsedMs: ULong,
    val channel: ULong?,
    val cause: String,
    val guidance: String
)

data class Diagnostics(
    val channelsInUse: Int,
    val channelLimit: Int,
    val suspended: Boolean,
    val problems: List<OperationProblem>,
    val observations: List<Observation>
)

data class PathPreferences(
    val allowed: Int = 7,
    val metered: Int = 0,
    val lowPower: Boolean = false,
    val history: Int = 256,
    val primary: UInt = 0u,
    val carrier: UInt = 0u,
    val direct: UInt = 0u
)

data class PeerSnapshot(
    val id: String,
    val name: String,
    val state: String,
    val access: Access,
    val online: Boolean,
    val relayed: Boolean,
    val pathRevision: ULong,
    val latencyMs: ULong?
)

data class NetworkSnapshot(
    val id: String,
    val owner: Boolean?,
    val running: Boolean,
    val reconnecting: Boolean,
    val inviting: Boolean,
    val forwarded: ULong,
    val dropped: ULong,
    val peers: List<PeerSnapshot>,
    val directory: DirectoryStatus
)

enum class HealthState { NOT_JOINED, PAUSED, WAITING_FOR_OWNER, WORKING_OFFLINE, READY }
enum class RestartReadiness { NOT_APPLICABLE, UNSUPPORTED, PENDING, SAVED, FAILING }

/** Decide by code. Show title and detail to people. */
data class Notice(val code: String, val title: String, val detail: String)

data class OfflineReadiness(
    val windowSeconds: ULong,
    val remainingSeconds: ULong?,
    val restart: RestartReadiness,
    val savedSecondsAgo: ULong?
)

data class Health(
    val state: HealthState,
    val summary: String,
    val devices: Int,
    val online: Int,
    val relayed: Int,
    val offline: OfflineReadiness,
    val keyProtection: KeyProtection,
    val notices: List<Notice>
)

/** CURRENT comes from the owner. OFFLINE is a saved copy that expires. MISSING
 * means that no other member can connect until the owner returns. */
enum class DirectoryState { CURRENT, OFFLINE, MISSING }
data class DirectoryStatus(val state: DirectoryState, val remainingSeconds: ULong?)
data class PathUsage(val tracked: Int, val limit: Int, val evictions: ULong)

data class ResourcePressure(
    val activeChannels: Int,
    val channelLimit: Int,
    val queuedWrites: Int,
    val inFlightBytes: Long,
    val writeLimitPerPeer: Int,
    val jobs: Int,
    val jobLimit: Int,
    val blocked: Int,
    val writerStreams: Int,
    val paths: PathUsage,
    val preferences: PathPreferences = PathPreferences(),
    val conditions: NetworkConditions = NetworkConditions(),
    val rateLimit: UInt = 0u,
    val basePreferences: PathPreferences = preferences
)

enum class WorkState { PENDING, UNCERTAIN, BLOCKED, COMPLETE, ARCHIVED }

data class WorkDetails(
    val name: String?,
    val peer: String?,
    val sha256: String?,
    val recipients: Map<String, RecipientState>,
    val epoch: ULong?,
    val sequence: ULong?,
    val bytes: ULong?,
    val receiveLimit: ULong?,
    val resumedFrom: ULong?
)

data class WorkItem(
    val key: String,
    val operation: OperationKind,
    val state: WorkState,
    val details: WorkDetails,
    val retry: RetryStrategy?,
    val action: String,
    val busy: Boolean,
    val canRetire: Boolean,
    val canAbandon: Boolean,
    val canArchive: Boolean,
    val recordBytes: Int
)

data class WriterStatus(
    val stream: String,
    val key: String?,
    val epoch: ULong,
    val sequence: ULong,
    val sealed: Boolean,
    val canRetire: Boolean,
    val operation: OperationKind?,
    val name: String?,
    val peer: String?
)

data class RecoveryInventory(
    val items: List<WorkItem>,
    val writers: List<WriterStatus>,
    val leasedKeys: List<String>,
    val archiveLimit: Int,
    val jobLimit: Int,
    val streamLimit: Int,
    val liveJobs: Int,
    val reclaimable: Int,
    val profileBytes: Long,
    val profileLimit: Long
)

enum class ResourceKind {
    JOBS, JOB_LEASES, PROFILE_BYTES, ARCHIVE, WRITER_STREAMS, CHANNELS, PEER_CHANNELS,
    WRITE_TICKETS, IN_FLIGHT_BYTES, TOPIC_ROWS, TOPIC_BYTES, READER_LAG, PATH_HISTORY
}

data class ResourceUse(
    val resource: ResourceKind,
    val peer: String?,
    val topic: String?,
    val used: ULong,
    val limit: ULong,
    val saturated: Boolean,
    val action: String
)

data class NetworkConditions(
    val generation: ULong = 0uL,
    val metered: Int = 0,
    val lowBattery: Boolean = false,
    val thermalPressure: Boolean = false,
    val background: Boolean = false,
    val weights: List<Int> = listOf(0, 0, 0),
    val channelKinds: Int = 255
)

enum class ConnectionState { CONNECTED, RECOVERING, PAUSED, BUSY, ACTION_REQUIRED }
enum class RecoveryOutcome { COMPLETED, DEFERRED, REVIEW, BUSY }
data class RecoveryResult(val key: String, val operation: OperationKind, val outcome: RecoveryOutcome, val action: String)
data class PeerLimits(val channelKinds: Int = 255, val bytesPerSecond: UInt = 0u)

data class Connectivity(
    val state: ConnectionState,
    val reason: String,
    val action: String,
    val online: Boolean,
    val relayed: Boolean,
    val latencyMs: ULong?,
    val pathRevision: ULong,
    val generation: ULong,
    val availableChannels: Int,
    val permittedKinds: Int,
    val rateCeiling: UInt,
    val limits: PeerLimits
)

data class NearbyDevice(val name: String, val card: String, val meeting: String) {
    internal fun json(): JSONObject = JSONObject().put("name", name).put("card", card).put("meeting", meeting)
}

internal fun networkEvent(json: String) = JSONObject(json).run {
    NetworkEvent(
        EventKind.valueOf(getString("event").uppercase()),
        optional("peer"),
        optional("route"),
        optional("state")?.let { ChannelState.valueOf(it.uppercase()) },
        optional("kind")?.let { ChannelKind.valueOf(it.uppercase()) }
    )
}

internal fun operationReceipt(json: String) = JSONObject(json).run {
    fun digest(field: String): List<UByte> {
        val values = getJSONArray(field)
        require(values.length() == 32)
        return List(32) { values.getInt(it).also { value -> require(value in 0..255) }.toUByte() }
    }
    OperationReceipt(unsigned("sequence"), digest("command_sha256"), digest("state_sha256"))
}

internal fun groupReceipt(json: String): GroupReceipt {
    val data = JSONObject(json).getJSONObject("recipients")
    return GroupReceipt(data.keys().asSequence().associateWith { RecipientState.valueOf(data.getString(it).uppercase()) })
}

internal fun inventoryFrom(json: String) = JSONObject(json).run {
    val items = getJSONArray("items").records { item ->
        item.run {
            val details = getJSONObject("details").run {
                val peers = getJSONObject("recipients")
                WorkDetails(
                    optional("name"),
                    optional("peer"),
                    optional("sha256"),
                    peers.keys().asSequence().associateWith { RecipientState.valueOf(peers.getString(it).uppercase()) },
                    maybeUnsigned("epoch"),
                    maybeUnsigned("sequence"),
                    maybeUnsigned("bytes"),
                    maybeUnsigned("receive_limit"),
                    maybeUnsigned("resumed_from")
                )
            }
            WorkItem(
                getString("key"),
                kind(),
                WorkState.valueOf(getString("state").uppercase()),
                details,
                if (isNull("retry")) null else retry(),
                getString("action"),
                getBoolean("busy"),
                getBoolean("can_retire"),
                getBoolean("can_abandon"),
                getBoolean("can_archive"),
                getInt("record_bytes")
            )
        }
    }
    val writers = getJSONArray("writers").records { writer ->
        writer.run {
            WriterStatus(
                getString("stream"),
                optional("key"),
                unsigned("epoch"),
                unsigned("sequence"),
                getBoolean("sealed"),
                getBoolean("can_retire"),
                if (isNull("operation")) null else kind(),
                optional("name"),
                optional("peer")
            )
        }
    }
    val keys = getJSONArray("leased_keys")
    RecoveryInventory(
        items,
        writers,
        List(keys.length()) { keys.getString(it) },
        getInt("archive_limit"),
        getInt("job_limit"),
        getInt("stream_limit"),
        getInt("live_jobs"),
        getInt("reclaimable"),
        getLong("profile_bytes"),
        getLong("profile_limit")
    )
}

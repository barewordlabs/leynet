// Application-layer LeyNet network handle for Kotlin/JVM and Android.
package dev.bareword.leynet

import com.sun.jna.Pointer
import com.sun.jna.ptr.ByteByReference
import com.sun.jna.ptr.LongByReference
import com.sun.jna.ptr.PointerByReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

class Network private constructor(private val handle: Handle) : AutoCloseable {
    /**
     * Open a network with a 32-byte software identity.
     *
     * Set [wrapped] to true if [key] is kept encrypted at rest by a platform key
     * (such as Android Keystore). [config] accepts the JSON documented in `leynet.h`.
     */
    constructor(
        key: ByteArray,
        namespace: String,
        extensions: NetworkExtensions? = null,
        directory: String? = null,
        meeting: String? = null,
        config: String? = null,
        profile: DeploymentProfile = DeploymentProfile.DESKTOP,
        requiring: KeyProtection = KeyProtection.SOFTWARE,
        wrapped: Boolean = false,
        networkIo: NetworkIo? = null
    ) : this(
        Handle(
            NetworkIos.withOptional(networkIo) { ioTable ->
                if (extensions == null) {
                    create(namespace, directory, meeting, config, profile, key, requiring, wrapped, null, null, ioTable)
                } else {
                    Adapters.open(extensions, key, wrapped, null, ioTable, namespace, directory, meeting, config, profile, requiring)
                }
            },
            api::leynet_network_free,
            api::leynet_network_shutdown
        )
    )

    constructor(
        keyStore: StaticKeys,
        namespace: String,
        extensions: NetworkExtensions? = null,
        directory: String? = null,
        meeting: String? = null,
        config: String? = null,
        profile: DeploymentProfile = DeploymentProfile.DESKTOP,
        requiring: KeyProtection = KeyProtection.SOFTWARE,
        networkIo: NetworkIo? = null
    ) : this(
        Handle(
            Slots.open(keyStore, namespace, directory, meeting, config, profile, requiring, extensions, networkIo),
            api::leynet_network_free,
            api::leynet_network_shutdown
        )
    )

    /** Replace the managed network generation after an interface change. */
    suspend fun migrate(networkIo: NetworkIo) = durableIO {
        NetworkIos.withTable(networkIo) { table ->
            handle.access { checked(api.leynet_network_migrate(it, table)) }
        }
    }

    /**
     * Gracefully flush relays and stop sockets off the calling thread. Calls that
     * still wait on this network end with an error. Idempotent.
     */
    suspend fun shutdown() = withContext(Workers.ending) {
        handle.access { checked(api.leynet_network_shutdown(it)) }
    }

    suspend fun connectivity(peer: String, kind: ChannelKind = ChannelKind.MESSAGES) = withContext(Dispatchers.IO) {
        JSONObject(handle.access { n -> string { api.leynet_network_connectivity(n, peer.valid(), kind.ordinal.toByte(), it) } }).run {
            Connectivity(
                ConnectionState.valueOf(getString("state").uppercase()),
                getString("reason"),
                getString("action"),
                getBoolean("online"),
                getBoolean("relayed"),
                maybeUnsigned("latency_ms"),
                unsigned("path_revision"),
                unsigned("generation"),
                getInt("available_channels"),
                getInt("permitted_kinds"),
                getLong("rate_ceiling").toUInt(),
                getJSONObject("limits").run { PeerLimits(getInt("channel_kinds"), getLong("bytes_per_second").toUInt()) }
            )
        }
    }

    suspend fun setLimits(peer: String, limits: PeerLimits) = durableIO {
        require(limits.channelKinds in 0..255)
        handle.access {
            checked(api.leynet_network_peer_limits(it, peer.valid(), limits.channelKinds.toByte(), limits.bytesPerSecond.toInt()))
        }
    }

    suspend fun resumeSafe(timeoutMs: Int = 5000) = durableIO(Workers.waiting) {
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

    suspend fun pairVerified(code: String, device: NearbyDevice) =
        durableIO(Workers.waiting) { pairVerified(code, device.json().toString()) }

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

    suspend fun reconcile(peer: String, timeoutMs: Int = 15000) = withContext(Workers.waiting) {
        handle.access { checked(api.leynet_network_reconcile(it, peer.valid(), timeoutMs.duration())) }
    }

    suspend fun acceptAsync(): String = cancellableIO(::cancelInvite) { accept() }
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
            return durableIO(Workers.waiting) {
                string { api.leynet_approval_confirm(approval.value, threshold.toByte(), previous, it) }
            }
        } finally {
            approval.value?.let(api::leynet_approval_free)
        }
    }

    suspend fun pairAsync(code: String) = durableIO(Workers.waiting) { pair(code) }
    suspend fun pairPeer(code: String) = peer(pairAsync(code))
    fun peer(id: String) = Peer(this, id)

    /** Allow the given devices, or every present and future member if null. */
    suspend fun serve(name: String, allow: List<String>? = null): Service = openIO(Dispatchers.IO) {
        require(allow == null || allow.isNotEmpty() && allow.all { it.length == 16 && ',' !in it })
        handle.access { n ->
            Service(pointer { api.leynet_serve(n, name.valid(), allow?.joinToString(",")?.valid(), it) })
        }
    }

    suspend fun listen(name: String, allow: List<String>? = null): Listener = openIO(Dispatchers.IO) {
        require(allow == null || allow.isNotEmpty() && allow.all { it.length == 16 && ',' !in it })
        handle.access { n ->
            Listener(pointer { api.leynet_listener_open(n, name.valid(), allow?.joinToString(",")?.valid(), it) })
        }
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
                val keepGoing = coroutineScope {
                    val wait = async(Workers.waiting) {
                        val status = api.leynet_recovery_wait(cursor, intervalSeconds * 1000)
                        // The collector stopped it. Its own cancellation says so.
                        if (status == Status.EMPTY.ordinal || status == Status.CANCELLED.ordinal) return@async false
                        checked(status)
                        true
                    }
                    try {
                        wait.await()
                    } catch (e: CancellationException) {
                        api.leynet_recovery_cancel(cursor)
                        throw e
                    }
                }
                if (!keepGoing) break
            }
        } finally {
            api.leynet_recovery_watch_free(cursor)
        }
    }

    /** How this network is doing, in words and in fields. */
    suspend fun health(): Health = withContext(Dispatchers.IO) {
        JSONObject(handle.access { n -> string { api.leynet_network_health(n, it) } }).run {
            fun JSONObject.optional(name: String) = if (isNull(name)) null else unsigned(name)
            Health(
                HealthState.valueOf(getString("state").uppercase()),
                getString("summary"),
                getInt("devices"),
                getInt("online"),
                getInt("relayed"),
                getJSONObject("offline").run {
                    OfflineReadiness(
                        unsigned("window_seconds"),
                        optional("remaining_seconds"),
                        RestartReadiness.valueOf(getString("restart").uppercase()),
                        optional("saved_seconds_ago")
                    )
                },
                KeyProtection.valueOf(getString("key_protection").uppercase()),
                getJSONArray("notices").let { rows ->
                    List(rows.length()) {
                        rows.getJSONObject(it).run {
                            Notice(getString("code"), getString("title"), getString("detail"))
                        }
                    }
                }
            )
        }
    }

    suspend fun snapshotAsync(): NetworkSnapshot = withContext(Dispatchers.IO) {
        JSONObject(snapshot()).run {
            NetworkSnapshot(
                getString("id"),
                if (isNull("owner")) null else getBoolean("owner"),
                getBoolean("running"),
                getBoolean("reconnecting"),
                getBoolean("inviting"),
                unsigned("forwarded"),
                unsigned("dropped"),
                getJSONArray("peers").records {
                    PeerSnapshot(
                        it.getString("id"),
                        it.getString("name"),
                        it.getString("state"),
                        Access.valueOf(it.getString("access").uppercase()),
                        it.getBoolean("online"),
                        it.getBoolean("relayed"),
                        it.unsigned("path_revision"),
                        if (it.isNull("latency_ms")) null else it.unsigned("latency_ms")
                    )
                },
                getJSONObject("directory").run {
                    DirectoryStatus(
                        DirectoryState.valueOf(getString("state").uppercase()),
                        maybeUnsigned("remaining_seconds")
                    )
                }
            )
        }
    }

    suspend fun setPathPreferences(p: PathPreferences) = durableIO {
        require(p.allowed in 1..7 && p.metered in 0..7 && p.history in 16..4096)
        handle.access {
            checked(
                api.leynet_network_path_preferences(
                    it, p.allowed.toByte(), p.metered.toByte(),
                    p.lowPower.byte(), p.history, p.primary.toInt(), p.carrier.toInt(), p.direct.toInt()
                )
            )
        }
    }

    suspend fun updatePaths(policy: suspend (NetworkSnapshot) -> PathPreferences) =
        setPathPreferences(policy(snapshotAsync()))

    suspend fun lifecycleAsync(op: Lifecycle) = durableIO { lifecycle(op) }
    suspend fun channelAsync(
        peer: String,
        name: String,
        delivery: Delivery = Delivery.ORDERED,
        priority: Priority = Priority.NORMAL,
        expiryMs: Int = 0,
        passive: Boolean = false,
        timeoutMs: Int = 30000
    ) = openIO { channel(peer, name, delivery, priority, expiryMs, passive, timeoutMs) }

    suspend fun streamAsync(peer: String, name: String, stream: UInt) = openIO { stream(peer, name, stream) }
    suspend fun serviceAsync(peer: String, name: String) = openIO { service(peer, name) }
    suspend fun rpcAsync(peer: String, name: String, listen: Boolean = false, timeoutMs: Int = 30000) =
        openIO { rpc(peer, name, listen, timeoutMs) }
    suspend fun openGroupAsync(name: String, peers: List<String>) = openIO { openGroup(name, peers) }
    suspend fun broadcastAsync(name: String, peers: List<String>, directory: String, epoch: ULong = 0uL) =
        openIO(Dispatchers.IO) { broadcast(name, peers, directory, epoch) }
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
                val next = try {
                    pollRead(250, cursor::event)
                } catch (e: LeyNetException) {
                    if (e.status == Status.TIMEOUT) continue else throw e
                }
                emit(next)
                if (networkEvent(next).event == EventKind.SHUTDOWN) break
            }
        }
    }

    suspend fun inventory() = withContext(Dispatchers.IO) {
        inventoryFrom(handle.access { n -> string { api.leynet_network_inventory(n, it) } })
    }

    suspend fun resources() = withContext(Dispatchers.IO) {
        JSONArray(handle.access { n -> string { api.leynet_network_resources(n, it) } }).records { row ->
            row.run {
                ResourceUse(
                    ResourceKind.valueOf(getString("resource").uppercase()),
                    optional("peer"),
                    optional("topic"),
                    unsigned("used"),
                    unsigned("limit"),
                    getBoolean("saturated"),
                    getString("action")
                )
            }
        }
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
        durableIO {
            handle.access {
                checked(
                    api.leynet_network_conditions(
                        it, value.generation.toLong(), value.metered.toByte(), flags.toByte(),
                        weights[0].toByte(), weights[1].toByte(), weights[2].toByte(), value.channelKinds.toByte()
                    )
                )
            }
        }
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

    fun cancelInvite() = handle.signal { checked(api.leynet_network_cancel_invite(it)) }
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
        Diagnostics(
            getInt("channels_in_use"),
            getInt("channel_limit"),
            getBoolean("suspended"),
            getJSONArray("problems").records {
                OperationProblem(it.kind(), it.retry(), it.getString("resource"), it.getString("cause"), it.getString("action"))
            },
            getJSONArray("observations").records {
                Observation(
                    it.unsigned("sequence"),
                    it.unsigned("elapsed_ms"),
                    if (it.isNull("channel")) null else it.unsigned("channel"),
                    it.getString("cause"),
                    it.getString("guidance")
                )
            }
        )
    }

    fun pressure(): ResourcePressure = JSONObject(handle.access { n -> string { api.leynet_network_pressure(n, it) } }).run {
        val paths = getJSONObject("paths")
        ResourcePressure(
            getInt("active_channels"),
            getInt("channel_limit"),
            getInt("queued_writes"),
            getLong("in_flight_bytes"),
            getInt("write_limit_per_peer"),
            getInt("jobs"),
            getInt("job_limit"),
            getInt("blocked"),
            getInt("writer_streams"),
            PathUsage(paths.getInt("tracked"), paths.getInt("limit"), paths.unsigned("evictions")),
            getJSONObject("preferences").run {
                val costs = getJSONArray("costs")
                PathPreferences(
                    getInt("allowed"), getInt("metered"), getBoolean("low_power"), getInt("history"),
                    costs.getLong(0).toUInt(), costs.getLong(1).toUInt(), costs.getLong(2).toUInt()
                )
            },
            getJSONObject("conditions").run {
                val weights = getJSONArray("weights")
                NetworkConditions(
                    unsigned("generation"), getInt("metered"), getBoolean("low_battery"),
                    getBoolean("thermal_pressure"), getBoolean("background"), List(3) { weights.getInt(it) },
                    getInt("channel_kinds")
                )
            },
            getLong("rate_limit").toUInt(),
            getJSONObject("base_preferences").run {
                val costs = getJSONArray("costs")
                PathPreferences(
                    getInt("allowed"), getInt("metered"), getBoolean("low_power"), getInt("history"),
                    costs.getLong(0).toUInt(), costs.getLong(1).toUInt(), costs.getLong(2).toUInt()
                )
            }
        )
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
        JSONArray(unresolved()).records {
            UnresolvedOperation(
                it.getString("key"),
                it.kind(),
                it.retry(),
                it.getString("action"),
                if (it.isNull("epoch")) null else it.unsigned("epoch"),
                it.getBoolean("can_abandon"),
                it.getBoolean("can_retire")
            )
        }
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

    /** Inject a raw IP (layer=0) or Ethernet (layer=1) packet into the mesh. */
    fun inject(data: ByteArray, layer: Int = 0) {
        require(layer in 0..255)
        handle.access { checked(api.leynet_network_inject(it, layer.toByte(), data, data.size.toLong())) }
    }

    /** Read one queued packet as (layer, bytes), or return null if there is none. */
    fun readPacket(): Pair<Int, ByteArray>? = handle.access { n ->
        val layer = ByteByReference()
        val data = PointerByReference()
        val len = LongByReference()
        val status = api.leynet_network_read(n, layer, data, len)
        if (status == Status.EMPTY.ordinal) return@access null
        checked(status)
        try {
            val bytes = data.value?.getByteArray(0, Math.toIntExact(len.value)) ?: byteArrayOf()
            (layer.value.toInt() and 0xFF) to bytes
        } finally {
            data.value?.let { api.leynet_bytes_free(it, len.value) }
        }
    }

    fun channel(
        peer: String,
        name: String,
        delivery: Delivery = Delivery.ORDERED,
        priority: Priority = Priority.NORMAL,
        expiryMs: Int = 0,
        passive: Boolean = false,
        timeoutMs: Int = 30000
    ) = open(peer, name) {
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

    /** The device that owns this network, or null if this device owns it or has not joined one. */
    fun owner(): Peer? = handle.access { n ->
        val out = PointerByReference()
        val status = api.leynet_network_owner(n, out)
        if (status == Status.EMPTY.ordinal) return@access null
        checked(status)
        val ptr = checkNotNull(out.value)
        try {
            Peer(this, ptr.getString(0, "UTF-8"))
        } finally {
            api.leynet_string_free(ptr)
        }
    }

    internal fun <T> access(block: (Pointer) -> T) = handle.access(block)
    override fun close() = handle.close()

    companion object {
        fun version(): String = api.leynet_version().getString(0, "UTF-8")

        fun validateContactCard(card: String): Boolean =
            api.leynet_contact_validate(card.valid()) == Status.OK.ordinal

        suspend fun checkKeyStore(device: StaticKeys, salts: List<ByteArray> = emptyList()) =
            withContext(Dispatchers.IO) { Slots.checkSlots(device, salts) }

        fun invitation(code: String, svg: Boolean = false) = string(true) {
            api.leynet_code_format(code.valid(), if (svg) 2 else 1, it)
        }

        fun qrUnicode(code: String) = string(true) {
            api.leynet_code_format(code.valid(), 3, it)
        }

        fun statusName(status: Status): String =
            api.leynet_status_name(status.ordinal).getString(0, "UTF-8")
    }
}

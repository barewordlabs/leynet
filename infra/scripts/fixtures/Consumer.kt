import dev.bareword.leynet.*
import java.util.concurrent.CompletableFuture
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlin.concurrent.thread
import kotlinx.coroutines.withTimeout

// A JCA software slot for interoperability. A token provider can keep
// a non-exportable PrivateKey and perform the same KeyAgreement operation.
private class TestSlots : StaticKeys {
    private val generator = java.security.KeyPairGenerator.getInstance("X25519")
    private val root = generator.generateKeyPair()
    private val member = generator.generateKeyPair()
    private fun slot(salt: ByteArray?) = if (salt == null) root else member
    override fun publicKey(salt: ByteArray?): ByteArray =
        (slot(salt).public as java.security.interfaces.XECPublicKey).u.toByteArray().reversedArray().copyOf(32)
    override fun agree(salt: ByteArray?, publicKey: ByteArray, peer: ByteArray): ByteArray {
        check(publicKey.contentEquals(publicKey(salt)))
        val spec = java.security.spec.XECPublicKeySpec(java.security.spec.NamedParameterSpec.X25519,
            java.math.BigInteger(1, peer.reversedArray()))
        val exchange = javax.crypto.KeyAgreement.getInstance("X25519")
        exchange.init(slot(salt).private)
        exchange.doPhase(java.security.KeyFactory.getInstance("X25519").generatePublic(spec), true)
        return exchange.generateSecret()
    }
}

private class TestStore : ProfileStore {
    @Volatile private var record: ByteArray? = null
    @Volatile private var directory: ByteArray? = null
    // Return empty ByteArray(0) when unset to verify empty arrays are treated as absent.
    override fun load() = record?.clone() ?: ByteArray(0)
    override fun commit(profile: ByteArray) { record = profile.clone() }
    override fun loadDirectory() = directory?.clone() ?: ByteArray(0)
    override fun commitDirectory(directory: ByteArray) { this.directory = directory.clone() }
}

private class TestNetworkIo : NetworkIo {
    override fun isValid() = true
    override fun resolve(host: String, port: Int): List<String> = emptyList()
    override fun bindUdp(localAddress: String) = -1L
    override fun connectTcp(remoteAddress: String, timeoutMs: Int) = -1L
    override fun localIpv4() = "127.0.0.1"
}

private class FaultySlots(private val zeroKey: Boolean) : StaticKeys {
    override fun publicKey(salt: ByteArray?): ByteArray =
        if (zeroKey) ByteArray(32) else throw IllegalStateException("hsm fault")
    override fun agree(salt: ByteArray?, publicKey: ByteArray, peer: ByteArray): ByteArray =
        throw IllegalStateException("agree fault")
}

private class FaultyStore(
    private val failLoad: Boolean,
    @Volatile var failCommit: Boolean
) : ProfileStore {
    @Volatile private var data: ByteArray? = null
    override fun load(): ByteArray? {
        if (failLoad) throw IllegalStateException("load fault")
        return data?.clone()
    }
    override fun commit(profile: ByteArray) {
        if (failCommit) throw IllegalStateException("commit fault")
        data = profile.clone()
    }
}

private suspend fun verifyHostAndAdversarialCallbacks() = coroutineScope {
    // 1) Lower-level Host packet ABI round-trip and fail-closed rejection.
    val secret = ByteArray(32) { 81 }
    val encoded = Host(secret).use { host ->
        val profiles = host.profilesJson()
        check(profiles.contains("\"format_version\":1"))
        Host(secret, profilesJson = profiles).use { reopened ->
            check(reopened.profilesJson() == profiles)
            reopened.start("{\"port\":0}")
            check(reopened.snapshotJson().contains("\"id\""))
            check(reopened.readPacket() == null)
            val badLayer = runCatching { reopened.inject(ByteArray(4), 99) }.exceptionOrNull() as? LeyNetException
            check(badLayer?.status == Status.INVALID_ARGUMENT)
            reopened.stop()
        }
        profiles
    }
    for (bad in listOf(encoded.replace("\"format_version\":1", "\"format_version\":200"), "[]")) {
        val err = runCatching { Host(secret, profilesJson = bad) }.exceptionOrNull() as? LeyNetException
        check(err?.status == Status.CONFIGURATION)
    }
    check(runCatching { Host(secret, configJson = "{\"local_discovery\":false}\u0000junk") }.isFailure)

    // 2) Fault-injecting StaticKeys (all-zero and throwing) fail closed cleanly.
    check(runCatching { Network.checkKeyStore(FaultySlots(true)) }.isFailure)
    check(runCatching { Network.checkKeyStore(FaultySlots(false)) }.isFailure)

    // 3) Fault-injecting ProfileStore failing load() fails creation cleanly.
    val loadErr = runCatching {
        Network(
            ByteArray(32) { 71 },
            "org.example.kotlin.adv.load",
            extensions = NetworkExtensions(FaultyStore(failLoad = true, failCommit = false)),
            config = "{\"local_discovery\":false}"
        )
    }.exceptionOrNull() as? LeyNetException
    check(loadErr?.status == Status.UNAVAILABLE)

    // 4) Failing commit() fences durable profile mutations without leaking or crashing.
    val faulty = FaultyStore(failLoad = false, failCommit = false)
    Network(
        ByteArray(32) { 72 },
        "org.example.kotlin.adv.commit",
        extensions = NetworkExtensions(faulty),
        config = "{\"local_discovery\":false}"
    ).use { owner ->
        Network(
            ByteArray(32) { 73 },
            "org.example.kotlin.adv.commit",
            config = "{\"local_discovery\":false}"
        ).use { guest ->
            val code = owner.invite()
            val accepted = async(Dispatchers.IO) { owner.acceptAsync() }
            guest.pairPeer(code)
            val guestId = accepted.await()
            faulty.failCommit = true
            val commitErr = runCatching { owner.setMember(guestId, "Fenced", Access.FULL) }.exceptionOrNull() as? LeyNetException
            check(commitErr?.status == Status.UNAVAILABLE || commitErr?.status == Status.DELIVERY_UNCERTAIN)
            owner.shutdown()
            guest.shutdown()
        }
    }
}

// Closing stops a call that would otherwise wait for minutes, and a cancelled
// coroutine can still stop its own call while close() waits for it.
private suspend fun closesWhileBusy() = coroutineScope {
    val net = Network(ByteArray(32) { 94 }, "org.example.closing")
    net.invite()
    val waiting = async(Dispatchers.IO) { runCatching { net.accept() } }
    delay(300)
    val closing = thread(isDaemon = true) { net.close() }
    closing.join(15_000)
    check(!closing.isAlive) { "close() waits for a call that nobody stops" }
    check(waiting.await().isFailure && runCatching { net.snapshot() }.isFailure)
}

// More calls wait here than Dispatchers.IO has threads. They may not hold up a
// short call, or the one that ends them.
private suspend fun waitingCallsHoldUpNobody() = coroutineScope {
    val net = Network(ByteArray(32) { 95 }, "org.example.waiting", config = "{\"local_discovery\":false}")
    net.invite()
    val waiting = List(80) { async { runCatching { net.acceptAsync() } } }
    delay(300)
    val ending = thread(isDaemon = true) {
        runBlocking {
            runCatching { net.forgetAsync("0123456789abcdef") }
            net.shutdown()
        }
    }
    ending.join(15_000)
    check(!ending.isAlive) { "a call waits behind those that wait for a device" }
    check(waiting.all { it.await().isFailure })
    net.close()
}

// A send without a limit waits for a device however long it is away. Closing the
// channel or the group ends it, and does not wait for it.
private suspend fun closingEndsWaitingCalls() = coroutineScope {
    val config = "{\"local_discovery\":false}"
    val owner = Network(ByteArray(32) { 96 }, "org.example.away", config = config)
    val guest = Network(ByteArray(32) { 97 }, "org.example.away", config = config)
    val code = owner.invite()
    val accepted = async { owner.acceptAsync() }
    val ownerId = guest.pairPeer(code).id
    val far = listOf("away", "news").map { async { guest.channelAsync(ownerId, it) } }
    val guestId = accepted.await()
    val near = owner.channelAsync(guestId, "away")
    val group = owner.openGroupAsync("news", listOf(guestId))
    val asleep = far.map { it.await() }
    owner.stageAsync("later", "news", listOf(guestId), "are you there?".toByteArray())
    guest.shutdown()
    // Until the channel has noticed, a message can still set out.
    while (near.channelStatistics().ready) delay(5)
    near.queue("are you there?".toByteArray())
    val waiting = listOf(
        async { runCatching { near.sendAsync("hello?".toByteArray(), timeoutMs = 0) } },
        async { runCatching { near.flushAsync() } },
        async { runCatching { near.receiveAsync(600_000) } },
        async { runCatching { group.sendAsync("hello?".toByteArray()) } },
        async { runCatching { group.deliverAsync(owner, "later") } }
    )
    delay(300)
    val closing = thread(isDaemon = true) {
        near.close()
        group.close()
    }
    closing.join(15_000)
    val closed = !closing.isAlive
    // Ends the calls in any case, so that a failure can be reported.
    owner.shutdown()
    check(closed) { "close() waits for a device that is away" }
    check(waiting.all { it.await().isFailure })
    asleep.forEach { it.close() }
    owner.close()
    guest.close()
}

fun main(args: Array<String>) = runBlocking {
    // First of all: once the library is loaded, JNA has the right encoding anyway.
    val folder = Files.createTempDirectory("leynet-").resolve("caf\u00e9")
    Network(ByteArray(32) { 91 }, "org.example.folder", directory = folder.toString()).close()
    check(Files.isDirectory(folder)) { "the folder's name was changed" }
    verifyHostAndAdversarialCallbacks()
    closesWhileBusy()
    waitingCallsHoldUpNobody()
    closingEndsWaitingCalls()
    val badConfig = runCatching {
        Network(ByteArray(32) { 92 }, "org.example.badcfg", config = "{\"unknown_option\":1}")
    }.exceptionOrNull() as? LeyNetException
    check(badConfig?.status == Status.CONFIGURATION && badConfig.detail.contains("unknown_option"))
    check(Network.statusName(Status.CONFIGURATION) == "configuration")
    check(Network.version() == "leynet/v1")
    check(!Network.validateContactCard("lyn1-not-a-valid-card"))
    check(!Network.validateContactCard(""))
    val unwrapped = runCatching {
        Network(ByteArray(32) { 92 }, "org.example.wrapped", requiring = KeyProtection.WRAPPED)
    }.exceptionOrNull() as? LeyNetException
    check(unwrapped?.status == Status.DENIED && unwrapped.detail.isNotEmpty())
    Network(ByteArray(32) { 92 }, "org.example.wrapped", requiring = KeyProtection.WRAPPED, wrapped = true).use { wrapped ->
        check(wrapped.health().keyProtection == KeyProtection.WRAPPED)
        wrapped.shutdown()
        wrapped.shutdown()
    }
    Network(ByteArray(32) { 93 }, "org.example.io", config = "{\"local_discovery\":false}", networkIo = TestNetworkIo()).use { ioNet ->
        check(Network.validateContactCard(ioNet.contactCard()))
        val offlineRead = runCatching { ioNet.readPacket() }.exceptionOrNull() as? LeyNetException
        check(offlineRead?.status == Status.STATE)
        val badInject = runCatching { ioNet.inject(ByteArray(0), 1) }.exceptionOrNull() as? LeyNetException
        check(badInject?.status == Status.INVALID_ARGUMENT)
        ioNet.migrate(TestNetworkIo())
        ioNet.shutdown()
    }
    Network(ByteArray(32) { 92 }, "org.example.observers").use { net ->
        val loaded = com.sun.jna.NativeLibrary.getInstance("leynet_ffi",
            mapOf(com.sun.jna.Library.OPTION_STRING_ENCODING to "UTF-8"))
        check(Files.isSameFile(loaded.file.toPath(), Path.of(args[2])))
        check(Files.isSameFile(Path.of(Network::class.java.protectionDomain.codeSource.location.toURI()), Path.of(args[3])))
        // UNDISPATCHED runs to the first poll, so every cursor is attached before suspension.
        val cancelled = async(start = CoroutineStart.UNDISPATCHED) { net.networkEvents().take(1).toList() }
        cancelled.cancelAndJoin()
        val idle = async(start = CoroutineStart.UNDISPATCHED) { net.eventSubscription().use { it.nextAsync(30000) } }
        kotlinx.coroutines.delay(25)
        withTimeout(2000) { idle.cancelAndJoin() }
        val ready = kotlinx.coroutines.CompletableDeferred<Unit>()
        val sleeper = async { net.recoveryPasses(86400).onEach { ready.complete(Unit) }.take(2).toList() }
        withTimeout(2000) { ready.await() }
        kotlinx.coroutines.delay(50)
        withTimeout(2000) { sleeper.cancelAndJoin() }
        val observers = List(2) {
            async(start = CoroutineStart.UNDISPATCHED) { net.networkEvents().take(2).toList() }
        }
        net.lifecycleAsync(Lifecycle.SUSPEND)
        net.lifecycleAsync(Lifecycle.RESUME)
        withTimeout(5000) {
            for (observer in observers) {
                check(observer.await().map { it.event } == listOf(EventKind.SUSPENDED, EventKind.RESUMED))
            }
        }
    }
    val store = TestStore()
    Network(ByteArray(32) { 91 }, "org.example.kotlin",
            extensions = NetworkExtensions(store) { _, name, _ -> name != "forbidden" }, profile = DeploymentProfile.MOBILE).use { a ->
        val slots = TestSlots()
        Network.checkKeyStore(slots, listOf(ByteArray(16) { 1 }))
        val aliased = runCatching {
            Network.checkKeyStore(slots, listOf(ByteArray(16) { 1 }, ByteArray(16) { 2 }))
        }.exceptionOrNull()
        check((aliased as? LeyNetException)?.status == Status.CONFIGURATION)
        Network(slots, "org.example.kotlin", extensions = NetworkExtensions(allow = { _, _, _ -> true })).use { b ->
            b.setOnDemand(true)
            val events = a.eventSubscription()
            val rawCode = a.invite()
            check(Network.qrUnicode(rawCode).isNotEmpty())
            val link = Network.invitation(rawCode)
            val accepted = async { a.acceptAsync { it.access == Access.SERVICES && it.card.startsWith("lyn1-") } }
            val remote = b.pairPeer(link)
            val owner = remote.id
            val guest = accepted.await()
            check(a.owner() == null && b.owner()?.id == owner)
            check(a.pendingEnrollments() == "[]")
            a.reconcile(guest)
            check(events.use { it.nextAsync() }.peer == guest && a.pendingDevices().isEmpty())
            check(store.load().isNotEmpty())
            check(a.snapshotAsync().directory.state == DirectoryState.CURRENT)
            a.health().run {
                check(state == HealthState.READY && offline.restart == RestartReadiness.NOT_APPLICABLE)
                check(summary.isNotEmpty() && keyProtection.ordinal <= KeyProtection.HARDWARE.ordinal)
            }
            a.setLimits(guest, PeerLimits(254, 32768u))
            val restricted = a.peer(guest).connectivity()
            check(restricted.state == ConnectionState.PAUSED && restricted.limits.bytesPerSecond == 32768u)
            a.setLimits(guest, PeerLimits())
            val denied = runCatching { a.peer(guest).channel("forbidden", timeoutMs = 500) }.exceptionOrNull()
            check((denied as? LeyNetException)?.status == Status.DENIED)
            check(a.discover { emptyList() }.isEmpty())
            a.stageAsync("automatic", "auto", listOf(guest), byteArrayOf(8))
            // A counter that survives. A repeated command is answered, not applied.
            coroutineScope {
                a.serve("counter").use { server ->
                    val cancelledAccept = async(start = CoroutineStart.UNDISPATCHED) { server.acceptAsync(30000) }
                    kotlinx.coroutines.delay(50)
                    withTimeout(2000) { cancelledAccept.cancelAndJoin() }
                    val firstRequest = async { server.acceptAsync() }
                    b.rpcAsync(owner, "counter").use { client ->
                    val folder = args[1] + ".state"
                    val states = listOf(1 to true, 1 to false, 2 to true).map { (sequence, isNew) ->
                        val sent = async { client.commitReceipt(sequence.toULong(), byteArrayOf(sequence.toByte())) }
                        (if (sequence == 1 && isNew) firstRequest.await() else server.acceptAsync()).use { call ->
                            check(call.caller() == guest)
                            check(isNew == call.apply(folder) { state, command ->
                                byteArrayOf((state.firstOrNull() ?: 0).plus(command[0]).toByte())
                            })
                        }
                        sent.await().stateSha256
                    }
                    check(states[0] == states[1] && states[1] != states[2])
                } }
            }
            check(runCatching {
                Network(ByteArray(32) { 9 }, "org.example.weak", requiring = KeyProtection.HARDWARE)
            }.isFailure)
            b.listen("auto", listOf(owner)).use { listener ->
                val waiting = async(start = CoroutineStart.UNDISPATCHED) { listener.accept() }
                kotlinx.coroutines.delay(25)
                withTimeout(2000) { waiting.cancelAndJoin() }
                val open = async { listener.accept() }
                a.setLimits(guest, PeerLimits(254))
                val outcomes = withTimeout(10000) {
                    a.recoveryPasses(86400).onEach { pass ->
                        if (pass.single().outcome == RecoveryOutcome.DEFERRED) a.setLimits(guest, PeerLimits())
                    }.take(2).toList().map { it.single().outcome }
                }
                check(outcomes == listOf(RecoveryOutcome.DEFERRED, RecoveryOutcome.COMPLETED))
                open.await().use {
                    check(it.peerId == owner && it.receiveAsync().second.contentEquals(byteArrayOf(8)))
                }
            }
            a.retireAsync("automatic")
            check(a.exportTelemetry(0uL) { } > 0uL)
            a.bindDevice(guest, "editor", true)
            check(a.devices("editor") == "[\"$guest\"]")
            check(a.devicesFor("editor") == listOf(guest) && a.accountPeer("editor") == guest)
            check(a.contactCard().startsWith("lyn1-") && a.diagnosticReport().channelLimit == a.pressure().channelLimit)
            check(a.readPacket() == null)
            val badLayer = runCatching { a.inject(ByteArray(16), 99) }.exceptionOrNull() as? LeyNetException
            check(badLayer?.status == Status.INVALID_ARGUMENT)
            val policy = PathPreferences(metered = 2, lowPower = true, history = 48, carrier = 500u)
            a.updatePaths { view ->
                check(view.running && view.peers.any { it.id == guest })
                policy
            }
            check(a.pressure().preferences == policy)
            check(runCatching { a.setPathPreferences(PathPreferences(allowed = 0)) }.isFailure)
            check(a.pressure().preferences == policy)
            a.setPathPreferences(PathPreferences())
            a.adapt { _, rows ->
                check(rows.any { it.resource == ResourceKind.JOBS })
                NetworkConditions(2uL, lowBattery = true, weights = listOf(1, 2, 8))
            }
            check(a.pressure().preferences.lowPower && a.pressure().conditions.weights.last() == 8)
            a.setConditions(NetworkConditions(3uL))
            a.setInterests(emptyList())
            b.setRateLimit(1048576)
            val topicDir = Files.createTempDirectory("leynet-topic")
            try {
                a.broadcastAsync("changes", listOf(guest), topicDir.toString()).use { topic ->
                    b.subscribeAsync("changes", owner).use { log ->
                        check(runCatching { topic.advanceAsync(listOf("0000000000000000")) }.isFailure)
                        check(topic.progress().epoch == 0uL)
                        val pos = log.sendAsync(byteArrayOf(42), "edits")
                        val row = checkNotNull(log.nextAsync())
                        check(row.position == pos && row.sequence == 1uL && row.author == guest && row.bytes.contentEquals(byteArrayOf(42)))
                        check(topic.progress().lag[guest] == 1uL)
                        check(runCatching { topic.advance(listOf(guest)) }.isFailure)
                        log.acknowledgeAsync(pos)
                        check(log.next() == null && b.unresolved() == "[]")
                        check(b.pressure().writerStreams == 1 && b.pressure().jobs == 0)
                        check(b.inventory().writers.single().operation == OperationKind.BROADCAST)
                        check(topic.advanceAsync(listOf(guest), 4) == 1uL)
                        topic.evict(guest)
                        check(topic.progress().lag.isEmpty())
                    }
                }
            } finally { topicDir.toFile().deleteRecursively() }
            b.setRateLimit(0)
            val subscriber = CompletableFuture.supplyAsync { b.channel(owner, "updates", passive = true) }
            a.openGroupAsync("updates", listOf(guest)).use { group ->
                subscriber.get().use { rx ->
                    a.stageAsync("pending", "updates", listOf(guest), byteArrayOf(9))
                    check(a.unresolvedOperations().any { it.key == "pending" && it.canAbandon && !it.canRetire && it.retry == RetryStrategy.RESUME })
                    check(a.deliveryReceipt("pending").recipients[guest] == RecipientState.PENDING)
                    check(a.unresolved().contains("pending") && a.receipt("pending").contains("pending"))
                    check(group.deliverAsync(a, "pending").recipients[guest] == RecipientState.ACKNOWLEDGED)
                    check(rx.receiveAsync().second.contentEquals(byteArrayOf(9)))
                    check(a.inventory().items.any { it.key == "pending" && it.details.name == "updates" && it.canArchive })
                    a.setArchiveLimit(4)
                    a.archive("pending")
                    check(a.inventory().items.any { it.state == WorkState.ARCHIVED && it.details.recipients[guest] == RecipientState.ACKNOWLEDGED })
                    a.retireAsync("pending")
                    a.stageAsync("discard", "updates", listOf(guest), byteArrayOf(11))
                    a.abandon("discard")
                    check(a.unresolvedOperations().isEmpty())
                    check(group.sendAsync(byteArrayOf(8)).recipients[guest] == RecipientState.ACKNOWLEDGED)
                    check(rx.receive().second.contentEquals(byteArrayOf(8)))
                }
            }
            check(a.revoked() == "[]" && !a.diagnostics().contains(guest) && a.diagnostics().contains("ready"))
            val passive = async { a.channelAsync(guest, "documents", passive = true) }
            b.channelAsync(owner, "documents").use { sender ->
                passive.await().use { receiver ->
                    val data = ByteArray(65536) { it.toByte() }
                    sender.send(data, 12)
                    val (stream, bytes) = receiver.receive()
                    check(stream == 12 && bytes.contentEquals(data))
                    check(receiver.channelStatistics().state == ChannelState.READY)
                    sender.send(byteArrayOf(), timeoutMs = 3000)
                    check(receiver.receive().second.isEmpty())
                    // Queue ahead of the reader, then confirm everything at once.
                    val sending = async {
                        repeat(100) { sender.queueAsync(byteArrayOf(it.toByte())) }
                        sender.flushAsync(10000)
                    }
                    repeat(100) { check(receiver.receiveAsync().second.single() == it.toByte()) }
                    sending.await()
                }
            }
            val listener = async { a.rpcAsync(guest, "pages", listen = true) }
            b.rpcAsync(owner, "pages").use { client ->
                listener.await().use { server ->
                    client.callAsync(byteArrayOf(6)).use { responses ->
                        server.acceptAsync().use { request ->
                            check(request.next()!!.contentEquals(byteArrayOf(6)))
                            repeat(16) { request.chunkAsync(byteArrayOf(it.toByte())) }
                            request.finishAsync()
                        }
                        check(responses.replies().toList().map { it.single().toInt() } == (0..15).toList())
                    }
                }
            }
            val file = CompletableFuture.supplyAsync { Transfer().use { runBlocking { it.job(a, guest, "archive", args[1], "incoming", 10485760) } } }
            val sent = Transfer().use { it.job(b, owner, "archive", args[0], "outgoing") }
            val stored = file.get()
            Transfer().use {
                val reopened = it.reopen(a, "incoming", args[1])
                check(reopened.bytes == stored.bytes && reopened.sha256.contentEquals(stored.sha256))
                check(runCatching { it.reopen(a, "incoming", args[0]) }.isFailure)
            }
            a.archive("incoming")
            val receipt = a.inventory().items.single { it.key == "incoming" }
            check(receipt.state == WorkState.ARCHIVED && receipt.operation == OperationKind.TRANSFER)
            check(receipt.details.peer == guest && receipt.details.receiveLimit == 10485760uL)
            check(receipt.details.sha256?.length == 64 && receipt.details.bytes == stored.bytes.toULong())
            a.retireAsync("incoming")
            val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(Path.of(args[0])))
            check(sent.sha256.contentEquals(digest) && stored.sha256.contentEquals(digest))
            check(Files.mismatch(Path.of(args[0]), Path.of(args[1])) == -1L)
            b.eventSubscription().use { first ->
                b.eventSubscription().use { second ->
                    b.lifecycleAsync(Lifecycle.SUSPEND)
                    b.lifecycleAsync(Lifecycle.RESUME)
                    for (expected in listOf(EventKind.SUSPENDED, EventKind.RESUMED)) {
                        for (cursor in listOf(first, second)) {
                            var event = cursor.nextAsync()
                            while (event.event == EventKind.CHANNEL) event = cursor.nextAsync()
                            check(event.event == expected)
                        }
                    }
                }
            }
        }
    }
    // No sleep or retry between close and the next bind to the saved port.
    repeat(12) {
        Network(ByteArray(32) { 91 }, "org.example.kotlin", extensions = NetworkExtensions(store)).use { reopened ->
            val editor = reopened.devicesFor("editor").single()
            check(reopened.snapshotAsync().peers.single().id == editor)
        }
    }
    println("Kotlin JVM pairing, adapters, recovery, stream labels, deadlines, file receipt and lifecycle passed")
}

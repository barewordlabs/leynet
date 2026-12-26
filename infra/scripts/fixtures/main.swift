import Foundation
import CryptoKit
import Security

let key = Data(repeating: 81, count: 32)
do {
    let host = try LeyNetHostHandle(secret32: key)
    let encoded = try host.profilesJSON()
    let value = try JSONSerialization.jsonObject(with: Data(encoded.utf8)) as? [String: Any]
    precondition(value?["format_version"] as? Int == 1)
    let reopened = try LeyNetHostHandle(secret32: key, profilesJSON: encoded)
    let again = try reopened.profilesJSON()
    precondition(again == encoded)
    let future = encoded.replacingOccurrences(of: #""format_version":1"#, with: #""format_version":200"#)
    for refused in [future, "[]"] {
        do {
            _ = try LeyNetHostHandle(secret32: key, profilesJSON: refused)
            fatalError("accepted an unknown profile format")
        } catch LeyNetError.configuration {}
    }
    do {
        _ = try LeyNetHostHandle(secret32: key, configJSON: "{\"local_discovery\":false}\0trailing")
        fatalError("accepted embedded NUL in configJSON")
    } catch LeyNetError.invalidArgument {}
    precondition(!LeyNetHostHandle.validateContactCard("lyn1-\(String(repeating: "0", count: 64))\0junk"))
}
print("Swift profile round trip and rejection passed")

// Software fixture with exactly one managed profile, no device access.
final class TestKeys: LeyNetStaticKeys {
    let root = Curve25519.KeyAgreement.PrivateKey()
    let member = Curve25519.KeyAgreement.PrivateKey()
    func publicKey(salt: Data?) throws -> Data {
        (salt == nil ? root : member).publicKey.rawRepresentation
    }
    func agree(salt: Data?, publicKey: Data, peer: Data, into output: UnsafeMutableRawBufferPointer) throws {
        let key = salt == nil ? root : member
        guard key.publicKey.rawRepresentation == publicKey else { throw LeyNetError.authentication }
        let remote = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peer)
        let shared = try key.sharedSecretFromKeyAgreement(with: remote)
        shared.withUnsafeBytes { output.copyMemory(from: $0) }
    }
}

func verifyRecovery(_ a: LeyNetNetworkHandle, _ b: LeyNetNetworkHandle,
                    _ first: String, _ second: String) async throws {
    try await a.bindDevice(second, account: "editor", delegate: true)
    let editors = try a.devices("editor")
    let resolved = try a.accountPeer("editor")
    let policy = PathPreferences(metered: 2, lowPower: true, history: 48, carrier: 500)
    try await a.updatePaths { view in
        precondition(view.running && view.peers.contains { $0.id == second })
        return policy
    }
    let pressure = try a.pressure()
    precondition(pressure.preferences == policy)
    try await a.setPathPreferences(PathPreferences())
    try await a.adapt { original, rows in
        precondition(rows.contains { $0.resource == .jobs })
        return NetworkConditions(generation: 2, thermalPressure: true, weights: [1, 2, 8])
    }
    let reduced = try a.pressure()
    precondition(reduced.conditions.thermalPressure && reduced.preferences.history == 32)
    do {
        try await a.setPathPreferences(PathPreferences(history: 4097))
        preconditionFailure()
    } catch LeyNetError.configuration {}
    try await a.setConditions(NetworkConditions(generation: 3))
    let report = try a.diagnostics()
    precondition(editors == [second] && resolved == second && pressure.channelLimit == report.channelLimit)
    try await a.setInterests([])
    try await verifyTopic(a, b, first, second)
    try await verifyPublication(a, b, first, second)
}

func verifyTopic(_ a: LeyNetNetworkHandle, _ b: LeyNetNetworkHandle,
                 _ first: String, _ second: String) async throws {
    try b.setRateLimit(1048576)
    let topicDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: topicDir) }
    let topic = try await a.broadcast("changes", peers: [second], directory: topicDir)
    let log = try await b.subscribe("changes", owner: first)
    let pos = try await log.send(Data([42]), writer: "edits")
    let row = try await log.next()
    precondition(row?.author == second && row?.data == Data([42]) && row?.position == pos && row?.sequence == 1)
    let lag = try await topic.lag()
    precondition(lag.epoch == 0 && lag.position == 1 && lag.lag[second] == 1)
    do {
        _ = try await topic.advance(peers: [second])
        fatalError("changed membership before acknowledgement")
    } catch LeyNetError.state {}
    try await log.acknowledge(pos)
    let empty = try await log.next()
    let unresolved = try await b.unresolved()
    precondition(empty == nil && unresolved.isEmpty)
    let writers = try await b.inventory().writers
    precondition(writers.count == 1 && writers[0].peer == first && writers[0].operation == .broadcast)
    let epoch = try await topic.advance(peers: [second], history: 4)
    let reset = try await topic.lag()
    precondition(epoch == 1 && reset.position == 0 && reset.epoch == epoch)
    try await topic.evict(second)
    let after = try await topic.lag()
    let clientPressure = try b.pressure()
    precondition(after.lag.isEmpty && clientPressure.writerStreams == 1 && clientPressure.jobs == 0)
    withExtendedLifetime(topic) {}
    try b.setRateLimit(0)
}

func verifyPublication(_ a: LeyNetNetworkHandle, _ b: LeyNetNetworkHandle,
                       _ first: String, _ second: String) async throws {
    async let subscriber = b.connect("updates", peer: first, passive: true)
    let group = try await a.openGroup("updates", peers: [second])
    let subscription = try await subscriber
    let groupReceipt = try await group.send(Data([8]))
    let received = try await subscription.receive()
    precondition(groupReceipt.recipients[second] == .acknowledged && received.data == Data([8]))
    try await a.stagePublication("updates", peers: [second], data: Data([9]), key: "changes")
    let jobs = try await a.unresolved()
    let receipt = try await a.receipt(key: "changes")
    precondition(jobs.contains { $0.key == "changes" && $0.canAbandon && !$0.canRetire && $0.kind == .publication && $0.retryStrategy == .resume } && receipt.recipients[second] == .pending)
    _ = try await group.deliver(key: "changes")
    var messages = subscription.messages.makeAsyncIterator()
    let message = try await messages.next()
    precondition(message?.data == Data([9]))
    let complete = try await a.inventory()
    precondition(complete.items.contains { $0.key == "changes" && $0.details.name == "updates" && $0.canArchive })
    try await a.setArchiveLimit(4)
    try await a.archive(key: "changes")
    let archived = try await a.inventory()
    precondition(archived.items.contains { $0.state == .archived && $0.details.recipients[second] == .acknowledged })
    try await a.retire(key: "changes")
    try await a.stagePublication("updates", peers: [second], data: Data([10]), key: "discard")
    try await a.abandon(key: "discard")
    let remaining = try await a.unresolved()
    precondition(remaining.isEmpty)
}

final class AppStore: LeyNetProfileStore, @unchecked Sendable {
    private let lock = NSLock()
    private var record: Data?
    private var directory: Data?
    func load() -> Data? {
        lock.lock()
        defer { lock.unlock() }
        // Return empty Data() when unset to prove empty buffers are treated as absent.
        return record ?? Data()
    }
    func commit(_ profile: Data) {
        lock.lock()
        defer { lock.unlock() }
        record = profile
    }
    func loadDirectory() -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return directory ?? Data()
    }
    func commitDirectory(_ data: Data) {
        lock.lock()
        defer { lock.unlock() }
        directory = data
    }
}

func verifyAdapters(_ a: LeyNetNetworkHandle, _ b: LeyNetNetworkHandle,
                    _ first: String, _ second: String) async throws {
    try await a.setLimits(PeerLimits(channelKinds: ~ChannelKind.messages.mask, bytesPerSecond: 32768), peer: second)
    let restricted = try await a.connectivity(peer: second)
    precondition(restricted.state == .paused && restricted.limits.bytesPerSecond == 32768)
    try await a.setLimits(PeerLimits(), peer: second)
    do {
        _ = try await a.connect("forbidden", peer: second, timeoutMilliseconds: 500)
        preconditionFailure()
    } catch LeyNetError.denied {}
    _ = try await a.discover(using: { [] })
    try await a.stagePublication("auto", peers: [second], data: Data([8]), key: "automatic")
    let openListener = try await b.listen("open-default")
    withExtendedLifetime(openListener) {}
    let listener = try await b.listen("auto", allow: [first])
    do {
        _ = try await listener.accept(timeoutMilliseconds: 30)
        preconditionFailure()
    } catch LeyNetError.timeout {}
    async let inbound = listener.accept()
    enum Stop: Error { case done }
    try await a.setLimits(PeerLimits(channelKinds: 254), peer: second)
    var passes = 0
    do {
        try await a.maintain(intervalSeconds: 86400) { results in
            passes += 1
            precondition(results.count == 1)
            if passes == 1 {
                precondition(results[0].outcome == .deferred)
                try await a.setLimits(PeerLimits(), peer: second)
            } else {
                precondition(results[0].outcome == .completed)
                throw Stop.done
            }
        }
    } catch Stop.done {}
    precondition(passes == 2)
    let channel = try await inbound
    let from = try channel.peerID
    precondition(from == first)
    let message = try await channel.receive()
    precondition(message.data == Data([8]))
    try await a.retire(key: "automatic")
    let sleeper = Task {
        try await a.maintain(intervalSeconds: 86400) { results in precondition(results.isEmpty) }
    }
    try await Task.sleep(nanoseconds: 100_000_000)
    sleeper.cancel()
    do {
        try await sleeper.value
        preconditionFailure()
    } catch is CancellationError {}
    let seq = try await a.exportTelemetry(after: 0) { _ in }
    precondition(seq > 0)
}

final class TestNetworkIo: LeyNetNetworkIo, @unchecked Sendable {
    var isValid: Bool { true }
    func resolve(host: String, port: UInt16) throws -> [String] { throw LeyNetError.unavailable }
    func bindUDP(localAddress: String) throws -> Int32 { throw LeyNetError.unavailable }
    func connectTCP(remoteAddress: String, timeoutMilliseconds: UInt32) throws -> Int32 { throw LeyNetError.unavailable }
    func localIPv4() -> String? { "127.0.0.1" }
}

final class FaultyKeys: LeyNetStaticKeys, @unchecked Sendable {
    enum Mode { case zeroKey, throwing }
    let mode: Mode
    init(_ mode: Mode) { self.mode = mode }
    func publicKey(salt: Data?) throws -> Data {
        switch mode {
        case .zeroKey: return Data(repeating: 0, count: 32)
        case .throwing: throw LeyNetError.unavailable
        }
    }
    func agree(salt: Data?, publicKey: Data, peer: Data, into output: UnsafeMutableRawBufferPointer) throws {
        throw LeyNetError.unavailable
    }
}

final class FaultyStore: LeyNetProfileStore, @unchecked Sendable {
    private let lock = NSLock()
    private var failLoad: Bool
    private var failCommit: Bool
    private var data: Data?
    init(failLoad: Bool, failCommit: Bool) {
        self.failLoad = failLoad
        self.failCommit = failCommit
    }
    func setFailCommit(_ flag: Bool) {
        lock.lock()
        defer { lock.unlock() }
        failCommit = flag
    }
    func load() throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        if failLoad { throw LeyNetError.unavailable }
        return data
    }
    func commit(_ profile: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        if failCommit { throw LeyNetError.unavailable }
        data = profile
    }
}

func verifyAdversarialCallbacks() async throws {
    // 1) Fault-injecting KeyStore (all-zero public key & throwing) must fail closed.
    do {
        try await LeyNetNetworkHandle.checkKeyStore(FaultyKeys(.zeroKey))
        fatalError("accepted all-zero key store")
    } catch is LeyNetError {}
    do {
        try await LeyNetNetworkHandle.checkKeyStore(FaultyKeys(.throwing))
        fatalError("accepted throwing key store")
    } catch is LeyNetError {}

    // 2) Fault-injecting ProfileStore failing load() must fail network creation cleanly.
    do {
        _ = try LeyNetNetworkHandle(
            secret32: Data(repeating: 77, count: 32),
            namespace: "com.example.swift.adv.loadfail",
            configJSON: #"{"local_discovery":false}"#,
            extensions: NetworkExtensions(storage: FaultyStore(failLoad: true, failCommit: false))
        )
        fatalError("created network despite failing load()")
    } catch LeyNetError.unavailable {}

    // 3) Fault-injecting ProfileStore failing commit() fences durable profile mutations.
    let store = FaultyStore(failLoad: false, failCommit: false)
    let owner = try LeyNetNetworkHandle(
        secret32: Data(repeating: 78, count: 32),
        namespace: "com.example.swift.adv.commitfail",
        configJSON: #"{"local_discovery":false}"#,
        extensions: NetworkExtensions(storage: store)
    )
    let guest = try LeyNetNetworkHandle(
        secret32: Data(repeating: 79, count: 32),
        namespace: "com.example.swift.adv.commitfail",
        configJSON: #"{"local_discovery":false}"#
    )
    let code = try await owner.invite()
    async let accepted = owner.accept()
    _ = try await guest.pair(code)
    let guestId = try await accepted
    store.setFailCommit(true)
    do {
        try await owner.setMember(guestId, name: "Fenced", access: .full)
        fatalError("setMember succeeded despite failing commit()")
    } catch is LeyNetError {}

    // 4) Concurrent blocked event/listener waiters unwind cleanly on cancel & shutdown.
    let c1 = try guest.eventSubscription()
    let c2 = try guest.eventSubscription()
    let listener = try await guest.listen("adv-wait")
    let t1 = Task { try await c1.next(timeoutMilliseconds: 30000) }
    let t2 = Task { try await c2.next(timeoutMilliseconds: 30000) }
    let t3 = Task { try await listener.accept(timeoutMilliseconds: 30000) }
    try await Task.sleep(nanoseconds: 50_000_000)
    t3.cancel()
    do { _ = try await t3.value; fatalError("cancelled listener accept did not throw") } catch is CancellationError {}
    await owner.shutdown()
    await guest.shutdown()
    let e1 = try await t1.value
    let e2 = try await t2.value
    precondition(e1.event == .shutdown && e2.event == .shutdown)
}

/// Ends the program if `body` hangs. Nothing here takes more than a moment.
func within<T: Sendable>(_ what: String, _ body: @escaping @Sendable () async throws -> T) async rethrows -> T {
    let limit = Task {
        try await Task.sleep(nanoseconds: 25_000_000_000)
        fatalError("\(what) did not get through")
    }
    defer { limit.cancel() }
    return try await body()
}

/// More calls wait here than the client once had threads for all of them. They
/// must not hold up a call that answers at once, or one that ends them.
func verifyWaitingCalls() async throws {
    func open(_ byte: UInt8) throws -> LeyNetNetworkHandle {
        try LeyNetNetworkHandle(secret32: Data(repeating: byte, count: 32), namespace: "com.example.swift.waiting",
                                configJSON: #"{"local_discovery":false}"#)
    }
    let owner = try open(91)
    let guest = try open(92)
    let code = try await owner.invite(access: .full)
    async let accepted = owner.accept()
    let first = try await guest.pair(code)
    let second = try await accepted
    func connect(_ name: String) async throws -> [LeyNetMessagesHandle] {
        async let far = guest.open(name, peer: first)
        return [try await owner.open(name, peer: second), try await far]
    }
    let later = try await connect("later")
    let never = try await connect("never")
    let channel = later[0]
    async let far = guest.open("news", peer: first)
    let group = try await owner.openGroup("news", peers: [second])
    let member = try await far
    try await owner.stagePublication("news", peers: [second], data: Data([1]), key: "later")
    let alone = try open(93)
    _ = try await alone.invite()

    // The other device goes away, and nobody uses the last invitation.
    await guest.shutdown()
    // Until the channel has noticed, a message can still set out.
    while try never[0].statistics().ready { try await Task.sleep(nanoseconds: 5_000_000) }
    let doomed = Task { try await never[0].send(Data([1])) }
    try await Task.sleep(nanoseconds: 50_000_000)
    never[0].cancel()
    do {
        try await within("a send on a cancelled channel") { try await doomed.value }
        fatalError("a message reached a device that is away")
    } catch LeyNetError.cancelled {}
    let news = [Task { try await group.send(Data([1])) }, Task { try await group.deliver(key: "later") }]
    try await Task.sleep(nanoseconds: 50_000_000)
    group.cancel()
    for call in news {
        do {
            _ = try await within("a call on a cancelled group") { try await call.value }
            fatalError("a message reached a device that is away")
        } catch LeyNetError.cancelled {}
    }
    let sends = (0..<80).map { n in Task { try await channel.send(Data([UInt8(n)])) } }
    let accepts = (0..<80).map { _ in Task { try await alone.accept() } }
    try await Task.sleep(nanoseconds: 200_000_000)
    _ = try await within("health()") { try await owner.health() }
    try await within("cancelInvite()") { try await alone.cancelInvite() }
    for accept in accepts {
        let end = await within("a withdrawn invitation") { await accept.result }
        guard case .failure = end else { fatalError("a device joined that was never invited") }
    }
    await within("shutdown()") { await owner.shutdown() }
    for send in sends {
        let end = await within("a send after shutdown()") { await send.result }
        guard case .failure = end else { fatalError("a message reached a device that is away") }
    }
    withExtendedLifetime((later, never, member)) {}

    // Without votes nobody joins where votes are asked for.
    do {
        _ = try await alone.delegated(threshold: 0)
        fatalError("approved a device without any vote")
    } catch LeyNetError.invalidArgument {}
    // A cancelled wait withdraws the invitation, and does not go on by itself.
    _ = try await alone.invite()
    let votes = Task { try await alone.delegated(threshold: 1) }
    try await Task.sleep(nanoseconds: 50_000_000)
    votes.cancel()
    let end = await within("a cancelled vote") { await votes.result }
    guard case .failure = end else { fatalError("a device joined after its invitation was withdrawn") }
    let inviting = try await alone.snapshot().inviting
    precondition(!inviting)
}

func verifyEvents() async throws {
    precondition(LeyNetNetworkHandle.version == "leynet/v1")
    do {
        _ = try LeyNetNetworkHandle(secret32: Data(repeating: 53, count: 32), namespace: "com.example.observer",
                                    configJSON: #"{"unknown_option":1}"#)
        preconditionFailure()
    } catch let err as LeyNetError where err == .configuration {
        precondition(err.code == .configuration && err.statusName == "configuration" && err.detail.contains("unknown_option"))
        precondition(err.localizedDescription.contains("unknown_option"))
        precondition(LeyNetError.lastDetail.contains("unknown_option"))
    }
    let ioNet = try LeyNetNetworkHandle(secret32: Data(repeating: 54, count: 32), namespace: "com.example.io",
                                        configJSON: #"{"local_discovery":false}"#, networkIo: TestNetworkIo())
    try await ioNet.migrate(networkIo: TestNetworkIo())
    await ioNet.shutdown()
    let observer = try LeyNetNetworkHandle(secret32: Data(repeating: 53, count: 32), namespace: "com.example.observer")
    let eventCursor = try observer.eventSubscription()
    var events = observer.events.makeAsyncIterator()
    try await observer.lifecycle(.suspend)
    try await observer.lifecycle(.resume)
    for expected in [NetworkEvent.Kind.suspended, .resumed] {
        let one = try await eventCursor.next()
        let two = try await events.next()
        precondition(one.event == expected && two?.event == expected)
    }
    let wait = Task { try await eventCursor.next(timeoutMilliseconds: 30000) }
    try await Task.sleep(nanoseconds: 20_000_000)
    wait.cancel()
    do {
        _ = try await wait.value
        preconditionFailure()
    } catch is CancellationError {}
    await observer.shutdown()
    await observer.shutdown()
    let closed = try await eventCursor.next()
    precondition(closed.event == .shutdown)
    withExtendedLifetime(observer) {}
}

func verifyMessages() async throws {
    try await verifyEvents()
    try await verifyAdversarialCallbacks()
    try await verifyWaitingCalls()
    let store = AppStore()
    let a = try LeyNetNetworkHandle(secret32: Data(repeating: 11, count: 32), namespace: "com.example.swift", configJSON: #"{"local_discovery":false}"#, profile: .mobile,
        extensions: NetworkExtensions(storage: store, allow: { _, name, _ in name != "forbidden" }))
    let slots = TestKeys()
    try await LeyNetNetworkHandle.checkKeyStore(slots, salts: [Data(repeating: 1, count: 16)])
    do {
        try await LeyNetNetworkHandle.checkKeyStore(slots, salts: [Data(repeating: 1, count: 16), Data(repeating: 2, count: 16)])
        preconditionFailure()
    } catch LeyNetError.configuration {}
    let b = try LeyNetNetworkHandle(keyStore: slots, namespace: "com.example.swift", extensions: NetworkExtensions(allow: { _, _, _ in true }))
    try b.setOnDemand(true)
    let events = try a.eventSubscription()
    let code = try await a.invite()
    let qrText = try LeyNetNetworkHandle.qrUnicode(code)
    precondition(!qrText.isEmpty)
    async let accepted = a.accept { $0.card.hasPrefix("lyn1-") && $0.access == .services }
    let remote = try await b.pairPeer(LeyNetNetworkHandle.invitation(code))
    let first = remote.id
    let second = try await accepted
    let ownerOfA = try a.owner()
    let ownerOfB = try b.owner()
    precondition(ownerOfA == nil && ownerOfB?.id == first)
    let pending = try a.pendingEnrollments()
    precondition(pending.isEmpty)
    try await a.reconcile(second)
    let paired = try await events.next()
    precondition(paired.event == .paired && paired.peer == second)
    precondition(store.load() != nil)
    let view = try await a.snapshot()
    precondition(view.directory == DirectoryStatus(state: .current, remainingSeconds: nil))
    let health = try await a.health()
    precondition(health.state == .ready && health.offline.restart == .notApplicable && !health.summary.isEmpty)
    try await verifyAdapters(a, b, first, second)
    try await verifyRecovery(a, b, first, second)
    let revoked = try a.revoked()
    let timeline = try a.diagnosticsJSON()
    precondition(revoked.isEmpty && !timeline.contains(second) && timeline.contains("ready"))
    let data = Data((0..<48013).map { UInt8(truncatingIfNeeded: $0) })
    try await verifyChannels(a, b, remote, second, data)
    try await verifyFiles(a, b, first, second, data)
    print("Swift paired channels, roster changes, service, independent stream and file receipt passed")
}

func verifyChannels(_ a: LeyNetNetworkHandle, _ b: LeyNetNetworkHandle,
                    _ remote: LeyNetPeer, _ second: String, _ data: Data) async throws {
    let first = remote.id
    async let display = a.connect("cursor", peer: second, delivery: .latest, passive: true)
    let cursor = try await remote.channel("cursor", delivery: .latest, priority: .interactive, expiryMilliseconds: 5000)
    let screen = try await display
    try await cursor.send(Data([9, 7]), timeoutMilliseconds: 5000)
    let position = try await screen.receive()
    let counters = try screen.statistics()
    precondition(position.data == Data([9, 7]) && counters.received == 1 && counters.channelState == .ready)
    async let opened = a.open("documents", peer: second)
    let incoming = try await b.open("documents", peer: first)
    let outgoing = try await opened
    try await outgoing.send(data, stream: 7)
    let message = try await incoming.receive()
    precondition(message.stream == 7 && message.data == data)
    try await incoming.send(Data())
    let reply = try await outgoing.receive()
    precondition(reply.data.isEmpty)
    // Queue ahead of the reader, then confirm everything at once.
    async let queued: Void = {
        for n in 0..<100 { try await incoming.queue(Data([UInt8(n)])) }
        try await incoming.flush(timeoutMilliseconds: 10000)
    }()
    for n in 0..<100 {
        let next = try await outgoing.receive()
        precondition(next.data == Data([UInt8(n)]))
    }
    try await queued
    let stats = try JSONSerialization.jsonObject(with: Data(outgoing.statsJSON().utf8)) as? [String: Any]
    precondition(stats?["sent"] as? Int == 1)
    precondition(stats?["state"] as? String == "ready")
    try await a.setMember(second, name: "Editor", access: .services)
    let snapshot = try a.snapshotJSON()
    precondition(snapshot.contains("Editor"))
    try await verifyServices(a, b, first, second, data)
    async let independent = a.openStream("documents", peer: second, stream: 70000)
    let remoteStream = try await b.openStream("documents", peer: first, stream: 70000)
    let localStream = try await independent
    try await localStream.send(data)
    let streamed = try await remoteStream.receive()
    precondition(streamed.data == data)
    withExtendedLifetime((incoming, outgoing)) {}
}

func verifyServices(_ a: LeyNetNetworkHandle, _ b: LeyNetNetworkHandle,
                    _ first: String, _ second: String, _ data: Data) async throws {
    async let service = a.open("echo", peer: second, service: true)
    let client = try await b.open("echo", peer: first, service: true)
    let server = try await service
    try await client.send(Data([4, 2]))
    let request = try await server.receive()
    try await server.send(request.data)
    let response = try await client.receive()
    precondition(response.data == Data([4, 2]))
    try await verifyRPC(a, b, first, second, data)
}

func verifyRPC(_ a: LeyNetNetworkHandle, _ b: LeyNetNetworkHandle,
               _ first: String, _ second: String, _ data: Data) async throws {
    let listener = try await a.serve("pages", allow: [second])
    let cancelledAccept = Task { try await listener.accept(timeoutMilliseconds: 30000) }
    try await Task.sleep(nanoseconds: 50_000_000)
    let cancelStart = DispatchTime.now().uptimeNanoseconds
    cancelledAccept.cancel()
    do {
        _ = try await cancelledAccept.value
        fatalError("cancelled service.accept did not cancel")
    } catch is CancellationError {}
    let cancelElapsedMs = (DispatchTime.now().uptimeNanoseconds - cancelStart) / 1_000_000
    precondition(cancelElapsedMs < 2000, "service.accept cancellation stalled: \(cancelElapsedMs) ms")
    async let firstRequest = listener.accept()
    let rpc = try await b.service("pages", peer: first)
    let pages = try await rpc.call(Data([7]))
    let query = try await firstRequest
    let caller = try query.caller()
    precondition(caller == second)
    let body = try await query.next()
    precondition(body == Data([7]))
    try await query.chunk(Data())
    try await query.chunk(data)
    try await query.finish()
    let initial = try await pages.next()
    let content = try await pages.next()
    let end = try await pages.next()
    precondition(initial == Data() && content == data && end == nil)
    let batch = try await rpc.call(Data())
    let page = try await listener.accept()
    for i in 0..<9 { try await page.chunk(Data([UInt8(i)])) }
    try await page.finish()
    var count = 0
    for try await value in batch.replies {
        precondition(value == Data([UInt8(count)]))
        count += 1
    }
    precondition(count == 9)
    // A counter that survives. A repeated command is answered, not applied.
    let store = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: store) }
    var receipts = [OperationReceipt]()
    for (sequence, isNew) in [(UInt64(1), true), (1, false), (2, true)] {
        async let committed = rpc.commit(Data([UInt8(sequence)]), sequence: sequence)
        let operation = try await listener.accept()
        let applied = try await operation.apply(directory: store.path) { state, command in
            Data([(state.first ?? 0) + command[0]])
        }
        precondition(applied == isNew)
        receipts.append(try await committed)
    }
    precondition(receipts[0].stateSha256 == receipts[1].stateSha256)
    precondition(receipts[2].stateSha256 == Array(SHA256.hash(data: Data([3]))))
    // A failed reducer applies nothing, and the same command works later.
    async let refused = rpc.commit(Data([5]), sequence: 3)
    let failing = try await listener.accept()
    do {
        _ = try await failing.apply(directory: store.path) { _, _ in throw LeyNetError.invalidArgument }
        fatalError("a failed reducer was stored")
    } catch LeyNetError.invalidArgument {}
    failing.cancel()
    do { _ = try await refused; fatalError("a failed command was confirmed") } catch is LeyNetError {}
    async let again = rpc.commit(Data([5]), sequence: 3)
    let retried = try await listener.accept()
    let stored = try await retried.apply(directory: store.path) { state, command in Data([state[0] + command[0]]) }
    let receipt = try await again
    precondition(stored && receipt.sequence == 3 && receipt.stateSha256 == Array(SHA256.hash(data: Data([8]))))
}

func verifyFiles(_ a: LeyNetNetworkHandle, _ b: LeyNetNetworkHandle,
                 _ first: String, _ second: String, _ data: Data) async throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: root) }
    let attributes = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256] as CFDictionary
    guard let key = SecKeyCreateRandomKey(attributes, nil), let publicKey = SecKeyCopyPublicKey(key),
          let wrapped = SecKeyCreateEncryptedData(publicKey, .eciesEncryptionCofactorX963SHA256AESGCM,
                                                  Data(repeating: 11, count: 32) as CFData, nil)
    else { throw LeyNetError.authentication }
    let unwrapped = try LeyNetNetworkHandle(wrappedIdentity: wrapped as Data, wrappingKey: key,
        namespace: "com.example.swift", directory: root.appendingPathComponent("keys").path)
    let wrappedWithIo = try LeyNetNetworkHandle(wrappedIdentity: wrapped as Data, wrappingKey: key,
        namespace: "com.example.swift.io", configJSON: #"{"local_discovery":false}"#, networkIo: TestNetworkIo())
    await wrappedWithIo.shutdown()
    let protection = try await unwrapped.health().keyProtection
    precondition(protection == .wrapped)
    do {
        _ = try LeyNetNetworkHandle(secret32: Data(repeating: 11, count: 32), namespace: "com.example.swift",
                                    requiring: .delegated)
        fatalError("accepted a weaker key than required")
    } catch LeyNetError.denied {}
    let keyView = try unwrapped.snapshotJSON()
    let reference = try LeyNetNetworkHandle(secret32: Data(repeating: 11, count: 32), namespace: "com.example.swift")
    let referenceView = try reference.snapshotJSON()
    precondition(keyView == referenceView)
    let src = root.appendingPathComponent("src")
    let dst = root.appendingPathComponent("dst")
    let contents = data + data + data
    try contents.write(to: src)
    let control = try TransferControl()
    async let upload = a.transferJob("documents", peer: second, file: src, key: "outgoing", control: control)
    let download = try await b.transferJob("documents", peer: first, file: dst, key: "incoming", receiveLimit: UInt64(contents.count))
    let reloaded = try await b.reopenTransfer(key: "incoming", file: dst)
    precondition(reloaded == download)
    do {
        _ = try await b.reopenTransfer(key: "incoming", file: src)
        preconditionFailure()
    } catch LeyNetError.configuration {} catch LeyNetError.denied {}
    try await b.archive(key: "incoming")
    let receivedFile = try await b.inventory().items.first { $0.key == "incoming" }
    precondition(receivedFile?.state == .archived && receivedFile?.operation == .transfer)
    precondition(receivedFile?.details.peer == first && receivedFile?.details.bytes == download.bytes)
    precondition(receivedFile?.details.receiveLimit == UInt64(contents.count) && receivedFile?.details.sha256?.count == 64)
    try await b.retire(key: "incoming")
    let sent = try await upload
    let progress = try control.progress()
    precondition(progress.published && progress.bytes == sent.bytes)
    let stored = try Data(contentsOf: dst)
    precondition(sent == download && download.bytes == UInt64(contents.count) && stored == contents)
}

func exchangeFile() async throws {
    let network = try LeyNetNetworkHandle(secret32: Data(repeating: 85, count: 32), namespace: "com.example.interop")
    let invitation = FileHandle.standardInput.readDataToEndOfFile()
    guard let code = String(data: invitation, encoding: .utf8) else { throw LeyNetError.invalidArgument }
    let peer = try await network.pair(code)
    let source = URL(fileURLWithPath: CommandLine.arguments[1])
    let output = URL(fileURLWithPath: CommandLine.arguments[2])
    let upload = try await network.sendFile("upload", peer: peer, source: source)
    let download = try await network.receiveFile("return", peer: peer, destination: output, limit: 1048576)
    precondition(upload == download && upload.resumedFrom == 0)
}

let finished = DispatchSemaphore(value: 0)
Task.detached {
    do {
        if CommandLine.arguments.count == 3 { try await exchangeFile() }
        else { try await verifyMessages() }
    }
    catch { fatalError("Swift messages failed: \(error)") }
    finished.signal()
}
precondition(finished.wait(timeout: .now() + 65) == .success)

import CLeyNet
import Foundation

public struct NetworkEvent: Decodable, Sendable {
    public enum Kind: String, Decodable, Sendable {
        case enrollmentPending = "enrollment_pending", paired, memberUpdated = "member_updated"
        case forgotten, suspended, resumed, shutdown, channel
    }
    public let event: Kind
    public let peer: String?
    public let route: String?
    public let state: String?
    public let kind: ChannelKind?
    public var channelState: ChannelState? { state.flatMap(ChannelState.init(rawValue:)) }
}

/// Independent cursor. It does not keep the network running.
public final class LeyNetEventSubscription: @unchecked Sendable {
    private let raw: OpaquePointer
    internal init(_ raw: OpaquePointer) { self.raw = raw }
    deinit { leynet_events_free(raw) }
    public func next(timeoutMilliseconds: UInt32 = 1000) async throws -> NetworkEvent {
        try await pollRead(timeoutMilliseconds) { slice in
            try decode(resultString { leynet_events_next(self.raw, slice, $0) })
        }
    }
}

public enum OperationKind: String, Decodable, Sendable {
    case enrollment, publication, transfer, command, broadcast, channel
}

public enum RetryStrategy: String, Decodable, Sendable {
    case resume, never
    case sameRequest = "same_request"
    case verifyReceipt = "verify_receipt"
}

public struct OperationProblem: Decodable, Sendable {
    public let operation: OperationKind
    public let retry: RetryStrategy
    public let resource, cause, action: String
}

public struct NetworkDiagnostics: Decodable, Sendable {
    public struct Observation: Decodable, Sendable {
        public let sequence, elapsedMs: UInt64
        public let channel: UInt64?
        public let cause, guidance: String
    }
    public let channelsInUse, channelLimit: Int
    public let suspended: Bool
    public let observations: [Observation]
    public let problems: [OperationProblem]
}

/// Route masks use primary = 1, application carrier = 2 and direct = 4.
public struct PathPreferences: Decodable, Equatable, Sendable {
    public let allowed, metered: UInt8
    public let lowPower: Bool
    public let history: UInt32
    public let costs: [UInt32]
    public init(
        allowed: UInt8 = 7,
        metered: UInt8 = 0,
        lowPower: Bool = false,
        history: UInt32 = 256,
        primary: UInt32 = 0,
        carrier: UInt32 = 0,
        direct: UInt32 = 0
    ) {
        self.allowed = allowed
        self.metered = metered
        self.lowPower = lowPower
        self.history = history
        self.costs = [primary, carrier, direct]
    }
}

public struct NetworkConditions: Decodable, Equatable, Sendable {
    public var generation: UInt64
    public var metered, channelKinds: UInt8
    public var lowBattery, thermalPressure, background: Bool
    public var weights: [UInt8]
    public init(
        generation: UInt64,
        metered: UInt8 = 0,
        lowBattery: Bool = false,
        thermalPressure: Bool = false,
        background: Bool = false,
        weights: [UInt8] = [0, 0, 0],
        channelKinds: UInt8 = 255
    ) {
        self.generation = generation
        self.metered = metered
        self.lowBattery = lowBattery
        self.thermalPressure = thermalPressure
        self.background = background
        self.weights = weights
        self.channelKinds = channelKinds
    }
}

public struct ResourcePressure: Decodable, Sendable {
    public let conditions: NetworkConditions
    public let rateLimit: UInt32
    public struct Paths: Decodable, Sendable {
        public let tracked, limit: Int
        public let evictions: UInt64
    }
    public let activeChannels, channelLimit, queuedWrites, inFlightBytes, writeLimitPerPeer: Int
    public let jobs, jobLimit, blocked, writerStreams: Int
    public let paths: Paths
    public let preferences, basePreferences: PathPreferences
}

/// How a network is doing. Decide by `state` and the notice codes, and show
/// `summary`, titles and details to people.
public struct NetworkHealth: Decodable, Equatable, Sendable {
    public enum State: String, Decodable, Sendable {
        case notJoined = "not_joined", paused, waitingForOwner = "waiting_for_owner"
        case workingOffline = "working_offline", ready
    }
    public enum Restart: String, Decodable, Sendable {
        case notApplicable = "not_applicable", unsupported, pending, saved, failing
    }
    public struct Offline: Decodable, Equatable, Sendable {
        public let windowSeconds: UInt64
        public let remainingSeconds: UInt64?
        /// Whether a member could restart now without the owner.
        public let restart: Restart
        public let savedSecondsAgo: UInt64?
    }
    public struct Notice: Decodable, Equatable, Sendable { public let code, title, detail: String }
    public let state: State
    public let summary: String
    public let devices, online, relayed: Int
    public let offline: Offline
    public let keyProtection: KeyProtection
    public let notices: [Notice]
}

public struct DirectoryStatus: Decodable, Equatable, Sendable {
    /// `current` comes from the owner, `offline` is a saved copy that expires,
    /// and `missing` means no other member can connect until the owner returns.
    public enum State: String, Decodable, Sendable { case current, offline, missing }
    public let state: State
    public let remainingSeconds: UInt64?
}

public struct NetworkSnapshot: Decodable, Sendable {
    public struct Peer: Decodable, Sendable {
        public let id, name, state, access: String
        public let online, relayed: Bool
        public let pathRevision: UInt64
        public let latencyMs: UInt64?
    }
    public let id: String
    public let owner: Bool?
    public let running, reconnecting, inviting: Bool
    public let forwarded, dropped: UInt64
    public let peers: [Peer]
    /// How this device knows the other members. Always current for an owner.
    public let directory: DirectoryStatus
}

public struct UnresolvedOperation: Decodable, Sendable {
    public let key, operation, retry, action: String
    public let epoch: UInt64?
    public let canAbandon, canRetire: Bool
    public var kind: OperationKind? { OperationKind(rawValue: operation) }
    public var retryStrategy: RetryStrategy? { RetryStrategy(rawValue: retry) }
}

public enum WorkState: String, Decodable, Sendable { case pending, uncertain, blocked, complete, archived }

public struct WorkDetails: Decodable, Sendable {
    public let name, peer, sha256: String?
    public let recipients: [String: GroupReceipt.Delivery]
    public let epoch, sequence, bytes, receiveLimit, resumedFrom: UInt64?
}

public struct WorkItem: Decodable, Sendable {
    public let key, action: String
    public let operation: OperationKind
    public let state: WorkState
    public let retry: RetryStrategy?
    public let details: WorkDetails
    public let busy, canRetire, canAbandon, canArchive: Bool
    public let recordBytes: Int
}

public struct WriterStatus: Decodable, Sendable {
    public let stream: String
    public let key, name, peer: String?
    public let epoch, sequence: UInt64
    public let operation: OperationKind?
    public let sealed, canRetire: Bool
}

public struct RecoveryInventory: Decodable, Sendable {
    public let items: [WorkItem]
    public let writers: [WriterStatus]
    public let leasedKeys: [String]
    public let archiveLimit, jobLimit, streamLimit, liveJobs, reclaimable, profileBytes, profileLimit: Int
}

public struct ResourceUse: Decodable, Sendable {
    public enum Kind: String, Decodable, Sendable {
        case jobs, archive, channels, jobLeases = "job_leases"
        case profileBytes = "profile_bytes", writerStreams = "writer_streams", peerChannels = "peer_channels"
        case writeTickets = "write_tickets", inFlightBytes = "in_flight_bytes", topicRows = "topic_rows"
        case topicBytes = "topic_bytes", readerLag = "reader_lag", pathHistory = "path_history"
    }
    public let resource: Kind
    public let peer, topic: String?
    public let used, limit: UInt64
    public let saturated: Bool
    public let action: String
}

public struct RecoveryResult: Decodable, Sendable {
    public enum Outcome: String, Decodable, Sendable { case completed, deferred, review, busy }
    public let key, action: String
    public let operation: OperationKind
    public let outcome: Outcome
}

// The C cursor permits concurrent cancellation. Both task closures retain
// this owner until the offloaded wait and its cancellation handler finish.
private final class RecoveryWatch: @unchecked Sendable {
    private let raw: OpaquePointer
    init(_ network: OpaquePointer) throws {
        var cursor: OpaquePointer?
        try checked(leynet_recovery_watch(network, &cursor))
        guard let cursor else { throw LeyNetError.internalError }
        raw = cursor
    }
    deinit { leynet_recovery_watch_free(raw) }
    func wait(_ milliseconds: UInt32) async throws -> Bool {
        try await withTaskCancellationHandler {
            let ready = try await offload(.waiting) { () throws -> Bool in
                let status = leynet_recovery_wait(self.raw, milliseconds)
                if status == LEYNET_EMPTY || status == LEYNET_CANCELLED { return false }
                try checked(status)
                return true
            }
            // Report a cancelled task as that, not as a failed wait.
            try Task.checkCancellation()
            return ready
        } onCancel: {
            leynet_recovery_cancel(self.raw)
        }
    }
}

extension LeyNetNetworkHandle {
    public func eventSubscription() throws -> LeyNetEventSubscription {
        var cursor: OpaquePointer?
        try checked(leynet_events_open(raw, &cursor))
        guard let cursor else { throw LeyNetError.internalError }
        return LeyNetEventSubscription(cursor)
    }

    public var events: AsyncThrowingStream<NetworkEvent, Error> {
        let cursor = Result { try eventSubscription() }
        return AsyncThrowingStream(unfolding: {
            let subscription = try cursor.get()
            while !Task.isCancelled {
                do { return try await subscription.next(timeoutMilliseconds: 250) }
                catch LeyNetError.timeout { continue }
                catch LeyNetError.state { return nil }
            }
            return nil
        })
    }

    public func unresolved() async throws -> [UnresolvedOperation] {
        try await offload { try decode(resultString { leynet_network_unresolved(self.raw, $0) }) }
    }

    public func inventory() async throws -> RecoveryInventory {
        try await offload { try decode(resultString { leynet_network_inventory(self.raw, $0) }) }
    }

    public func resources() async throws -> [ResourceUse] {
        try await offload { try decode(resultString { leynet_network_resources(self.raw, $0) }) }
    }

    public func stagePublication(_ name: String, peers: [String], data: Data, key: String) async throws {
        guard !key.utf8.contains(0), !name.utf8.contains(0),
              peers.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") }) else {
            throw LeyNetError.invalidArgument
        }
        try await offload {
            try data.withUnsafeBytes { buffer in
                try checked(leynet_recovery_stage(
                    self.raw,
                    key,
                    peers.joined(separator: ","),
                    name,
                    buffer.bindMemory(to: UInt8.self).baseAddress,
                    data.count
                ))
            }
        }
    }

    public func receipt(key: String) async throws -> GroupReceipt {
        guard !key.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload { try decode(resultString { leynet_recovery_deliver(self.raw, key, nil, $0) }) }
    }

    public func reconcile(key: String, peer: String, received: Bool) async throws {
        guard !key.utf8.contains(0), !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_recovery_reconcile(self.raw, key, peer, received ? 1 : 0)) }
    }

    /// Explicit local discard. The previous recipient may have accepted the operation.
    public func abandon(key: String) async throws {
        guard !key.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_recovery_abandon(self.raw, key)) }
    }

    public func archive(key: String) async throws {
        guard !key.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_recovery_archive(self.raw, key)) }
    }

    public func setArchiveLimit(_ count: UInt32) async throws {
        try await offload { try checked(leynet_network_archive_limit(self.raw, count)) }
    }

    public func retire(key: String) async throws {
        guard !key.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_recovery_retire(self.raw, key)) }
    }

    public func resumeSafe(timeoutMilliseconds: UInt32 = 5000) async throws -> [RecoveryResult] {
        try await offload(.waiting) { try decode(resultString { leynet_network_resume_safe(self.raw, timeoutMilliseconds, $0) }) }
    }

    /// Runs only in the caller's task. Cancellation leaves submitted work in the journal.
    public func maintain(
        intervalSeconds: UInt32 = 30,
        timeoutMilliseconds: UInt32 = 5000,
        onPass: ([RecoveryResult]) async throws -> Void
    ) async throws {
        guard (1...86400).contains(intervalSeconds) else { throw LeyNetError.configuration }
        let watch = try RecoveryWatch(raw)
        repeat {
            try Task.checkCancellation()
            let results = try await resumeSafe(timeoutMilliseconds: timeoutMilliseconds)
            try await onPass(results)
        } while try await watch.wait(intervalSeconds * 1000)
    }

    /// Export local observations after a caller-owned cursor, outside the native lock.
    public func exportTelemetry(
        after cursor: UInt64,
        to sink: (NetworkDiagnostics.Observation) throws -> Void
    ) async throws -> UInt64 {
        let report = try await offload { try self.diagnostics() }
        var sequence = cursor
        for item in report.observations where item.sequence > cursor {
            try Task.checkCancellation()
            try sink(item)
            sequence = item.sequence
        }
        return sequence
    }
}

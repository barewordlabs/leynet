import CLeyNet
import Foundation

public enum Delivery: UInt8, Sendable { case ordered, datagram, sequenced, latest }
public enum ChannelPriority: UInt8, Sendable { case normal, background, interactive }

public enum ChannelState: String, Decodable, Sendable {
    case opening, ready, reconnecting, denied, unavailable, closed
    case deliveryUncertain = "delivery_uncertain"
}

public enum ChannelKind: String, Decodable, Sendable {
    case messages = "Messages", service = "Service", stream = "Stream", file = "File"
    case datagram = "Datagram", sequenced = "Sequenced", latest = "Latest", rpc = "Rpc"

    internal static let kinds: [ChannelKind] = [
        .messages, .service, .stream, .file, .datagram, .sequenced, .latest, .rpc
    ]
    public var mask: UInt8 { 1 << index }
    internal var index: UInt8 { UInt8(Self.kinds.firstIndex(of: self) ?? 255) }
}

public struct ChannelStatistics: Decodable, Sendable {
    public let sent, received, dropped, retransmittedFrames: UInt64
    public let state: String
    public var channelState: ChannelState? { ChannelState(rawValue: state) }
    public let ready: Bool
    public let queueCapacity, peerWindowBytes, pacingQueue: Int
    public let deliveredBytesPerSecond: UInt64
    public let observationId, fastRetransmittedFrames, pacingBytesPerSecond: UInt64?
}

public enum ConnectionState: String, Decodable, Sendable {
    case connected, recovering, paused, busy
    case actionRequired = "action_required"
}

public struct PeerLimits: Decodable, Sendable {
    public let channelKinds: UInt8
    public let bytesPerSecond: UInt32
    public init(channelKinds: UInt8 = 255, bytesPerSecond: UInt32 = 0) {
        self.channelKinds = channelKinds
        self.bytesPerSecond = bytesPerSecond
    }
}

public struct Connectivity: Decodable, Sendable {
    public let state: ConnectionState
    public let reason, action: String
    public let online, relayed: Bool
    public let latencyMs: UInt64?
    public let pathRevision, generation: UInt64
    public let availableChannels: Int
    public let permittedKinds: UInt8
    public let rateCeiling: UInt32
    public let limits: PeerLimits
}

public struct GroupReceipt: Decodable, Sendable {
    public enum Delivery: String, Decodable, Sendable { case pending, acknowledged, uncertain, revoked }
    public let recipients: [String: Delivery]
}

/// A peer reference bound to one network. Admission is checked on every open.
public struct LeyNetPeer: Sendable {
    internal let network: LeyNetNetworkHandle
    public let id: String

    public func channel(
        _ name: String,
        delivery: Delivery = .ordered,
        priority: ChannelPriority = .normal,
        expiryMilliseconds: UInt32 = 0,
        timeoutMilliseconds: UInt32 = 30000
    ) async throws -> LeyNetMessagesHandle {
        try await network.connect(
            name,
            peer: id,
            delivery: delivery,
            priority: priority,
            expiryMilliseconds: expiryMilliseconds,
            timeoutMilliseconds: timeoutMilliseconds
        )
    }

    public func connectivity(for kind: ChannelKind = .messages) async throws -> Connectivity {
        try await network.connectivity(peer: id, kind: kind)
    }

    public func setLimits(_ limits: PeerLimits) async throws {
        try await network.setLimits(limits, peer: id)
    }
}

public final class LeyNetListenerHandle: @unchecked Sendable {
    private let network: LeyNetNetworkHandle
    private let raw: OpaquePointer

    internal init(network: LeyNetNetworkHandle, name: String, peers: [String]?) throws {
        let valid = peers.map { ids in
            !ids.isEmpty && ids.allSatisfy { $0.utf8.count == 16 && !$0.utf8.contains(0) && !$0.contains(",") }
        }
        guard !name.utf8.contains(0), valid ?? true else { throw LeyNetError.invalidArgument }
        var ptr: OpaquePointer?
        if let peers {
            try checked(leynet_listener_open(network.raw, name, peers.joined(separator: ","), &ptr))
        } else {
            try checked(leynet_listener_open(network.raw, name, nil, &ptr))
        }
        guard let ptr else { throw LeyNetError.internalError }
        self.raw = ptr
        self.network = network
    }

    deinit { leynet_listener_free(raw) }

    /// One active accept per listener. Cancellation leaves it reusable.
    public func accept(whenReady: Bool = true, timeoutMilliseconds: UInt32 = 30000) async throws -> LeyNetMessagesHandle {
        try await pollRead(timeoutMilliseconds) { slice in
            var handle: OpaquePointer?
            try checked(leynet_listener_accept(self.raw, whenReady, slice, &handle))
            guard let handle else { throw LeyNetError.internalError }
            return LeyNetMessagesHandle(handle, self.network)
        }
    }
}

public final class LeyNetMessagesHandle: @unchecked Sendable {
    private let raw: OpaquePointer
    private let network: LeyNetNetworkHandle

    internal init(_ handle: OpaquePointer, _ network: LeyNetNetworkHandle) {
        raw = handle
        self.network = network
    }

    deinit { leynet_messages_free(raw) }

    /// Ends the channel for good. Calls that wait on it throw `cancelled`, and so
    /// do later ones. A message that was queued or had begun to leave can still
    /// arrive.
    public func cancel() { _ = leynet_messages_cancel(raw) }

    public var peerID: String {
        get throws { try resultString { leynet_messages_peer(raw, $0) } }
    }

    /// Returns once the peer has the message. A timeout of 0 waits without a limit.
    public func send(_ data: Data, stream: UInt32 = 1, timeoutMilliseconds: UInt32 = 0) async throws {
        try await offload(.waiting) {
            try data.withUnsafeBytes { buf in
                try checked(leynet_messages_send(
                    self.raw,
                    stream,
                    buf.bindMemory(to: UInt8.self).baseAddress,
                    data.count,
                    timeoutMilliseconds
                ))
            }
        }
    }

    /// Send many messages without waiting a round trip for each. Call `flush`
    /// to learn that the peer has them, and before releasing the channel.
    public func queue(_ data: Data, stream: UInt32 = 1) async throws {
        try await offload(.waiting) {
            try data.withUnsafeBytes { buf in
                try checked(leynet_messages_queue(
                    self.raw,
                    stream,
                    buf.bindMemory(to: UInt8.self).baseAddress,
                    data.count
                ))
            }
        }
    }

    public func flush(timeoutMilliseconds: UInt32 = 0) async throws {
        try await offload(.waiting) { try checked(leynet_messages_flush(self.raw, timeoutMilliseconds)) }
    }

    public func receive(timeoutMilliseconds: UInt32 = 30_000) async throws -> (stream: UInt32, data: Data) {
        try await pollRead(timeoutMilliseconds) { slice in
            var stream: UInt32 = 0
            var bytes: UnsafeMutablePointer<UInt8>?
            var count = 0
            try checked(leynet_messages_receive(self.raw, slice, &stream, &bytes, &count))
            defer { leynet_bytes_free(bytes, count) }
            return (stream, bytes.map { Data(bytes: $0, count: count) } ?? Data())
        }
    }

    /// Pull-based, with no additional buffering or background reader.
    public var messages: AsyncThrowingStream<(stream: UInt32, data: Data), Error> {
        AsyncThrowingStream(unfolding: {
            while !Task.isCancelled {
                do { return try await self.receive(timeoutMilliseconds: 250) }
                catch LeyNetError.timeout { continue }
            }
            return nil
        })
    }

    public func statsJSON() throws -> String {
        try resultString { leynet_messages_stats(raw, $0) }
    }

    public func statistics() throws -> ChannelStatistics { try decode(statsJSON()) }
}

public final class LeyNetGroupHandle: @unchecked Sendable {
    private let raw: OpaquePointer
    private let network: LeyNetNetworkHandle

    internal init(_ handle: OpaquePointer, _ network: LeyNetNetworkHandle) {
        raw = handle
        self.network = network
    }

    deinit { leynet_group_free(raw) }

    /// Ends the group for good. Calls that wait on it throw `cancelled`, and so do
    /// later ones. There is no receipt then, although some members can have the
    /// message already. Check with each before you send it again.
    public func cancel() { _ = leynet_group_cancel(raw) }

    public func send(_ bytes: Data) async throws -> GroupReceipt {
        try await offload(.waiting) {
            try bytes.withUnsafeBytes { buffer in
                try decode(resultString {
                    leynet_group_send(self.raw, buffer.bindMemory(to: UInt8.self).baseAddress, bytes.count, $0)
                })
            }
        }
    }

    public func deliver(key: String) async throws -> GroupReceipt {
        guard !key.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload(.waiting) {
            try decode(resultString { leynet_recovery_deliver(self.network.raw, key, self.raw, $0) })
        }
    }
}

extension LeyNetNetworkHandle {
    public func open(_ name: String, peer: String, service: Bool = false) async throws -> LeyNetMessagesHandle {
        try await openMessages(name, peer) { $0.service = service }
    }

    public func openStream(_ name: String, peer: String, stream: UInt32) async throws -> LeyNetMessagesHandle {
        guard stream > 0 else { throw LeyNetError.invalidArgument }
        return try await openMessages(name, peer) { $0.stream = stream }
    }

    public func connect(
        _ name: String,
        peer: String,
        delivery: Delivery = .ordered,
        priority: ChannelPriority = .normal,
        expiryMilliseconds: UInt32 = 0,
        passive: Bool = false,
        timeoutMilliseconds: UInt32 = 30000
    ) async throws -> LeyNetMessagesHandle {
        try await openMessages(name, peer) {
            $0.mode = delivery.rawValue
            $0.priority = priority.rawValue
            $0.ttl_ms = expiryMilliseconds
            $0.passive = passive
            $0.timeout_ms = timeoutMilliseconds
        }
    }

    public func realtime(_ name: String, peer: String, passive: Bool = false) async throws -> LeyNetMessagesHandle {
        try await connect(
            name,
            peer: peer,
            delivery: .sequenced,
            priority: .interactive,
            expiryMilliseconds: 150,
            passive: passive
        )
    }

    public func background(_ name: String, peer: String, passive: Bool = false) async throws -> LeyNetMessagesHandle {
        try await connect(name, peer: peer, priority: .background, passive: passive)
    }

    /// Allow the given devices, or every present and future member if nil.
    public func listen(_ name: String, allow peers: [String]? = nil) async throws -> LeyNetListenerHandle {
        try await offload { try LeyNetListenerHandle(network: self, name: name, peers: peers) }
    }

    public func openGroup(_ name: String, peers: [String]) async throws -> LeyNetGroupHandle {
        guard !name.utf8.contains(0), peers.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") }) else {
            throw LeyNetError.invalidArgument
        }
        return try await offload(.waiting) {
            var handle: OpaquePointer?
            try checked(leynet_group_open(self.raw, peers.joined(separator: ","), name, &handle))
            guard let handle else { throw LeyNetError.internalError }
            return LeyNetGroupHandle(handle, self)
        }
    }

    public func connectivity(peer: String, kind: ChannelKind = .messages) async throws -> Connectivity {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload {
            try decode(resultString { leynet_network_connectivity(self.raw, peer, kind.index, $0) })
        }
    }

    public func setLimits(_ limits: PeerLimits, peer: String) async throws {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload {
            try checked(leynet_network_peer_limits(self.raw, peer, limits.channelKinds, limits.bytesPerSecond))
        }
    }

    internal func openMessages(
        _ name: String,
        _ peer: String,
        configure: @escaping @Sendable (inout LeyNetChannelOptions) -> Void
    ) async throws -> LeyNetMessagesHandle {
        try await offload(.waiting) {
            try withCStrings([peer, name]) { strings in
                var options = LeyNetChannelOptions()
                options.size = MemoryLayout<LeyNetChannelOptions>.size
                options.peer = strings[0]
                options.name = strings[1]
                configure(&options)
                var handle: OpaquePointer?
                try checked(leynet_messages_open(self.raw, &options, &handle))
                guard let handle else { throw LeyNetError.internalError }
                return LeyNetMessagesHandle(handle, self)
            }
        }
    }
}

import CLeyNet
import Foundation

public struct TopicLag: Decodable, Sendable {
    public let epoch, position: UInt64
    public let lag: [String: UInt64]
}

public final class OrderedTopic: @unchecked Sendable {
    private let raw: OpaquePointer
    private let network: LeyNetNetworkHandle

    internal init(_ handle: OpaquePointer, _ network: LeyNetNetworkHandle) {
        raw = handle
        self.network = network
    }

    deinit { leynet_topic_free(raw) }

    public func lag() async throws -> TopicLag {
        try await offload { try decode(resultString { leynet_topic_lag(self.raw, $0) }) }
    }

    public func evict(_ peer: String) async throws {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_topic_evict(self.raw, peer)) }
    }

    public func advance(peers: [String], history: UInt32 = 8) async throws -> UInt64 {
        guard peers.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") }) else {
            throw LeyNetError.invalidArgument
        }
        return try await offload {
            var epoch: UInt64 = 0
            try checked(leynet_topic_advance(self.raw, peers.joined(separator: ","), history, &epoch))
            return epoch
        }
    }
}

public struct Publication: Sendable {
    public let position, sequence: UInt64
    public let author: String
    public let data: Data
}

public final class TopicClient: @unchecked Sendable {
    private let raw: OpaquePointer
    private let network: LeyNetNetworkHandle

    internal init(_ handle: OpaquePointer, _ network: LeyNetNetworkHandle) {
        raw = handle
        self.network = network
    }

    deinit { leynet_subscriber_free(raw) }

    /// Ask a later epoch about a send in an earlier one. nil means it was
    /// definitely not committed. Missing evidence throws.
    public func reconcileEpoch(writer: String, epoch: UInt64) async throws -> UInt64? {
        guard !writer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload(.waiting) {
            var position: UInt64 = 0
            try checked(leynet_subscriber_reconcile(self.raw, writer, epoch, &position))
            return position == 0 ? nil : position
        }
    }

    public func send(_ data: Data, writer: String) async throws -> UInt64 {
        guard !writer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload(.waiting) {
            var position: UInt64 = 0
            try data.withUnsafeBytes { buffer in
                try checked(leynet_subscriber_publish(
                    self.raw,
                    writer,
                    buffer.bindMemory(to: UInt8.self).baseAddress,
                    data.count,
                    &position
                ))
            }
            return position
        }
    }

    public func next() async throws -> Publication? {
        try await offload(.waiting) {
            var position: UInt64 = 0, sequence: UInt64 = 0
            var author: UnsafeMutablePointer<CChar>?
            var bytes: UnsafeMutablePointer<UInt8>?
            var length = 0
            let result = leynet_subscriber_next(self.raw, &position, &author, &sequence, &bytes, &length)
            if result == LEYNET_EMPTY { return nil }
            try checked(result)
            defer { leynet_string_free(author); leynet_bytes_free(bytes, length) }
            guard let author else { throw LeyNetError.internalError }
            return Publication(
                position: position,
                sequence: sequence,
                author: String(cString: author),
                data: bytes.map { Data(bytes: $0, count: length) } ?? Data()
            )
        }
    }

    public func acknowledge(_ position: UInt64) async throws {
        try await offload(.waiting) { try checked(leynet_subscriber_acknowledge(self.raw, position)) }
    }
}

public final class ManagedTransport: @unchecked Sendable {
    private let raw: OpaquePointer

    internal init(_ handle: OpaquePointer) { raw = handle }

    deinit { leynet_transport_free(raw) }

    public func update(_ link: UInt8, mtu: UInt16, rttMilliseconds: UInt32, lossPerMille: UInt16, metered: Bool) throws {
        try checked(leynet_transport_path(raw, link, mtu, rttMilliseconds, lossPerMille, metered))
    }

    public func ingest(_ data: Data, on link: UInt8) throws {
        try data.withUnsafeBytes {
            try checked(leynet_transport_ingest(raw, link, $0.bindMemory(to: UInt8.self).baseAddress, data.count))
        }
    }

    public func egress(_ link: UInt8) throws -> (peer: String, data: Data)? {
        var peer: UnsafeMutablePointer<CChar>?
        var bytes: UnsafeMutablePointer<UInt8>?
        var length = 0
        let result = leynet_transport_egress(raw, link, &peer, &bytes, &length)
        if result == LEYNET_EMPTY { return nil }
        try checked(result)
        defer { leynet_string_free(peer); leynet_bytes_free(bytes, length) }
        guard let peer else { throw LeyNetError.internalError }
        let payload = bytes.map { Data(bytes: $0, count: length) } ?? Data()
        return (String(cString: peer), payload)
    }
}

extension LeyNetNetworkHandle {
    public func transport(links: UInt8 = 1) throws -> ManagedTransport {
        var handle: OpaquePointer?
        try checked(leynet_transport_open(raw, links, &handle))
        guard let handle else { throw LeyNetError.internalError }
        return ManagedTransport(handle)
    }

    public func broadcast(
        _ name: String,
        peers: [String],
        directory: URL,
        epoch: UInt64 = 0
    ) async throws -> OrderedTopic {
        guard !name.utf8.contains(0), directory.isFileURL, !directory.path.utf8.contains(0),
              peers.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") }) else {
            throw LeyNetError.invalidArgument
        }
        return try await offload {
            var handle: OpaquePointer?
            try checked(leynet_topic_start(self.raw, peers.joined(separator: ","), name, epoch, directory.path, &handle))
            guard let handle else { throw LeyNetError.internalError }
            return OrderedTopic(handle, self)
        }
    }

    public func subscribe(_ name: String, owner: String, epoch: UInt64 = 0) async throws -> TopicClient {
        guard !name.utf8.contains(0), !owner.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload(.waiting) {
            var handle: OpaquePointer?
            try checked(leynet_subscriber_open(self.raw, owner, name, epoch, &handle))
            guard let handle else { throw LeyNetError.internalError }
            return TopicClient(handle, self)
        }
    }
}

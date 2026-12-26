import CLeyNet
import Foundation

public struct OperationReceipt: Decodable, Sendable {
    public let sequence: UInt64
    public let commandSha256, stateSha256: [UInt8]
}

public final class LeyNetServiceHandle: @unchecked Sendable {
    private let raw: OpaquePointer
    private let network: LeyNetNetworkHandle

    internal init(_ raw: OpaquePointer, _ network: LeyNetNetworkHandle) {
        self.raw = raw
        self.network = network
    }

    deinit { leynet_service_free(raw) }

    public func submit(_ data: Data, writer: String, timeoutMilliseconds: UInt32 = 30000) async throws -> OperationReceipt {
        guard !writer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload(.waiting) {
            try data.withUnsafeBytes { bytes in
                try decode(resultString {
                    leynet_service_submit(
                        self.raw,
                        writer,
                        bytes.bindMemory(to: UInt8.self).baseAddress,
                        data.count,
                        timeoutMilliseconds,
                        $0
                    )
                })
            }
        }
    }

    public func commit(_ data: Data, sequence: UInt64, timeoutMilliseconds: UInt32 = 30000) async throws -> OperationReceipt {
        try await offload(.waiting) {
            try data.withUnsafeBytes { bytes in
                try decode(resultString {
                    leynet_service_commit(
                        self.raw,
                        sequence,
                        bytes.bindMemory(to: UInt8.self).baseAddress,
                        data.count,
                        timeoutMilliseconds,
                        $0
                    )
                })
            }
        }
    }

    public func call(_ data: Data, timeoutMilliseconds: UInt32 = 30000) async throws -> LeyNetCallHandle {
        try await offload(.waiting) {
            var call: OpaquePointer?
            try data.withUnsafeBytes { bytes in
                try checked(leynet_service_call(
                    self.raw,
                    bytes.bindMemory(to: UInt8.self).baseAddress,
                    data.count,
                    timeoutMilliseconds,
                    &call
                ))
            }
            guard let call else { throw LeyNetError.internalError }
            return LeyNetCallHandle(call, self)
        }
    }

    public func accept(timeoutMilliseconds: UInt32 = 30000) async throws -> LeyNetCallHandle {
        try await pollRead(timeoutMilliseconds) { slice in
            var call: OpaquePointer?
            try checked(leynet_service_accept(self.raw, slice, &call))
            guard let call else { throw LeyNetError.internalError }
            return LeyNetCallHandle(call, self)
        }
    }
}

public final class LeyNetCallHandle: @unchecked Sendable {
    private let raw: OpaquePointer
    private let service: LeyNetServiceHandle

    internal init(_ raw: OpaquePointer, _ service: LeyNetServiceHandle) {
        self.raw = raw
        self.service = service
    }

    deinit { leynet_call_free(raw) }

    public func caller() throws -> String {
        try resultString { leynet_call_peer(raw, $0) }
    }

    public func cancel() { _ = leynet_call_cancel(raw) }

    public var replies: AsyncThrowingStream<Data, Error> {
        AsyncThrowingStream(unfolding: { try await self.next() })
    }

    private func operation<T: Sendable>(_ body: @escaping @Sendable () throws -> T) async throws -> T {
        try await withTaskCancellationHandler {
            try await offload(.waiting, body)
        } onCancel: { self.cancel() }
    }

    public func next() async throws -> Data? {
        try await operation {
            var bytes: UnsafeMutablePointer<UInt8>?
            var count = 0
            let result = leynet_call_next(self.raw, &bytes, &count)
            if result == LEYNET_EMPTY { return nil }
            try checked(result)
            defer { leynet_bytes_free(bytes, count) }
            return bytes.map { Data(bytes: $0, count: count) } ?? Data()
        }
    }

    public func chunk(_ data: Data) async throws {
        try await operation {
            try data.withUnsafeBytes { bytes in
                try checked(leynet_call_reply(
                    self.raw,
                    bytes.bindMemory(to: UInt8.self).baseAddress,
                    data.count,
                    false
                ))
            }
        }
    }

    /// Answer `submit` and `commit` durably. The closure gets the stored state
    /// and the command and returns the next state, without outside effects. It
    /// is stored before the caller hears about it. Returns false if this
    /// command was applied before. Use one private directory per service and peer.
    @discardableResult
    public func apply(directory: String, _ reduce: @escaping @Sendable (Data, Data) throws -> Data) async throws -> Bool {
        guard !directory.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await operation {
            var state: UnsafeMutablePointer<UInt8>?, command: UnsafeMutablePointer<UInt8>?
            var stateCount = 0, commandCount = 0
            let status = directory.withCString {
                leynet_call_begin(self.raw, $0, &state, &stateCount, &command, &commandCount)
            }
            if status == LEYNET_EMPTY { return false }
            try checked(status)
            defer { leynet_bytes_free(state, stateCount); leynet_bytes_free(command, commandCount) }
            func copy(_ bytes: UnsafeMutablePointer<UInt8>?, _ count: Int) -> Data {
                bytes.map { Data(bytes: $0, count: count) } ?? Data()
            }
            let next = try reduce(copy(state, stateCount), copy(command, commandCount))
            try next.withUnsafeBytes {
                try checked(leynet_call_commit(self.raw, $0.bindMemory(to: UInt8.self).baseAddress, next.count))
            }
            return true
        }
    }

    public func finish() async throws {
        try await operation { try checked(leynet_call_reply(self.raw, nil, 0, true)) }
    }
}

public struct TransferReceipt: Equatable, Sendable {
    public let bytes: UInt64
    public let resumedFrom: UInt64
    public let sha256: Data

    internal init(_ raw: LeyNetTransferReceipt) {
        bytes = raw.bytes
        resumedFrom = raw.resumed_from
        sha256 = withUnsafeBytes(of: raw.sha256) { Data($0) }
    }
}

public struct TransferProgress: Decodable, Sendable {
    public let bytes, total, resumedFrom: UInt64
    public let published: Bool
}

public final class TransferControl: @unchecked Sendable {
    internal let raw: OpaquePointer

    public init() throws {
        guard let handle = leynet_transfer_create() else { throw LeyNetError.internalError }
        raw = handle
    }

    deinit { leynet_transfer_free(raw) }

    public func pause() throws { try checked(leynet_transfer_command(raw, 0)) }
    public func resume() throws { try checked(leynet_transfer_command(raw, 1)) }
    public func cancel() throws { try checked(leynet_transfer_command(raw, 2)) }
    public func progress() throws -> TransferProgress {
        try decode(resultString { leynet_transfer_progress(raw, $0) })
    }
}

extension LeyNetNetworkHandle {
    /// Accept incoming requests. A nil list admits all eligible members.
    public func serve(_ name: String, allow peers: [String]? = nil) async throws -> LeyNetServiceHandle {
        guard !name.utf8.contains(0), peers.map({
            !$0.isEmpty && $0.allSatisfy { $0.utf8.count == 16 && !$0.utf8.contains(0) && !$0.contains(",") }
        }) ?? true else { throw LeyNetError.invalidArgument }
        return try await offload {
            var handle: OpaquePointer?
            try checked(leynet_serve(self.raw, name, peers?.joined(separator: ","), &handle))
            guard let handle else { throw LeyNetError.internalError }
            return LeyNetServiceHandle(handle, self)
        }
    }

    public func service(
        _ name: String,
        peer: String,
        listen: Bool = false,
        timeoutMilliseconds: UInt32 = 30000
    ) async throws -> LeyNetServiceHandle {
        guard !name.utf8.contains(0), !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload(.waiting) {
            var handle: OpaquePointer?
            try checked(leynet_service_open(self.raw, peer, name, listen, timeoutMilliseconds, &handle))
            guard let handle else { throw LeyNetError.internalError }
            return LeyNetServiceHandle(handle, self)
        }
    }

    public func sendFile(
        _ name: String,
        peer: String,
        source: URL,
        control: TransferControl? = nil
    ) async throws -> TransferReceipt {
        try await transfer([peer, name, nil], source, control) { _ in }
    }

    public func receiveFile(
        _ name: String,
        peer: String,
        destination: URL,
        limit: UInt64,
        control: TransferControl? = nil
    ) async throws -> TransferReceipt {
        try await transfer([peer, name, nil], destination, control) {
            $0.receive = true
            $0.limit = limit
        }
    }

    public func transferJob(
        _ name: String,
        peer: String,
        file: URL,
        key: String,
        receiveLimit: UInt64? = nil,
        attempts: UInt8 = 3,
        reconcile: Bool = false,
        control: TransferControl? = nil
    ) async throws -> TransferReceipt {
        try await transfer([peer, name, key], file, control) {
            $0.receive = receiveLimit != nil
            $0.limit = receiveLimit ?? 0
            $0.attempts = attempts
            $0.reconcile = reconcile
        }
    }

    public func reopenTransfer(
        key: String,
        file: URL,
        attempts: UInt8 = 3,
        reconcile: Bool = false,
        control: TransferControl? = nil
    ) async throws -> TransferReceipt {
        try await transfer([nil, nil, key], file, control) {
            $0.attempts = attempts
            $0.reconcile = reconcile
        }
    }

    /// Strings are the peer, the name and the recovery key.
    internal func transfer(
        _ text: [String?],
        _ file: URL,
        _ control: TransferControl?,
        configure: @escaping @Sendable (inout LeyNetTransferOptions) -> Void
    ) async throws -> TransferReceipt {
        guard file.isFileURL else { throw LeyNetError.invalidArgument }
        let transfer = try control ?? TransferControl()
        return try await withTaskCancellationHandler {
            try await offload(.waiting) {
                try withCStrings(text + [file.path]) { strings in
                    var options = LeyNetTransferOptions()
                    options.size = MemoryLayout<LeyNetTransferOptions>.size
                    options.peer = strings[0]
                    options.name = strings[1]
                    options.key = strings[2]
                    options.path = strings[3]
                    configure(&options)
                    var receipt = LeyNetTransferReceipt()
                    try checked(leynet_transfer_run(transfer.raw, self.raw, &options, &receipt))
                    return TransferReceipt(receipt)
                }
            }
        } onCancel: { try? transfer.cancel() }
    }
}

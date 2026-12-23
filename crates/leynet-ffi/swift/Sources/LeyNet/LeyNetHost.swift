import CLeyNet
import Foundation

public enum LeyNetError: Error, Equatable {
    case invalidArgument
    case configuration
    case authentication
    case unavailable
    case state
    case denied
    case capacity
    case noRoute
    case packet
    case timeout
    case io
    case deliveryUncertain, expired, cancelled, superseded
    case internalError

    init?(status: LeyNetStatus) {
        switch status {
        case LEYNET_OK, LEYNET_EMPTY: return nil
        case LEYNET_INVALID_ARGUMENT: self = .invalidArgument
        case LEYNET_CONFIGURATION: self = .configuration
        case LEYNET_AUTHENTICATION: self = .authentication
        case LEYNET_UNAVAILABLE: self = .unavailable
        case LEYNET_STATE: self = .state
        case LEYNET_DENIED: self = .denied
        case LEYNET_CAPACITY: self = .capacity
        case LEYNET_NO_ROUTE: self = .noRoute
        case LEYNET_PACKET: self = .packet
        case LEYNET_TIMEOUT: self = .timeout
        case LEYNET_DELIVERY_UNCERTAIN: self = .deliveryUncertain
        case LEYNET_EXPIRED: self = .expired
        case LEYNET_CANCELLED: self = .cancelled
        case LEYNET_SUPERSEDED: self = .superseded
        case LEYNET_IO: self = .io
        default: self = .internalError
        }
    }
}

/// Thin Swift wrapper over the `leynet-ffi` C ABI.
public final class LeyNetHostHandle: @unchecked Sendable {
    private var raw: OpaquePointer?

    public init(secret32: Data, configJSON: String? = nil, profilesJSON: String? = nil) throws {
        guard secret32.count == 32 else { throw LeyNetError.invalidArgument }
        var created: OpaquePointer?
        let status: LeyNetStatus = secret32.withUnsafeBytes { rawSecret in
            let ptr = rawSecret.bindMemory(to: UInt8.self).baseAddress
            return Self.withOptionalCString(configJSON) { cfgPtr in
                Self.withOptionalCString(profilesJSON) { profPtr in
                    leynet_host_create(ptr, cfgPtr, profPtr, &created)
                }
            }
        }
        if let err = LeyNetError(status: status) { throw err }
        self.raw = created
    }

    deinit {
        if let raw {
            leynet_host_free(raw)
        }
    }

    public static func validateContactCard(_ card: String) -> Bool {
        card.withCString { leynet_contact_validate($0) == LEYNET_OK }
    }

    /// Store this opaque value alongside the same protected identity.
    public func profilesJSON() throws -> String {
        guard let raw else { throw LeyNetError.state }
        var out: UnsafeMutablePointer<CChar>?
        let status = leynet_host_profiles_json(raw, &out)
        if let err = LeyNetError(status: status) { throw err }
        defer { leynet_string_free(out) }
        guard let out else { throw LeyNetError.internalError }
        return String(cString: out)
    }

    public func snapshotJSON() throws -> String {
        guard let raw else { throw LeyNetError.state }
        var out: UnsafeMutablePointer<CChar>?
        let status = leynet_host_snapshot_json(raw, &out)
        if let err = LeyNetError(status: status) { throw err }
        defer { leynet_string_free(out) }
        guard let out else { throw LeyNetError.internalError }
        return String(cString: out)
    }

    public func start(optionsJSON: String? = nil) throws {
        guard let raw else { throw LeyNetError.state }
        let status = Self.withOptionalCString(optionsJSON) { leynet_host_start(raw, $0) }
        if let err = LeyNetError(status: status) { throw err }
    }

    public func stop() throws {
        guard let raw else { throw LeyNetError.state }
        let status = leynet_host_stop(raw)
        if let err = LeyNetError(status: status) { throw err }
    }

    public func injectIP(_ packet: Data) throws {
        guard let raw else { throw LeyNetError.state }
        let status = packet.withUnsafeBytes { buf in
            leynet_host_inject(raw, 0, buf.bindMemory(to: UInt8.self).baseAddress, packet.count)
        }
        if let err = LeyNetError(status: status) { throw err }
    }

    fileprivate static func withOptionalCString<R>(
        _ text: String?,
        _ body: (UnsafePointer<CChar>?) -> R
    ) -> R {
        if let text {
            return text.withCString(body)
        }
        return body(nil)
    }
}

/// Lend C copies of several optional strings for one call. A string with an
/// embedded NUL would be cut short, so it is refused.
private func withCStrings<T>(_ values: [String?], _ body: ([UnsafePointer<CChar>?]) throws -> T) throws -> T {
    var copies: [UnsafeMutablePointer<CChar>?] = []
    defer { copies.forEach { free($0) } }
    for value in values {
        guard let value else { copies.append(nil); continue }
        guard !value.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        guard let copy = strdup(value) else { throw LeyNetError.internalError }
        copies.append(copy)
    }
    return try body(copies.map { $0.map { UnsafePointer($0) } })
}

private func checked(_ status: LeyNetStatus) throws {
    if let error = LeyNetError(status: status) { throw error }
}

private func resultString(
    secret: Bool = false,
    _ read: (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> LeyNetStatus
) throws -> String {
    var out: UnsafeMutablePointer<CChar>?
    try checked(read(&out))
    guard let out else { throw LeyNetError.internalError }
    defer {
        if secret { leynet_code_free(out) } else { leynet_string_free(out) }
    }
    return String(cString: out)
}

// Never block Swift's cooperative executor while the other party is pairing.
// Bound cancellation latency for idle reads. Never discard a successful dequeue.
private func pollRead<T: Sendable>(_ timeout: UInt32, _ read: @escaping @Sendable (UInt32) throws -> T) async throws -> T {
    let end = DispatchTime.now().uptimeNanoseconds + UInt64(timeout) * 1_000_000
    while true {
        try Task.checkCancellation()
        let now = DispatchTime.now().uptimeNanoseconds
        let slice = now >= end ? 0 : UInt32(min(100, (end - now + 999_999) / 1_000_000))
        do { return try await offload { try read(slice) } }
        catch LeyNetError.timeout {
            try Task.checkCancellation()
            if DispatchTime.now().uptimeNanoseconds >= end { throw LeyNetError.timeout }
        }
    }
}

private func offload<T: Sendable>(_ body: @escaping @Sendable () throws -> T) async throws -> T {
    try Task.checkCancellation()
    return try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(with: Result(catching: body))
        }
    }
}

public struct TransferReceipt: Equatable, Sendable {
    public let bytes: UInt64
    public let resumedFrom: UInt64
    public let sha256: Data
    fileprivate init(_ raw: LeyNetTransferReceipt) {
        bytes = raw.bytes
        resumedFrom = raw.resumed_from
        sha256 = withUnsafeBytes(of: raw.sha256) { Data($0) }
    }
}

public enum DeploymentProfile: UInt8, Sendable { case desktop, constrained, mobile, server }
/// Application-owned X25519 slots. A nil salt selects the root. The
/// agreement operation writes exactly 32 raw bytes and must verify the
/// requested public key. Buffers are borrowed only during the call.
public protocol LeyNetStaticKeys: AnyObject, Sendable {
    /// Return true only if you verified that the keys cannot leave the device.
    var isHardware: Bool { get }
    func publicKey(salt: Data?) throws -> Data
    func agree(salt: Data?, publicKey: Data, peer: Data, into output: UnsafeMutableRawBufferPointer) throws
}

public extension LeyNetStaticKeys { var isHardware: Bool { false } }
/// Who can get at a device's key, weakest first. `hardware` is the key store's
/// own statement. `NetworkHealth.keyProtection` reports the level in use.
public enum KeyProtection: UInt8, Decodable, Sendable, Comparable {
    case software, wrapped, delegated, hardware
    public init(from decoder: any Decoder) throws {
        let name = try decoder.singleValueContainer().decode(String.self)
        switch name {
        case "software": self = .software
        case "wrapped": self = .wrapped
        case "delegated": self = .delegated
        case "hardware": self = .hardware
        default: throw LeyNetError.internalError
        }
    }
    public static func < (a: KeyProtection, b: KeyProtection) -> Bool { a.rawValue < b.rawValue }
}

private final class KeyContext {
    let device: any LeyNetStaticKeys
    init(_ device: any LeyNetStaticKeys) { self.device = device }
    static func context(_ pointer: UnsafeMutableRawPointer) -> Unmanaged<KeyContext> {
        Unmanaged<KeyContext>.fromOpaque(pointer)
    }
    func table() -> LeyNetKeyStore {
        LeyNetKeyStore(context: Unmanaged.passUnretained(self).toOpaque(),
            retain: { if let p = $0 { _ = KeyContext.context(p).retain() } },
            release: { if let p = $0 { KeyContext.context(p).release() } },
            public_key: { p, salt, out in
                guard let p, let out else { return false }
                let device = KeyContext.context(p).takeUnretainedValue().device
                guard let card = try? device.publicKey(salt: salt.map { Data(bytes: $0, count: 16) }),
                      card.count == 32 else { return false }
                card.copyBytes(to: out, count: 32)
                return true
            },
            agree: { p, salt, card, peer, out in
                guard let p, let card, let peer, let out else { return false }
                do {
                    let device = KeyContext.context(p).takeUnretainedValue().device
                    try device.agree(salt: salt.map { Data(bytes: $0, count: 16) },
                        publicKey: Data(bytes: card, count: 32), peer: Data(bytes: peer, count: 32),
                        into: UnsafeMutableRawBufferPointer(start: out, count: 32))
                    return true
                } catch { return false }
            },
            hardware: device.isHardware)
    }
}

public final class LeyNetNetworkHandle: @unchecked Sendable {
    fileprivate let raw: OpaquePointer
    public enum Access: UInt8, Sendable { case full = 0, services = 1, packets = 2 }

    /// Set `wrapped` if the key is stored encrypted by a platform key.
    public init(secret32: Data, namespace: String, directory: String? = nil, meeting: String? = nil,
                configJSON: String? = nil, profile: DeploymentProfile = .desktop, extensions: NetworkExtensions? = nil,
                requiring minimum: KeyProtection = .software, wrapped: Bool = false) throws {
        guard secret32.count == 32 else { throw LeyNetError.invalidArgument }
        raw = try secret32.withUnsafeBytes { buffer in
            try Self.create([namespace, directory, meeting, configJSON], profile, extensions, minimum) {
                $0.secret32 = buffer.bindMemory(to: UInt8.self).baseAddress
                $0.wrapped = wrapped
            }
        }
    }

    public init(keyStore: any LeyNetStaticKeys, namespace: String, directory: String? = nil, meeting: String? = nil,
                configJSON: String? = nil, profile: DeploymentProfile = .desktop, extensions: NetworkExtensions? = nil,
                requiring minimum: KeyProtection = .software) throws {
        let context = KeyContext(keyStore)
        var table = context.table()
        raw = try withExtendedLifetime(context) {
            try withUnsafePointer(to: &table) { keys in
                try Self.create([namespace, directory, meeting, configJSON], profile, extensions, minimum) { $0.keys = keys }
            }
        }
    }

    private static func create(_ text: [String?], _ profile: DeploymentProfile, _ extensions: NetworkExtensions?,
                               _ minimum: KeyProtection, identity: (inout LeyNetOptions) -> Void) throws -> OpaquePointer {
        try withCStrings(text) { strings in
            var options = LeyNetOptions()
            options.size = MemoryLayout<LeyNetOptions>.size
            options.app_namespace = strings[0]
            options.directory = strings[1]
            options.meeting = strings[2]
            options.config_json = strings[3]
            options.profile = profile.rawValue
            options.require_protection = minimum.rawValue
            identity(&options)
            var created: OpaquePointer?
            if let extensions {
                let adapter = ExtensionContext(extensions)
                var hooks = adapter.table()
                try withExtendedLifetime(adapter) {
                    try withUnsafePointer(to: &hooks) {
                        options.extensions = $0
                        try checked(leynet_network_create(&options, &created))
                    }
                }
            } else {
                try checked(leynet_network_create(&options, &created))
            }
            guard let created else { throw LeyNetError.internalError }
            return created
        }
    }

    deinit { leynet_network_free(raw) }

    public func invite(access: Access = .services) async throws -> String {
        try await offload { try resultString(secret: true) { leynet_network_invite(self.raw, access.rawValue, $0) } }
    }
    public func accept() async throws -> String {
        try await withTaskCancellationHandler {
            try await offload { try resultString { leynet_network_accept(self.raw, $0) } }
        } onCancel: {
            DispatchQueue.global().async { _ = leynet_network_cancel_invite(self.raw) }
        }
    }
    public func cancelInvite() async throws {
        try await offload { try checked(leynet_network_cancel_invite(self.raw)) }
    }
    public func pair(_ code: String) async throws -> String {
        guard !code.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload { try resultString { leynet_network_pair(self.raw, code, $0) } }
    }
    public func setMember(_ peer: String, name: String, access: Access) async throws {
        guard !name.utf8.contains(0), !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_set_member(self.raw, peer, name, access.rawValue)) }
    }
    public func forget(_ peer: String) async throws {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_forget(self.raw, peer)) }
    }
    public func snapshotJSON() throws -> String {
        try resultString { leynet_network_snapshot(raw, $0) }
    }
    public func open(_ name: String, peer: String, service: Bool = false) async throws -> LeyNetMessagesHandle {
        try await openMessages(name, peer) { $0.service = service }
    }
    public func openStream(_ name: String, peer: String, stream: UInt32) async throws -> LeyNetMessagesHandle {
        guard stream > 0 else { throw LeyNetError.invalidArgument }
        return try await openMessages(name, peer) { $0.stream = stream }
    }
    fileprivate func openMessages(_ name: String, _ peer: String,
                                  configure: @escaping @Sendable (inout LeyNetChannelOptions) -> Void) async throws -> LeyNetMessagesHandle {
        try await offload {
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
    public func sendFile(_ name: String, peer: String, source: URL, control: TransferControl? = nil) async throws -> TransferReceipt {
        try await transfer([peer, name, nil], source, control) { _ in }
    }
    public func receiveFile(_ name: String, peer: String, destination: URL, limit: UInt64, control: TransferControl? = nil) async throws -> TransferReceipt {
        try await transfer([peer, name, nil], destination, control) {
            $0.receive = true
            $0.limit = limit
        }
    }
    /// Strings are the peer, the name and the recovery key.
    fileprivate func transfer(_ text: [String?], _ file: URL, _ control: TransferControl?,
                              configure: @escaping @Sendable (inout LeyNetTransferOptions) -> Void) async throws -> TransferReceipt {
        guard file.isFileURL else { throw LeyNetError.invalidArgument }
        let transfer = try control ?? TransferControl()
        return try await withTaskCancellationHandler {
            try await offload {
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
    public func inject(_ packet: Data, layer: UInt8 = 0) throws {
        try packet.withUnsafeBytes { buf in
            try checked(leynet_network_inject(raw, layer, buf.bindMemory(to: UInt8.self).baseAddress, packet.count))
        }
    }
    public func readPacket() throws -> (layer: UInt8, packet: Data)? {
        var bytes: UnsafeMutablePointer<UInt8>?
        var layer: UInt8 = 0
        var count = 0
        let status = leynet_network_read(raw, &layer, &bytes, &count)
        if status == LEYNET_EMPTY { return nil }
        try checked(status)
        guard let bytes else { throw LeyNetError.internalError }
        defer { leynet_bytes_free(bytes, count) }
        return (layer, Data(bytes: bytes, count: count))
    }
}

public final class LeyNetMessagesHandle: @unchecked Sendable {
    private let raw: OpaquePointer
    private let network: LeyNetNetworkHandle

    fileprivate init(_ handle: OpaquePointer, _ network: LeyNetNetworkHandle) {
        raw = handle
        self.network = network
    }
    deinit { leynet_messages_free(raw) }

    /// Returns once the peer has the message. A timeout of 0 waits without a limit.
    public func send(_ data: Data, stream: UInt32 = 1, timeoutMilliseconds: UInt32 = 0) async throws {
        try await offload {
            try data.withUnsafeBytes { buf in
                try checked(leynet_messages_send(self.raw, stream, buf.bindMemory(to: UInt8.self).baseAddress,
                                                 data.count, timeoutMilliseconds))
            }
        }
    }
    /// Send many messages without waiting a round trip for each. Call `flush`
    /// to learn that the peer has them, and before releasing the channel.
    public func queue(_ data: Data, stream: UInt32 = 1) async throws {
        try await offload {
            try data.withUnsafeBytes { buf in
                try checked(leynet_messages_queue(self.raw, stream, buf.bindMemory(to: UInt8.self).baseAddress, data.count))
            }
        }
    }
    public func flush(timeoutMilliseconds: UInt32 = 0) async throws {
        try await offload { try checked(leynet_messages_flush(self.raw, timeoutMilliseconds)) }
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
    public func statsJSON() throws -> String {
        try resultString { leynet_messages_stats(raw, $0) }
    }
}

public enum Delivery: UInt8, Sendable { case ordered, datagram, sequenced, latest }
public enum ChannelPriority: UInt8, Sendable { case normal, background, interactive }
public enum NetworkOperation: UInt8, Sendable { case suspend, resume, rebind }
public enum ChannelState: String, Decodable, Sendable {
    case opening, ready, reconnecting, denied, unavailable, closed
    case deliveryUncertain = "delivery_uncertain"
}
public enum ChannelKind: String, Decodable, Sendable {
    case messages = "Messages", service = "Service", stream = "Stream", file = "File"
    case datagram = "Datagram", sequenced = "Sequenced", latest = "Latest", rpc = "Rpc"
}
public struct NetworkEvent: Decodable, Sendable {
    public enum Kind: String, Decodable, Sendable {
        case enrollmentPending = "enrollment_pending", paired, memberUpdated = "member_updated", forgotten, suspended, resumed, shutdown, channel
    }
    public let event: Kind
    public let peer: String?
    public let route: String?
    public let state: String?
    public let kind: ChannelKind?
    public var channelState: ChannelState? { state.flatMap(ChannelState.init(rawValue:)) }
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
public struct TransferProgress: Decodable, Sendable {
    public let bytes, total, resumedFrom: UInt64
    public let published: Bool
}
private func decode<T: Decodable>(_ text: String) throws -> T {
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    return try decoder.decode(T.self, from: Data(text.utf8))
}

public final class TransferControl: @unchecked Sendable {
    fileprivate let raw: OpaquePointer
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
    public static func invitation(_ code: String, asSVG: Bool = false) throws -> String {
        guard !code.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try resultString(secret: true) { leynet_code_format(code, asSVG ? 2 : 1, $0) }
    }
    public func lifecycle(_ operation: NetworkOperation) async throws {
        try await offload { try checked(leynet_network_lifecycle(self.raw, operation.rawValue)) }
    }
    public func connect(_ name: String, peer: String, delivery: Delivery = .ordered,
                        priority: ChannelPriority = .normal, expiryMilliseconds: UInt32 = 0,
                        passive: Bool = false, timeoutMilliseconds: UInt32 = 30000) async throws -> LeyNetMessagesHandle {
        try await openMessages(name, peer) {
            $0.mode = delivery.rawValue
            $0.priority = priority.rawValue
            $0.ttl_ms = expiryMilliseconds
            $0.passive = passive
            $0.timeout_ms = timeoutMilliseconds
        }
    }
}

extension LeyNetMessagesHandle {
    public func statistics() throws -> ChannelStatistics { try decode(statsJSON()) }
}

public struct NearbyDevice: Codable, Equatable, Sendable {
    public let name, card, meeting: String
    public init(name: String, card: String, meeting: String) {
        self.name = name
        self.card = card
        self.meeting = meeting
    }
}

extension LeyNetNetworkHandle {
    public func announce(_ name: String, to destination: String) async throws {
        guard !name.utf8.contains(0), !destination.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_announce(self.raw, name, destination)) }
    }
    public func discover(bind: String, timeoutMilliseconds: UInt32 = 1000) async throws -> [NearbyDevice] {
        guard !bind.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload {
            try decode(resultString { leynet_network_discover(self.raw, bind, timeoutMilliseconds, $0) })
        }
    }
    public func pair(_ code: String, verified device: NearbyDevice) async throws -> String {
        guard !code.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        let json = String(decoding: try JSONEncoder().encode(device), as: UTF8.self)
        return try await offload { try resultString { leynet_network_pair_verified(self.raw, code, json, $0) } }
    }
    /// Accept incoming requests. A nil list admits all eligible members.
    public func serve(_ name: String, allow peers: [String]? = nil) async throws -> LeyNetServiceHandle {
        guard !name.utf8.contains(0), peers.map({ !$0.isEmpty && $0.allSatisfy {
            $0.utf8.count == 16 && !$0.utf8.contains(0) && !$0.contains(",")
        } }) ?? true else { throw LeyNetError.invalidArgument }
        return try await offload {
            var handle: OpaquePointer?
            try checked(leynet_serve(self.raw, name, peers?.joined(separator: ","), &handle))
            guard let handle else { throw LeyNetError.internalError }
            return LeyNetServiceHandle(handle, self)
        }
    }
    public func service(_ name: String, peer: String, listen: Bool = false,
                        timeoutMilliseconds: UInt32 = 30000) async throws -> LeyNetServiceHandle {
        guard !name.utf8.contains(0), !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload {
            var handle: OpaquePointer?
            try checked(leynet_service_open(self.raw, peer, name, listen, timeoutMilliseconds, &handle))
            guard let handle else { throw LeyNetError.internalError }
            return LeyNetServiceHandle(handle, self)
        }
    }
}

public struct OperationReceipt: Decodable, Sendable {
    public let sequence: UInt64
    public let commandSha256, stateSha256: [UInt8]
}
public final class LeyNetServiceHandle: @unchecked Sendable {
    private let raw: OpaquePointer
    private let network: LeyNetNetworkHandle
    fileprivate init(_ raw: OpaquePointer, _ network: LeyNetNetworkHandle) {
        self.raw = raw
        self.network = network
    }
    deinit { leynet_service_free(raw) }
    public func submit(_ data: Data, writer: String, timeoutMilliseconds: UInt32 = 30000) async throws -> OperationReceipt {
        guard !writer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload {
            try data.withUnsafeBytes { bytes in
                try decode(resultString { leynet_service_submit(self.raw, writer,
                    bytes.bindMemory(to: UInt8.self).baseAddress, data.count, timeoutMilliseconds, $0) })
            }
        }
    }
    public func commit(_ data: Data, sequence: UInt64, timeoutMilliseconds: UInt32 = 30000) async throws -> OperationReceipt {
        try await offload {
            try data.withUnsafeBytes { bytes in
                try decode(resultString { leynet_service_commit(self.raw, sequence,
                    bytes.bindMemory(to: UInt8.self).baseAddress, data.count, timeoutMilliseconds, $0) })
            }
        }
    }
    public func call(_ data: Data, timeoutMilliseconds: UInt32 = 30000) async throws -> LeyNetCallHandle {
        try await offload {
            var call: OpaquePointer?
            try data.withUnsafeBytes { bytes in
                try checked(leynet_service_call(self.raw, bytes.bindMemory(to: UInt8.self).baseAddress,
                                                data.count, timeoutMilliseconds, &call))
            }
            guard let call else { throw LeyNetError.internalError }
            return LeyNetCallHandle(call, self)
        }
    }
    public func accept(timeoutMilliseconds: UInt32 = 30000) async throws -> LeyNetCallHandle {
        try await offload {
            var call: OpaquePointer?
            try checked(leynet_service_accept(self.raw, timeoutMilliseconds, &call))
            guard let call else { throw LeyNetError.internalError }
            return LeyNetCallHandle(call, self)
        }
    }
}

public final class LeyNetCallHandle: @unchecked Sendable {
    private let raw: OpaquePointer
    private let service: LeyNetServiceHandle
    fileprivate init(_ raw: OpaquePointer, _ service: LeyNetServiceHandle) {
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
            try await offload(body)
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
                try checked(leynet_call_reply(self.raw, bytes.bindMemory(to: UInt8.self).baseAddress, data.count, false))
            }
        }
    }
    /// Answer `submit` and `commit` durably. The closure gets the stored state
    /// and the command and returns the next state, without outside effects. It
    /// is stored before the caller hears about it. Returns false if this
    /// command was applied before. Use one private directory per service and peer.
    @discardableResult
    public func apply(directory: String, _ reduce: @escaping @Sendable (Data, Data) throws -> Data) async throws -> Bool {
        try await operation {
            var state: UnsafeMutablePointer<UInt8>?, command: UnsafeMutablePointer<UInt8>?
            var stateCount = 0, commandCount = 0
            let status = directory.withCString {
                leynet_call_begin(self.raw, $0, &state, &stateCount, &command, &commandCount)
            }
            if status == LEYNET_EMPTY { return false }
            try checked(status)
            defer { leynet_bytes_free(state, stateCount); leynet_bytes_free(command, commandCount) }
            func copy(_ bytes: UnsafeMutablePointer<UInt8>?, _ count: Int) -> Data { bytes.map { Data(bytes: $0, count: count) } ?? Data() }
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

public struct Enrollment: Sendable {
    public let card: String
    public let access: LeyNetNetworkHandle.Access
}
private final class Approval: @unchecked Sendable {
    let raw: OpaquePointer
    let enrollment: Enrollment
    init(network: LeyNetNetworkHandle) throws {
        var handle: OpaquePointer?
        var mode: UInt8 = 0
        let card = try resultString { leynet_network_review(network.raw, $0, &mode, &handle) }
        guard let handle, let access = LeyNetNetworkHandle.Access(rawValue: mode) else {
            leynet_approval_free(handle)
            throw LeyNetError.internalError
        }
        raw = handle
        enrollment = Enrollment(card: card, access: access)
    }
    deinit { leynet_approval_free(raw) }
}
extension LeyNetNetworkHandle {
    public func accept(approving decide: @escaping @Sendable (Enrollment) async throws -> Bool) async throws -> String {
        try await approve(previous: nil, decide: decide)
    }
    public func replace(_ previous: String, approving decide: @escaping @Sendable (Enrollment) async throws -> Bool) async throws -> String {
        guard !previous.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await approve(previous: previous, decide: decide)
    }
    private func approve(previous: String?, decide: @escaping @Sendable (Enrollment) async throws -> Bool) async throws -> String {
        try await withTaskCancellationHandler {
            let pending = try await offload { try Approval(network: self) }
            guard try await decide(pending.enrollment) else { throw LeyNetError.denied }
            return try await offload { try resultString { leynet_approval_confirm(pending.raw, 0, previous, $0) } }
        } onCancel: { DispatchQueue.global().async { _ = leynet_network_cancel_invite(self.raw) } }
    }
    public func pendingEnrollments() throws -> [String] {
        try decode(resultString { leynet_network_pending(raw, $0) })
    }
    public func reconcile(_ peer: String, timeoutMilliseconds: UInt32 = 15000) async throws {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_reconcile(self.raw, peer, timeoutMilliseconds)) }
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
    public func transferJob(_ name: String, peer: String, file: URL, key: String,
                            receiveLimit: UInt64? = nil, attempts: UInt8 = 3,
                            reconcile: Bool = false, control: TransferControl? = nil) async throws -> TransferReceipt {
        try await transfer([peer, name, key], file, control) {
            $0.receive = receiveLimit != nil
            $0.limit = receiveLimit ?? 0
            $0.attempts = attempts
            $0.reconcile = reconcile
        }
    }
}

#if canImport(Security)
import Security

extension LeyNetNetworkHandle {
    /// The application owns provisioning and user presence policy for its wrapping key.
    /// LeyNet still needs the unwrapped root in memory while the host is running.
    public convenience init(wrappedIdentity: Data, wrappingKey: SecKey, namespace: String,
                            directory: String, meeting: String? = nil, profile: DeploymentProfile = .mobile) throws {
        let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorX963SHA256AESGCM
        guard SecKeyIsAlgorithmSupported(wrappingKey, .decrypt, algorithm),
              let decrypted = SecKeyCreateDecryptedData(wrappingKey, algorithm, wrappedIdentity as CFData, nil)
        else { throw LeyNetError.authentication }
        var secret = decrypted as Data
        defer { secret.resetBytes(in: 0..<secret.count) }
        try self.init(secret32: secret, namespace: namespace, directory: directory, meeting: meeting, profile: profile, wrapped: true)
    }
}
#endif

public struct GroupReceipt: Decodable, Sendable {
    public enum Delivery: String, Decodable, Sendable { case pending, acknowledged, uncertain, revoked }
    public let recipients: [String: Delivery]
}
public final class LeyNetGroupHandle: @unchecked Sendable {
    private let raw: OpaquePointer
    private let network: LeyNetNetworkHandle
    fileprivate init(_ handle: OpaquePointer, _ network: LeyNetNetworkHandle) {
        raw = handle
        self.network = network
    }
    deinit { leynet_group_free(raw) }
    public func send(_ bytes: Data) async throws -> GroupReceipt {
        try await offload {
            try bytes.withUnsafeBytes { buffer in
                try decode(resultString { leynet_group_send(self.raw, buffer.bindMemory(to: UInt8.self).baseAddress, bytes.count, $0) })
            }
        }
    }
}
extension LeyNetNetworkHandle {
    public func openGroup(_ name: String, peers: [String]) async throws -> LeyNetGroupHandle {
        guard !name.utf8.contains(0), peers.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") }) else { throw LeyNetError.invalidArgument }
        return try await offload {
            var handle: OpaquePointer?
            try checked(leynet_group_open(self.raw, peers.joined(separator: ","), name, &handle))
            guard let handle else { throw LeyNetError.internalError }
            return LeyNetGroupHandle(handle, self)
        }
    }
    public func setOnDemand(_ enabled: Bool) throws {
        try checked(leynet_network_set_on_demand(raw, enabled ? 1 : 0))
    }
    public func diagnosticsJSON() throws -> String {
        try resultString { leynet_network_diagnostics(raw, $0) }
    }
    public func revoked() throws -> [String] {
        try decode(resultString { leynet_network_revoked(raw, $0) })
    }
    public func revoke(_ peer: String) async throws {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_revoke(self.raw, peer)) }
    }
    public func allowReenrollment(_ peer: String) async throws {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_allow_reenrollment(self.raw, peer)) }
    }
}

public struct UnresolvedOperation: Decodable, Sendable {
    public let key, operation, retry, action: String
    public let epoch: UInt64?
    public let canAbandon, canRetire: Bool
    public var kind: OperationKind? { OperationKind(rawValue: operation) }
    public var retryStrategy: RetryStrategy? { RetryStrategy(rawValue: retry) }
}

public struct TopicLag: Decodable, Sendable {
    public let epoch, position: UInt64
    public let lag: [String: UInt64]
}

public final class OrderedTopic: @unchecked Sendable {
    private let raw: OpaquePointer
    private let network: LeyNetNetworkHandle
    fileprivate init(_ handle: OpaquePointer, _ network: LeyNetNetworkHandle) {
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
        guard peers.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") }) else { throw LeyNetError.invalidArgument }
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
    fileprivate init(_ handle: OpaquePointer, _ network: LeyNetNetworkHandle) {
        raw = handle
        self.network = network
    }
    deinit { leynet_subscriber_free(raw) }
    /// Ask a later epoch about a send in an earlier one. nil means it was
    /// definitely not committed. Missing evidence throws.
    public func reconcileEpoch(writer: String, epoch: UInt64) async throws -> UInt64? {
        guard !writer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload {
            var position: UInt64 = 0
            try checked(leynet_subscriber_reconcile(self.raw, writer, epoch, &position))
            return position == 0 ? nil : position
        }
    }
    public func send(_ data: Data, writer: String) async throws -> UInt64 {
        guard !writer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload {
            var position: UInt64 = 0
            try data.withUnsafeBytes { buffer in
                try checked(leynet_subscriber_publish(self.raw, writer, buffer.bindMemory(to: UInt8.self).baseAddress, data.count, &position))
            }
            return position
        }
    }
    public func next() async throws -> Publication? {
        try await offload {
            var position: UInt64 = 0, sequence: UInt64 = 0
            var author: UnsafeMutablePointer<CChar>?
            var bytes: UnsafeMutablePointer<UInt8>?
            var length = 0
            let result = leynet_subscriber_next(self.raw, &position, &author, &sequence, &bytes, &length)
            if result == LEYNET_EMPTY { return nil }
            try checked(result)
            defer { leynet_string_free(author); leynet_bytes_free(bytes, length) }
            guard let author else { throw LeyNetError.internalError }
            return Publication(position: position, sequence: sequence, author: String(cString: author),
                               data: bytes.map { Data(bytes: $0, count: length) } ?? Data())
        }
    }
    public func acknowledge(_ position: UInt64) async throws {
        try await offload { try checked(leynet_subscriber_acknowledge(self.raw, position)) }
    }
}

public final class ManagedTransport: @unchecked Sendable {
    private let raw: OpaquePointer
    fileprivate init(_ handle: OpaquePointer) { raw = handle }
    deinit { leynet_transport_free(raw) }
    public func update(_ link: UInt8, mtu: UInt16, rttMilliseconds: UInt32, lossPerMille: UInt16, metered: Bool) throws {
        try checked(leynet_transport_path(raw, link, mtu, rttMilliseconds, lossPerMille, metered))
    }
    public func ingest(_ data: Data, on link: UInt8) throws {
        try data.withUnsafeBytes { try checked(leynet_transport_ingest(raw, link, $0.bindMemory(to: UInt8.self).baseAddress, data.count)) }
    }
    public func egress(_ link: UInt8) throws -> (peer: String, data: Data)? {
        var peer: UnsafeMutablePointer<CChar>?
        var bytes: UnsafeMutablePointer<UInt8>?
        var length = 0
        let result = leynet_transport_egress(raw, link, &peer, &bytes, &length)
        if result == LEYNET_EMPTY { return nil }
        try checked(result)
        defer { leynet_string_free(peer); leynet_bytes_free(bytes, length) }
        guard let peer, let bytes else { throw LeyNetError.internalError }
        return (String(cString: peer), Data(bytes: bytes, count: length))
    }
}

extension LeyNetNetworkHandle {
    public func transport(links: UInt8 = 1) throws -> ManagedTransport {
        var handle: OpaquePointer?
        try checked(leynet_transport_open(raw, links, &handle))
        guard let handle else { throw LeyNetError.internalError }
        return ManagedTransport(handle)
    }
    public func setRateLimit(_ bytesPerSecond: UInt32) throws {
        try checked(leynet_network_rate_limit(raw, bytesPerSecond))
    }
    public func realtime(_ name: String, peer: String, passive: Bool = false) async throws -> LeyNetMessagesHandle {
        try await connect(name, peer: peer, delivery: .sequenced, priority: .interactive, expiryMilliseconds: 150, passive: passive)
    }
    public func background(_ name: String, peer: String, passive: Bool = false) async throws -> LeyNetMessagesHandle {
        try await connect(name, peer: peer, priority: .background, passive: passive)
    }
    public func unresolved() async throws -> [UnresolvedOperation] {
        try await offload { try decode(resultString { leynet_network_unresolved(self.raw, $0) }) }
    }
    public func devices(_ account: String) throws -> [String] {
        guard !account.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try decode(resultString { leynet_network_devices(raw, account, $0) })
    }
    public func setInterests(_ pairs: [(String, String)]) async throws {
        let ids = pairs.flatMap { [$0.0, $0.1] }
        guard ids.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") && !$0.isEmpty }) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_interests(self.raw, ids.joined(separator: ","))) }
    }
    public func bindDevice(_ peer: String, account: String, delegate: Bool = false) async throws {
        guard !peer.utf8.contains(0), !account.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_bind_device(self.raw, account, peer, delegate)) }
    }
    public func delegated(threshold: UInt8, replacing: String? = nil) async throws -> String {
        guard replacing?.utf8.contains(0) != true else { throw LeyNetError.invalidArgument }
        return try await offload {
            let approval = try Approval(network: self)
            return try resultString { leynet_approval_confirm(approval.raw, threshold, replacing, $0) }
        }
    }
    public func vote(owner: String, verifiedCard: String, access: Access, replacing: String? = nil, timeoutMilliseconds: UInt32 = 30000) async throws {
        guard !owner.utf8.contains(0), !verifiedCard.utf8.contains(0), replacing?.utf8.contains(0) != true else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_vote(self.raw, owner, verifiedCard, access.rawValue, replacing, timeoutMilliseconds)) }
    }
    public func broadcast(_ name: String, peers: [String], directory: URL, epoch: UInt64 = 0) async throws -> OrderedTopic {
        guard !name.utf8.contains(0), directory.isFileURL, !directory.path.utf8.contains(0),
              peers.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") }) else { throw LeyNetError.invalidArgument }
        return try await offload {
            var handle: OpaquePointer?
            try checked(leynet_topic_start(self.raw, peers.joined(separator: ","), name, epoch, directory.path, &handle))
            guard let handle else { throw LeyNetError.internalError }
            return OrderedTopic(handle, self)
        }
    }
    public func subscribe(_ name: String, owner: String, epoch: UInt64 = 0) async throws -> TopicClient {
        guard !name.utf8.contains(0), !owner.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload {
            var handle: OpaquePointer?
            try checked(leynet_subscriber_open(self.raw, owner, name, epoch, &handle))
            guard let handle else { throw LeyNetError.internalError }
            return TopicClient(handle, self)
        }
    }
}

extension LeyNetNetworkHandle {
    public func stagePublication(_ name: String, peers: [String], data: Data, key: String) async throws {
        guard !key.utf8.contains(0), !name.utf8.contains(0),
              peers.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") }) else { throw LeyNetError.invalidArgument }
        try await offload {
            try data.withUnsafeBytes { buffer in
                try checked(leynet_recovery_stage(self.raw, key, peers.joined(separator: ","), name,
                    buffer.bindMemory(to: UInt8.self).baseAddress, data.count))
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
    public func retire(key: String) async throws {
        guard !key.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_recovery_retire(self.raw, key)) }
    }
}
extension LeyNetGroupHandle {
    public func deliver(key: String) async throws -> GroupReceipt {
        guard !key.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload { try decode(resultString { leynet_recovery_deliver(self.network.raw, key, self.raw, $0) }) }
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

extension LeyNetNetworkHandle {
    public func diagnostics() throws -> NetworkDiagnostics { try decode(diagnosticsJSON()) }
    public func pressure() throws -> ResourcePressure {
        try decode(resultString { leynet_network_pressure(raw, $0) })
    }
    public func contactCard() throws -> String { try resultString { leynet_network_contact_card(raw, $0) } }
    public func accountPeer(_ account: String) throws -> String {
        guard !account.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try resultString { leynet_network_account_peer(raw, account, $0) }
    }
    public func retireOwner(successor: String) async throws {
        guard !successor.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_retire_owner(self.raw, successor)) }
    }
    public func assumeOwnership(trustedDirectory: URL) async throws {
        guard trustedDirectory.isFileURL, !trustedDirectory.path.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_assume_ownership(self.raw, trustedDirectory.path)) }
    }
    public func followOwner(previous: String, verifiedCard: String) async throws {
        guard !previous.utf8.contains(0), !verifiedCard.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_follow_owner(self.raw, previous, verifiedCard)) }
    }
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

/// Route masks use primary = 1, application carrier = 2 and direct = 4.
public struct PathPreferences: Decodable, Equatable, Sendable {
    public let allowed, metered: UInt8
    public let lowPower: Bool
    public let history: UInt32
    public let costs: [UInt32]
    public init(allowed: UInt8 = 7, metered: UInt8 = 0, lowPower: Bool = false,
                history: UInt32 = 256, primary: UInt32 = 0, carrier: UInt32 = 0, direct: UInt32 = 0) {
        self.allowed = allowed
        self.metered = metered
        self.lowPower = lowPower
        self.history = history
        self.costs = [primary, carrier, direct]
    }
}

extension LeyNetNetworkHandle {
    /// How this network is doing, in words and in fields.
    public func health() async throws -> NetworkHealth {
        try await offload { try decode(resultString { leynet_network_health(self.raw, $0) }) }
    }
    public func snapshot() async throws -> NetworkSnapshot {
        try await offload { try decode(self.snapshotJSON()) }
    }
    public func setPathPreferences(_ preferences: PathPreferences) async throws {
        let p = preferences
        guard p.costs.count == 3 else { throw LeyNetError.invalidArgument }
        try await offload {
            try checked(leynet_network_path_preferences(self.raw, p.allowed, p.metered, p.lowPower ? 1 : 0,
                                                p.history, p.costs[0], p.costs[1], p.costs[2]))
        }
    }
    /// Invoked once outside native locks. The worker only retains the copied policy.
    public func updatePaths(using policy: @Sendable (NetworkSnapshot) async throws -> PathPreferences) async throws {
        let view = try await snapshot()
        try Task.checkCancellation()
        try await setPathPreferences(policy(view))
    }
}

extension LeyNetMessagesHandle {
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

public struct NetworkConditions: Decodable, Equatable, Sendable {
    public var generation: UInt64
    public var metered, channelKinds: UInt8
    public var lowBattery, thermalPressure, background: Bool
    public var weights: [UInt8]
    public init(generation: UInt64, metered: UInt8 = 0, lowBattery: Bool = false,
                thermalPressure: Bool = false, background: Bool = false,
                weights: [UInt8] = [0, 0, 0], channelKinds: UInt8 = 255) {
        self.generation = generation
        self.metered = metered
        self.lowBattery = lowBattery
        self.thermalPressure = thermalPressure
        self.background = background
        self.weights = weights
        self.channelKinds = channelKinds
    }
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
            let status = try await offload { leynet_recovery_wait(self.raw, milliseconds) }
            try Task.checkCancellation()
            if status == LEYNET_EMPTY { return false }
            try checked(status)
            return true
        } onCancel: {
            leynet_recovery_cancel(self.raw)
        }
    }
}

/// Independent cursor. It does not keep the network running.
public final class LeyNetEventSubscription: @unchecked Sendable {
    private let raw: OpaquePointer
    fileprivate init(_ raw: OpaquePointer) { self.raw = raw }
    deinit { leynet_events_free(raw) }
    public func next(timeoutMilliseconds: UInt32 = 1000) async throws -> NetworkEvent {
        try await pollRead(timeoutMilliseconds) { slice in
            try decode(resultString { leynet_events_next(self.raw, slice, $0) })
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
    public func inventory() async throws -> RecoveryInventory {
        try await offload { try decode(resultString { leynet_network_inventory(self.raw, $0) }) }
    }
    public func resources() async throws -> [ResourceUse] {
        try await offload { try decode(resultString { leynet_network_resources(self.raw, $0) }) }
    }
    public func archive(key: String) async throws {
        guard !key.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_recovery_archive(self.raw, key)) }
    }
    public func setArchiveLimit(_ count: UInt32) async throws {
        try await offload { try checked(leynet_network_archive_limit(self.raw, count)) }
    }
    public func setConditions(_ value: NetworkConditions) async throws {
        guard value.weights.count == 3 else { throw LeyNetError.invalidArgument }
        let flags: UInt8 = (value.lowBattery ? 1 : 0) | (value.thermalPressure ? 2 : 0) | (value.background ? 4 : 0)
        try await offload {
            try checked(leynet_network_conditions(self.raw, value.generation, value.metered, flags,
                value.weights[0], value.weights[1], value.weights[2], value.channelKinds))
        }
    }
    /// Run application policy outside native locks. Nil leaves the current policy in place.
    public func adapt(_ policy: (ResourcePressure, [ResourceUse]) throws -> NetworkConditions?) async throws {
        let report = try await resources()
        if let value = try policy(pressure(), report) { try await setConditions(value) }
    }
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
public struct RecoveryResult: Decodable, Sendable {
    public enum Outcome: String, Decodable, Sendable { case completed, deferred, review, busy }
    public let key, action: String
    public let operation: OperationKind
    public let outcome: Outcome
}

extension ChannelKind {
    fileprivate static let kinds: [ChannelKind] = [.messages, .service, .stream, .file, .datagram, .sequenced, .latest, .rpc]
    public var mask: UInt8 { 1 << index }
    fileprivate var index: UInt8 { UInt8(Self.kinds.firstIndex(of: self) ?? 255) }
}

/// Exclusive atomic storage of a complete profile. A nil result means absent.
public protocol LeyNetProfileStore: AnyObject, Sendable {
    func load() throws -> Data?
    func commit(_ profile: Data) throws
    /// A member's copy of the owner's directory, at most 4 MiB. Storing it
    /// lets the member restart while the owner is away.
    func loadDirectory() throws -> Data?
    func commitDirectory(_ directory: Data) throws
}
extension LeyNetProfileStore {
    public func loadDirectory() throws -> Data? { nil }
    public func commitDirectory(_ directory: Data) throws {}
}

public struct NetworkExtensions: Sendable {
    public typealias Admission = @Sendable (String, String, ChannelKind) -> Bool
    public let storage: (any LeyNetProfileStore)?
    public let allow: Admission?
    public init(storage: (any LeyNetProfileStore)? = nil, allow: Admission? = nil) {
        self.storage = storage
        self.allow = allow
    }
}

private final class ExtensionContext {
    let hooks: NetworkExtensions
    // Profile reads are serialized by the Rust single-writer store.
    var pending: Data?
    init(_ hooks: NetworkExtensions) { self.hooks = hooks }
    static func context(_ p: UnsafeMutableRawPointer) -> Unmanaged<ExtensionContext> {
        Unmanaged<ExtensionContext>.fromOpaque(p)
    }
    private static func read(_ p: UnsafeMutableRawPointer?, _ buffer: UnsafeMutablePointer<UInt8>?, _ length: Int,
                             _ load: (any LeyNetProfileStore) throws -> Data?) -> Int64 {
        guard let p else { return -1 }
        let ctx = context(p).takeUnretainedValue()
        if let buffer {
            defer { ctx.pending = nil }
            guard let data = ctx.pending, data.count == length else { return -1 }
            data.copyBytes(to: buffer, count: length)
            return Int64(length)
        }
        do {
            guard let store = ctx.hooks.storage, let data = try load(store) else { return 0 }
            guard !data.isEmpty else { return -1 }
            ctx.pending = data
            return Int64(data.count)
        } catch { return -1 }
    }
    private static func write(_ p: UnsafeMutableRawPointer?, _ bytes: UnsafePointer<UInt8>?, _ length: Int,
                              _ commit: (any LeyNetProfileStore, Data) throws -> Void) -> Bool {
        guard let p, let bytes, let store = context(p).takeUnretainedValue().hooks.storage else { return false }
        do {
            try commit(store, Data(bytes: bytes, count: length))
            return true
        } catch { return false }
    }
    func table() -> LeyNetExtensions {
        var table = LeyNetExtensions()
        table.context = Unmanaged.passUnretained(self).toOpaque()
        table.retain = { if let p = $0 { _ = ExtensionContext.context(p).retain() } }
        table.release = { if let p = $0 { ExtensionContext.context(p).release() } }
        if hooks.storage != nil {
            table.load = { p, buffer, length in ExtensionContext.read(p, buffer, length) { try $0.load() } }
            table.commit = { p, bytes, length in ExtensionContext.write(p, bytes, length) { try $0.commit($1) } }
            table.load_directory = { p, buffer, length in
                ExtensionContext.read(p, buffer, length) { try $0.loadDirectory() }
            }
            table.commit_directory = { p, bytes, length in
                ExtensionContext.write(p, bytes, length) { try $0.commitDirectory($1) }
            }
        }
        if hooks.allow != nil {
            table.allow = { p, id, name, kind in
                guard let p, let id, let name, Int(kind) < ChannelKind.kinds.count,
                      let allow = ExtensionContext.context(p).takeUnretainedValue().hooks.allow else { return false }
                return allow(String(cString: id), String(cString: name), ChannelKind.kinds[Int(kind)])
            }
        }
        return table
    }
}

extension LeyNetNetworkHandle {
    public func connectivity(peer: String, kind: ChannelKind = .messages) async throws -> Connectivity {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload { try decode(resultString { leynet_network_connectivity(self.raw, peer, kind.index, $0) }) }
    }
    public func setLimits(_ limits: PeerLimits, peer: String) async throws {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_peer_limits(self.raw, peer, limits.channelKinds, limits.bytesPerSecond)) }
    }
    public func resumeSafe(timeoutMilliseconds: UInt32 = 5000) async throws -> [RecoveryResult] {
        try await offload { try decode(resultString { leynet_network_resume_safe(self.raw, timeoutMilliseconds, $0) }) }
    }
    public func discover(using scan: () async throws -> [NearbyDevice]) async throws -> [NearbyDevice] {
        try Task.checkCancellation()
        var generation: UInt64 = 0
        try checked(leynet_network_discovery_generation(raw, &generation))
        let devices = try await scan()
        try Task.checkCancellation()
        guard devices.count <= 1024 else { throw LeyNetError.capacity }
        let json = String(decoding: try JSONEncoder().encode(devices), as: UTF8.self)
        try checked(leynet_network_validate_discovery(raw, generation, json))
        return devices
    }
    /// Export local observations after a caller-owned cursor, outside the native lock.
    public func exportTelemetry(after cursor: UInt64, to sink: (NetworkDiagnostics.Observation) throws -> Void) async throws -> UInt64 {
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

/// A peer reference bound to one network. Admission is checked on every open.
public struct LeyNetPeer: Sendable {
    fileprivate let network: LeyNetNetworkHandle
    public let id: String

    public func channel(_ name: String, delivery: Delivery = .ordered, priority: ChannelPriority = .normal,
                        expiryMilliseconds: UInt32 = 0, timeoutMilliseconds: UInt32 = 30000) async throws -> LeyNetMessagesHandle {
        try await network.connect(name, peer: id, delivery: delivery, priority: priority,
                                  expiryMilliseconds: expiryMilliseconds, timeoutMilliseconds: timeoutMilliseconds)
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

    fileprivate init(network: LeyNetNetworkHandle, name: String, peers: [String]?) throws {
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

extension LeyNetMessagesHandle {
    public var peerID: String {
        get throws { try resultString { leynet_messages_peer(raw, $0) } }
    }
}

extension LeyNetNetworkHandle {
    public func pairPeer(_ code: String) async throws -> LeyNetPeer {
        LeyNetPeer(network: self, id: try await pair(code))
    }
    public func peer(_ id: String) -> LeyNetPeer { LeyNetPeer(network: self, id: id) }
    /// Allow the given devices, or every present and future member if nil.
    public func listen(_ name: String, allow peers: [String]?) async throws -> LeyNetListenerHandle {
        try await offload { try LeyNetListenerHandle(network: self, name: name, peers: peers) }
    }
    /// Checks the root and existing salts without starting a network.
    public static func checkKeyStore(_ keys: any LeyNetStaticKeys, salts: [Data] = []) async throws {
        guard salts.count <= 7, salts.allSatisfy({ $0.count == 16 }) else { throw LeyNetError.invalidArgument }
        try await offload {
            let context = KeyContext(keys)
            var table = context.table()
            let data = Data(salts.joined())
            try withExtendedLifetime(context) {
                try data.withUnsafeBytes { bytes in
                    try checked(leynet_key_store_check(&table, bytes.bindMemory(to: UInt8.self).baseAddress, salts.count))
                }
            }
        }
    }
    /// Runs only in the caller's task. Cancellation leaves submitted work in the journal.
    public func maintain(intervalSeconds: UInt32 = 30, timeoutMilliseconds: UInt32 = 5000,
                         onPass: ([RecoveryResult]) async throws -> Void) async throws {
        guard (1...86400).contains(intervalSeconds) else { throw LeyNetError.configuration }
        let watch = try RecoveryWatch(raw)
        repeat {
            try Task.checkCancellation()
            let results = try await resumeSafe(timeoutMilliseconds: timeoutMilliseconds)
            try await onPass(results)
        } while try await watch.wait(intervalSeconds * 1000)
    }
    public func reopenTransfer(key: String, file: URL, attempts: UInt8 = 3,
                               reconcile: Bool = false, control: TransferControl? = nil) async throws -> TransferReceipt {
        try await transfer([nil, nil, key], file, control) {
            $0.attempts = attempts
            $0.reconcile = reconcile
        }
    }
}

import CLeyNet
import Foundation

public enum NetworkOperation: UInt8, Sendable { case suspend, resume, rebind }

public struct NearbyDevice: Codable, Equatable, Sendable {
    public let name, card, meeting: String
    public init(name: String, card: String, meeting: String) {
        self.name = name
        self.card = card
        self.meeting = meeting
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

/// Application-layer LeyNet network handle.
public final class LeyNetNetworkHandle: @unchecked Sendable {
    internal let raw: OpaquePointer
    public enum Access: UInt8, Sendable { case full = 0, services = 1, packets = 2 }

    /// Protocol identifier returned by `leynet_version()` (for example `"leynet/v1"`).
    public static var version: String { String(cString: leynet_version()) }

    /// Set `wrapped` if the key is stored encrypted by a platform key.
    public init(
        secret32: Data,
        namespace: String,
        directory: String? = nil,
        meeting: String? = nil,
        configJSON: String? = nil,
        profile: DeploymentProfile = .desktop,
        extensions: NetworkExtensions? = nil,
        networkIo: (any LeyNetNetworkIo)? = nil,
        requiring minimum: KeyProtection = .software,
        wrapped: Bool = false
    ) throws {
        guard secret32.count == 32 else { throw LeyNetError.invalidArgument }
        raw = try secret32.withUnsafeBytes { buffer in
            try Self.create([namespace, directory, meeting, configJSON], profile, extensions, networkIo, minimum) {
                $0.secret32 = buffer.bindMemory(to: UInt8.self).baseAddress
                $0.wrapped = wrapped
            }
        }
    }

    public init(
        keyStore: any LeyNetStaticKeys,
        namespace: String,
        directory: String? = nil,
        meeting: String? = nil,
        configJSON: String? = nil,
        profile: DeploymentProfile = .desktop,
        extensions: NetworkExtensions? = nil,
        networkIo: (any LeyNetNetworkIo)? = nil,
        requiring minimum: KeyProtection = .software
    ) throws {
        let context = KeyContext(keyStore)
        var table = context.table()
        raw = try withExtendedLifetime(context) {
            try withUnsafePointer(to: &table) { keys in
                try Self.create([namespace, directory, meeting, configJSON], profile, extensions, networkIo, minimum) {
                    $0.keys = keys
                }
            }
        }
    }

    private static func create(
        _ text: [String?],
        _ profile: DeploymentProfile,
        _ extensions: NetworkExtensions?,
        _ networkIo: (any LeyNetNetworkIo)?,
        _ minimum: KeyProtection,
        identity: (inout LeyNetOptions) -> Void
    ) throws -> OpaquePointer {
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
            let adapter = extensions.map(ExtensionContext.init)
            let hooks = adapter?.table()
            let ioContext = networkIo.map(NetworkIoContext.init)
            let ioTable = ioContext?.table()
            try withExtendedLifetime((adapter, ioContext)) {
                func finishCreate(_ opts: inout LeyNetOptions) throws {
                    if var io = ioTable {
                        try withUnsafePointer(to: &io) { ptr in
                            opts.network_io = ptr
                            try checked(leynet_network_create(&opts, &created))
                        }
                    } else {
                        try checked(leynet_network_create(&opts, &created))
                    }
                }
                if var ext = hooks {
                    try withUnsafePointer(to: &ext) { ptr in
                        options.extensions = ptr
                        try finishCreate(&options)
                    }
                } else {
                    try finishCreate(&options)
                }
            }
            guard let created else { throw LeyNetError.internalError }
            return created
        }
    }

    /// Gracefully flushes relays, closes sockets, and releases profile storage off
    /// the calling thread. Calls that still wait on this network end with an error.
    /// Idempotent; subsequent deallocation returns immediately.
    public func shutdown() async {
        await withCheckedContinuation { continuation in
            LeyNetWorker.ending.enqueue {
                _ = leynet_network_shutdown(self.raw)
                continuation.resume()
            }
        }
    }

    deinit { leynet_network_free(raw) }

    public static func invitation(_ code: String, asSVG: Bool = false) throws -> String {
        guard !code.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try resultString(secret: true) { leynet_code_format(code, asSVG ? 2 : 1, $0) }
    }

    /// Compact Unicode QR code for terminals. Treat as secret.
    public static func qrUnicode(_ code: String) throws -> String {
        guard !code.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try resultString(secret: true) { leynet_code_format(code, 3, $0) }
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

    public func invite(access: Access = .services) async throws -> String {
        try await offload { try resultString(secret: true) { leynet_network_invite(self.raw, access.rawValue, $0) } }
    }

    /// Waits until the invited device has joined. Cancelling the task withdraws
    /// the invitation.
    public func accept() async throws -> String {
        try await whileInvited {
            try await offload(.waiting) { try resultString { leynet_network_accept(self.raw, $0) } }
        }
    }

    public func accept(approving decide: @escaping @Sendable (Enrollment) async throws -> Bool) async throws -> String {
        try await approve(previous: nil, decide: decide)
    }

    public func replace(
        _ previous: String,
        approving decide: @escaping @Sendable (Enrollment) async throws -> Bool
    ) async throws -> String {
        guard !previous.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await approve(previous: previous, decide: decide)
    }

    private func approve(
        previous: String?,
        threshold: UInt8 = 0,
        decide: @escaping @Sendable (Enrollment) async throws -> Bool
    ) async throws -> String {
        try await whileInvited {
            let pending = try await offload(.waiting) { try Approval(network: self) }
            guard try await decide(pending.enrollment) else { throw LeyNetError.denied }
            return try await offload(.waiting) {
                try resultString { leynet_approval_confirm(pending.raw, threshold, previous, $0) }
            }
        }
    }

    /// Withdraws the invitation if the task is cancelled. Returns after that, so
    /// that it cannot hit the next invitation.
    private func whileInvited<T: Sendable>(_ body: () async throws -> T) async throws -> T {
        let withdrawal = DispatchGroup()
        let result: Result<T, any Error>
        do {
            result = .success(try await withTaskCancellationHandler(operation: body, onCancel: {
                withdrawal.enter()
                LeyNetWorker.ending.enqueue {
                    _ = leynet_network_cancel_invite(self.raw)
                    withdrawal.leave()
                }
            }))
        } catch {
            result = .failure(error)
        }
        if Task.isCancelled {
            await withCheckedContinuation { withdrawn in
                withdrawal.notify(queue: Self.withdrawals) { withdrawn.resume() }
            }
        }
        return try result.get()
    }

    private static let withdrawals = DispatchQueue(label: "dev.bareword.leynet.withdrawals")

    /// Lets the invited device in once `threshold` (1 to 16) of the delegated
    /// devices have voted for it. Cancelling the task withdraws the invitation.
    public func delegated(threshold: UInt8, replacing: String? = nil) async throws -> String {
        // The C function takes 0 for an approval without any vote.
        guard (1...16).contains(threshold), replacing?.utf8.contains(0) != true else {
            throw LeyNetError.invalidArgument
        }
        return try await approve(previous: replacing, threshold: threshold) { _ in true }
    }

    public func vote(
        owner: String,
        verifiedCard: String,
        access: Access,
        replacing: String? = nil,
        timeoutMilliseconds: UInt32 = 30000
    ) async throws {
        guard !owner.utf8.contains(0), !verifiedCard.utf8.contains(0), replacing?.utf8.contains(0) != true else {
            throw LeyNetError.invalidArgument
        }
        try await offload(.waiting) {
            try checked(leynet_network_vote(self.raw, owner, verifiedCard, access.rawValue, replacing, timeoutMilliseconds))
        }
    }

    public func cancelInvite() async throws {
        try await offload(.ending) { try checked(leynet_network_cancel_invite(self.raw)) }
    }

    public func pair(_ code: String) async throws -> String {
        guard !code.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload(.waiting) { try resultString { leynet_network_pair(self.raw, code, $0) } }
    }

    public func pairPeer(_ code: String) async throws -> LeyNetPeer {
        LeyNetPeer(network: self, id: try await pair(code))
    }

    public func pair(_ code: String, verified device: NearbyDevice) async throws -> String {
        guard !code.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        let json = String(decoding: try JSONEncoder().encode(device), as: UTF8.self)
        return try await offload(.waiting) { try resultString { leynet_network_pair_verified(self.raw, code, json, $0) } }
    }

    public func peer(_ id: String) -> LeyNetPeer { LeyNetPeer(network: self, id: id) }

    /// The device that owns this network, or nil if this device owns it or has not joined one.
    public func owner() throws -> LeyNetPeer? {
        var out: UnsafeMutablePointer<CChar>?
        let status = leynet_network_owner(raw, &out)
        if status == LEYNET_EMPTY { return nil }
        try checked(status)
        guard let out else { throw LeyNetError.internalError }
        defer { leynet_string_free(out) }
        return LeyNetPeer(network: self, id: String(cString: out))
    }

    public func pendingEnrollments() throws -> [String] {
        try decode(resultString { leynet_network_pending(raw, $0) })
    }

    public func reconcile(_ peer: String, timeoutMilliseconds: UInt32 = 15000) async throws {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload(.waiting) { try checked(leynet_network_reconcile(self.raw, peer, timeoutMilliseconds)) }
    }

    public func setMember(_ peer: String, name: String, access: Access) async throws {
        guard !name.utf8.contains(0), !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_set_member(self.raw, peer, name, access.rawValue)) }
    }

    public func forget(_ peer: String) async throws {
        guard !peer.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_forget(self.raw, peer)) }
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

    public func setOnDemand(_ enabled: Bool) throws {
        try checked(leynet_network_set_on_demand(raw, enabled ? 1 : 0))
    }

    public func setRateLimit(_ bytesPerSecond: UInt32) throws {
        try checked(leynet_network_rate_limit(raw, bytesPerSecond))
    }

    public func lifecycle(_ operation: NetworkOperation) async throws {
        try await offload { try checked(leynet_network_lifecycle(self.raw, operation.rawValue)) }
    }

    /// Replace the managed network generation after an interface change.
    /// On failure the network remains suspended.
    public func migrate(networkIo: any LeyNetNetworkIo) async throws {
        try await offload {
            let context = NetworkIoContext(networkIo)
            var table = context.table()
            try withExtendedLifetime(context) {
                try withUnsafePointer(to: &table) { ptr in
                    try checked(leynet_network_migrate(self.raw, ptr))
                }
            }
        }
    }

    public func snapshotJSON() throws -> String {
        try resultString { leynet_network_snapshot(raw, $0) }
    }

    public func snapshot() async throws -> NetworkSnapshot {
        try await offload { try decode(self.snapshotJSON()) }
    }

    /// How this network is doing, in words and in fields.
    public func health() async throws -> NetworkHealth {
        try await offload { try decode(resultString { leynet_network_health(self.raw, $0) }) }
    }

    public func diagnosticsJSON() throws -> String {
        try resultString { leynet_network_diagnostics(raw, $0) }
    }

    public func diagnostics() throws -> NetworkDiagnostics { try decode(diagnosticsJSON()) }

    public func pressure() throws -> ResourcePressure {
        try decode(resultString { leynet_network_pressure(raw, $0) })
    }

    public func contactCard() throws -> String { try resultString { leynet_network_contact_card(raw, $0) } }

    public func devices(_ account: String) throws -> [String] {
        guard !account.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try decode(resultString { leynet_network_devices(raw, account, $0) })
    }

    public func accountPeer(_ account: String) throws -> String {
        guard !account.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try resultString { leynet_network_account_peer(raw, account, $0) }
    }

    public func bindDevice(_ peer: String, account: String, delegate: Bool = false) async throws {
        guard !peer.utf8.contains(0), !account.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_bind_device(self.raw, account, peer, delegate)) }
    }

    public func setInterests(_ pairs: [(String, String)]) async throws {
        let ids = pairs.flatMap { [$0.0, $0.1] }
        guard ids.allSatisfy({ !$0.utf8.contains(0) && !$0.contains(",") && !$0.isEmpty }) else {
            throw LeyNetError.invalidArgument
        }
        try await offload { try checked(leynet_network_interests(self.raw, ids.joined(separator: ","))) }
    }

    public func retireOwner(successor: String) async throws {
        guard !successor.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_retire_owner(self.raw, successor)) }
    }

    public func assumeOwnership(trustedDirectory: URL) async throws {
        guard trustedDirectory.isFileURL, !trustedDirectory.path.utf8.contains(0) else {
            throw LeyNetError.invalidArgument
        }
        try await offload { try checked(leynet_network_assume_ownership(self.raw, trustedDirectory.path)) }
    }

    public func followOwner(previous: String, verifiedCard: String) async throws {
        guard !previous.utf8.contains(0), !verifiedCard.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_follow_owner(self.raw, previous, verifiedCard)) }
    }

    public func announce(_ name: String, to destination: String) async throws {
        guard !name.utf8.contains(0), !destination.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        try await offload { try checked(leynet_network_announce(self.raw, name, destination)) }
    }

    public func discover(bind: String, timeoutMilliseconds: UInt32 = 1000) async throws -> [NearbyDevice] {
        guard !bind.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        return try await offload(.waiting) {
            try decode(resultString { leynet_network_discover(self.raw, bind, timeoutMilliseconds, $0) })
        }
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

    public func setPathPreferences(_ preferences: PathPreferences) async throws {
        let p = preferences
        guard p.costs.count == 3 else { throw LeyNetError.invalidArgument }
        try await offload {
            try checked(leynet_network_path_preferences(
                self.raw, p.allowed, p.metered, p.lowPower ? 1 : 0,
                p.history, p.costs[0], p.costs[1], p.costs[2]
            ))
        }
    }

    /// Invoked once outside native locks. The worker only retains the copied policy.
    public func updatePaths(using policy: @Sendable (NetworkSnapshot) async throws -> PathPreferences) async throws {
        let view = try await snapshot()
        try Task.checkCancellation()
        try await setPathPreferences(policy(view))
    }

    public func setConditions(_ value: NetworkConditions) async throws {
        guard value.weights.count == 3 else { throw LeyNetError.invalidArgument }
        let flags: UInt8 = (value.lowBattery ? 1 : 0) | (value.thermalPressure ? 2 : 0) | (value.background ? 4 : 0)
        try await offload {
            try checked(leynet_network_conditions(
                self.raw, value.generation, value.metered, flags,
                value.weights[0], value.weights[1], value.weights[2], value.channelKinds
            ))
        }
    }

    /// Run application policy outside native locks. Nil leaves the current policy in place.
    public func adapt(_ policy: (ResourcePressure, [ResourceUse]) throws -> NetworkConditions?) async throws {
        let report = try await resources()
        if let value = try policy(pressure(), report) { try await setConditions(value) }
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
        defer { leynet_bytes_free(bytes, count) }
        return (layer, bytes.map { Data(bytes: $0, count: count) } ?? Data())
    }
}

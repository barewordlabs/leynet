import CLeyNet
import Foundation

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

internal final class KeyContext {
    let device: any LeyNetStaticKeys
    init(_ device: any LeyNetStaticKeys) { self.device = device }
    static func context(_ pointer: UnsafeMutableRawPointer) -> Unmanaged<KeyContext> {
        Unmanaged<KeyContext>.fromOpaque(pointer)
    }
    func table() -> LeyNetKeyStore {
        LeyNetKeyStore(
            size: MemoryLayout<LeyNetKeyStore>.size,
            context: Unmanaged.passUnretained(self).toOpaque(),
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
                    try device.agree(
                        salt: salt.map { Data(bytes: $0, count: 16) },
                        publicKey: Data(bytes: card, count: 32),
                        peer: Data(bytes: peer, count: 32),
                        into: UnsafeMutableRawBufferPointer(start: out, count: 32)
                    )
                    return true
                } catch { return false }
            },
            hardware: device.isHardware
        )
    }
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

public extension LeyNetProfileStore {
    func loadDirectory() throws -> Data? { nil }
    func commitDirectory(_ directory: Data) throws {}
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

internal final class ExtensionContext {
    let hooks: NetworkExtensions
    private let lock = NSLock()
    private var pendingProfile: Data?
    private var pendingDirectory: Data?
    init(_ hooks: NetworkExtensions) { self.hooks = hooks }
    static func context(_ p: UnsafeMutableRawPointer) -> Unmanaged<ExtensionContext> {
        Unmanaged<ExtensionContext>.fromOpaque(p)
    }
    private static func read(
        _ p: UnsafeMutableRawPointer?,
        _ buffer: UnsafeMutablePointer<UInt8>?,
        _ length: Int,
        directory: Bool,
        _ load: (any LeyNetProfileStore) throws -> Data?
    ) -> Int64 {
        guard let p else { return -1 }
        let ctx = context(p).takeUnretainedValue()
        ctx.lock.lock()
        defer { ctx.lock.unlock() }
        if let buffer {
            let pending = directory ? ctx.pendingDirectory : ctx.pendingProfile
            if directory { ctx.pendingDirectory = nil } else { ctx.pendingProfile = nil }
            guard let data = pending, data.count == length else { return -1 }
            data.copyBytes(to: buffer, count: length)
            return Int64(length)
        }
        do {
            guard let store = ctx.hooks.storage, let data = try load(store) else {
                if directory { ctx.pendingDirectory = nil } else { ctx.pendingProfile = nil }
                return 0
            }
            if data.isEmpty {
                if directory { ctx.pendingDirectory = nil } else { ctx.pendingProfile = nil }
                return 0
            }
            if directory { ctx.pendingDirectory = data } else { ctx.pendingProfile = data }
            return Int64(data.count)
        } catch {
            if directory { ctx.pendingDirectory = nil } else { ctx.pendingProfile = nil }
            return -1
        }
    }
    private static func write(
        _ p: UnsafeMutableRawPointer?,
        _ bytes: UnsafePointer<UInt8>?,
        _ length: Int,
        _ commit: (any LeyNetProfileStore, Data) throws -> Void
    ) -> Bool {
        guard let p, let store = context(p).takeUnretainedValue().hooks.storage else { return false }
        if length > 0 && bytes == nil { return false }
        let payload = (length == 0 || bytes == nil) ? Data() : Data(bytes: bytes!, count: length)
        do {
            try commit(store, payload)
            return true
        } catch { return false }
    }
    func table() -> LeyNetExtensions {
        var table = LeyNetExtensions()
        table.size = MemoryLayout<LeyNetExtensions>.size
        table.context = Unmanaged.passUnretained(self).toOpaque()
        table.retain = { if let p = $0 { _ = ExtensionContext.context(p).retain() } }
        table.release = { if let p = $0 { ExtensionContext.context(p).release() } }
        if hooks.storage != nil {
            table.load = { p, buffer, length in
                ExtensionContext.read(p, buffer, length, directory: false) { try $0.load() }
            }
            table.commit = { p, bytes, length in ExtensionContext.write(p, bytes, length) { try $0.commit($1) } }
            table.load_directory = { p, buffer, length in
                ExtensionContext.read(p, buffer, length, directory: true) { try $0.loadDirectory() }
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

/// Externally scoped network generation for platform interface binding (such as
/// iOS `NEPacketTunnelProvider`). Callbacks must be thread-safe and non-reentrant.
/// `bindUDP` and `connectTCP` return an owned POSIX socket fd; ownership transfers
/// to LeyNet on success.
public protocol LeyNetNetworkIo: AnyObject, Sendable {
    var isValid: Bool { get }
    func resolve(host: String, port: UInt16) throws -> [String]
    func bindUDP(localAddress: String) throws -> Int32
    func connectTCP(remoteAddress: String, timeoutMilliseconds: UInt32) throws -> Int32
    func localIPv4() -> String?
    func localIPv6() -> String?
}

public extension LeyNetNetworkIo {
    func localIPv4() -> String? { nil }
    func localIPv6() -> String? { nil }
}

internal final class NetworkIoContext {
    let provider: any LeyNetNetworkIo
    init(_ provider: any LeyNetNetworkIo) { self.provider = provider }
    static func context(_ p: UnsafeMutableRawPointer) -> Unmanaged<NetworkIoContext> {
        Unmanaged<NetworkIoContext>.fromOpaque(p)
    }
    private static func writeUTF8(_ text: String?, into out: UnsafeMutablePointer<CChar>?, capacity: Int) -> Int64 {
        guard let text, !text.isEmpty, let out else { return 0 }
        let bytes = Array(text.utf8)
        guard bytes.count <= capacity else { return -1 }
        bytes.withUnsafeBytes { raw in
            out.withMemoryRebound(to: UInt8.self, capacity: bytes.count) { dst in
                dst.update(from: raw.bindMemory(to: UInt8.self).baseAddress!, count: bytes.count)
            }
        }
        return Int64(bytes.count)
    }
    func table() -> CLeyNet.LeyNetNetworkIo {
        var table = CLeyNet.LeyNetNetworkIo()
        table.size = MemoryLayout<CLeyNet.LeyNetNetworkIo>.size
        table.context = Unmanaged.passUnretained(self).toOpaque()
        table.retain = { if let p = $0 { _ = NetworkIoContext.context(p).retain() } }
        table.release = { if let p = $0 { NetworkIoContext.context(p).release() } }
        table.valid = { p in
            guard let p else { return false }
            return NetworkIoContext.context(p).takeUnretainedValue().provider.isValid
        }
        table.resolve = { p, host, port, out, capacity in
            guard let p, let host, let out else { return -1 }
            do {
                let addrs = try NetworkIoContext.context(p).takeUnretainedValue().provider
                    .resolve(host: String(cString: host), port: port)
                let joined = addrs.joined(separator: "\n")
                return NetworkIoContext.writeUTF8(joined, into: out, capacity: capacity)
            } catch { return -1 }
        }
        table.bind_udp = { p, addr in
            guard let p, let addr else { return -1 }
            do {
                return Int(try NetworkIoContext.context(p).takeUnretainedValue().provider
                    .bindUDP(localAddress: String(cString: addr)))
            } catch { return -1 }
        }
        table.connect_tcp = { p, addr, timeout in
            guard let p, let addr else { return -1 }
            do {
                return Int(try NetworkIoContext.context(p).takeUnretainedValue().provider
                    .connectTCP(remoteAddress: String(cString: addr), timeoutMilliseconds: timeout))
            } catch { return -1 }
        }
        table.local_ipv4 = { p, out, capacity in
            guard let p else { return 0 }
            let ip = NetworkIoContext.context(p).takeUnretainedValue().provider.localIPv4()
            return NetworkIoContext.writeUTF8(ip, into: out, capacity: capacity)
        }
        table.local_ipv6 = { p, out, capacity in
            guard let p else { return 0 }
            let ip = NetworkIoContext.context(p).takeUnretainedValue().provider.localIPv6()
            return NetworkIoContext.writeUTF8(ip, into: out, capacity: capacity)
        }
        return table
    }
}

#if canImport(Security)
import Security

extension LeyNetNetworkHandle {
    /// The application owns provisioning and user presence policy for its wrapping key.
    /// LeyNet still needs the unwrapped root in memory while the host is running.
    public convenience init(
        wrappedIdentity: Data,
        wrappingKey: SecKey,
        namespace: String,
        directory: String? = nil,
        meeting: String? = nil,
        configJSON: String? = nil,
        profile: DeploymentProfile = .mobile,
        extensions: NetworkExtensions? = nil,
        networkIo: (any LeyNetNetworkIo)? = nil,
        requiring minimum: KeyProtection = .wrapped
    ) throws {
        let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorX963SHA256AESGCM
        guard SecKeyIsAlgorithmSupported(wrappingKey, .decrypt, algorithm),
              let decrypted = SecKeyCreateDecryptedData(wrappingKey, algorithm, wrappedIdentity as CFData, nil)
        else { throw LeyNetError.authentication }
        let decryptedLen = CFDataGetLength(decrypted)
        guard decryptedLen == 32, let decryptedPtr = CFDataGetBytePtr(decrypted) else {
            throw LeyNetError.authentication
        }
        var secret = Data(count: 32)
        secret.withUnsafeMutableBytes { dst in
            dst.copyMemory(from: UnsafeRawBufferPointer(start: decryptedPtr, count: 32))
        }
        defer { secret.resetBytes(in: 0..<32) }
        try self.init(
            secret32: secret,
            namespace: namespace,
            directory: directory,
            meeting: meeting,
            configJSON: configJSON,
            profile: profile,
            extensions: extensions,
            networkIo: networkIo,
            requiring: minimum,
            wrapped: true
        )
    }
}
#endif

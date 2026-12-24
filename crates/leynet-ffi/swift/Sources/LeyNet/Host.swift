import CLeyNet
import Foundation

/// Thin Swift wrapper over the lower-level `leynet_host_*` packet ABI.
public final class LeyNetHostHandle: @unchecked Sendable {
    private var raw: OpaquePointer?

    public init(secret32: Data, configJSON: String? = nil, profilesJSON: String? = nil) throws {
        guard secret32.count == 32 else { throw LeyNetError.invalidArgument }
        if let configJSON, configJSON.utf8.contains(0) { throw LeyNetError.invalidArgument }
        if let profilesJSON, profilesJSON.utf8.contains(0) { throw LeyNetError.invalidArgument }
        var created: OpaquePointer?
        let status: LeyNetStatus = secret32.withUnsafeBytes { rawSecret in
            let ptr = rawSecret.bindMemory(to: UInt8.self).baseAddress
            return Self.withOptionalCString(configJSON) { cfgPtr in
                Self.withOptionalCString(profilesJSON) { profPtr in
                    leynet_host_create(ptr, cfgPtr, profPtr, &created)
                }
            }
        }
        try checked(status)
        self.raw = created
    }

    deinit {
        if let raw {
            leynet_host_free(raw)
        }
    }

    public static func validateContactCard(_ card: String) -> Bool {
        guard !card.utf8.contains(0) else { return false }
        return card.withCString { leynet_contact_validate($0) == LEYNET_OK }
    }

    /// Store this opaque value alongside the same protected identity.
    public func profilesJSON() throws -> String {
        guard let raw else { throw LeyNetError.state }
        return try resultString { leynet_host_profiles_json(raw, $0) }
    }

    public func snapshotJSON() throws -> String {
        guard let raw else { throw LeyNetError.state }
        return try resultString { leynet_host_snapshot_json(raw, $0) }
    }

    public func start(optionsJSON: String? = nil) throws {
        guard let raw else { throw LeyNetError.state }
        if let optionsJSON, optionsJSON.utf8.contains(0) { throw LeyNetError.invalidArgument }
        let status = Self.withOptionalCString(optionsJSON) { leynet_host_start(raw, $0) }
        try checked(status)
    }

    public func stop() throws {
        guard let raw else { throw LeyNetError.state }
        try checked(leynet_host_stop(raw))
    }

    public func injectIP(_ packet: Data) throws {
        guard let raw else { throw LeyNetError.state }
        let status = packet.withUnsafeBytes { buf in
            leynet_host_inject(raw, 0, buf.bindMemory(to: UInt8.self).baseAddress, packet.count)
        }
        try checked(status)
    }

    private static func withOptionalCString<R>(
        _ text: String?,
        _ body: (UnsafePointer<CChar>?) -> R
    ) -> R {
        if let text {
            return text.withCString(body)
        }
        return body(nil)
    }
}

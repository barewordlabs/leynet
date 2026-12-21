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

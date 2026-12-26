import CLeyNet
import Foundation

/// Errors returned by LeyNet native operations.
///
/// Equality compares `code`, so `catch LeyNetError.configuration` and similar
/// patterns continue to match while each thrown error carries its own race-free
/// redacted `detail` string from `leynet_last_error()`.
public struct LeyNetError: Error, Equatable, Hashable, LocalizedError, CustomStringConvertible, Sendable {
    public enum Code: UInt8, Equatable, Hashable, Sendable {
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
        case deliveryUncertain
        case expired
        case cancelled
        case superseded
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

        public var defaultMessage: String {
            switch self {
            case .invalidArgument: return "Invalid argument."
            case .configuration: return "Invalid network configuration."
            case .authentication: return "Peer authentication failed."
            case .unavailable: return "Peer or service is unavailable."
            case .state: return "Invalid handle or network state."
            case .denied: return "Operation is not permitted."
            case .capacity: return "Capacity limit reached."
            case .noRoute: return "No permitted online route."
            case .packet: return "Invalid packet or frame."
            case .timeout: return "Operation timed out."
            case .io: return "Local I/O error."
            case .deliveryUncertain: return "Delivery is uncertain. Check peer state before retrying."
            case .expired: return "Operation or invitation expired."
            case .cancelled: return "Operation cancelled."
            case .superseded: return "Replaced by a newer update."
            case .internalError: return "Internal LeyNet error."
            }
        }
    }

    public let code: Code
    /// Redacted explanation captured on the failing thread. Never contains keys,
    /// join codes, or private payloads.
    public let detail: String

    public init(_ code: Code, detail: String? = nil) {
        self.code = code
        let text = detail?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.detail = text.isEmpty ? code.defaultMessage : text
    }

    public var errorDescription: String? { detail }
    public var description: String { "\(code): \(detail)" }

    /// Stable ASCII name returned by `leynet_status_name`.
    public var statusName: String {
        let raw: LeyNetStatus
        switch code {
        case .invalidArgument: raw = LEYNET_INVALID_ARGUMENT
        case .configuration: raw = LEYNET_CONFIGURATION
        case .authentication: raw = LEYNET_AUTHENTICATION
        case .unavailable: raw = LEYNET_UNAVAILABLE
        case .state: raw = LEYNET_STATE
        case .denied: raw = LEYNET_DENIED
        case .capacity: raw = LEYNET_CAPACITY
        case .noRoute: raw = LEYNET_NO_ROUTE
        case .packet: raw = LEYNET_PACKET
        case .timeout: raw = LEYNET_TIMEOUT
        case .io: raw = LEYNET_IO
        case .deliveryUncertain: raw = LEYNET_DELIVERY_UNCERTAIN
        case .expired: raw = LEYNET_EXPIRED
        case .cancelled: raw = LEYNET_CANCELLED
        case .superseded: raw = LEYNET_SUPERSEDED
        case .internalError: raw = LEYNET_INTERNAL
        }
        return String(cString: leynet_status_name(raw))
    }

    public static func == (lhs: LeyNetError, rhs: LeyNetError) -> Bool { lhs.code == rhs.code }
    public static func ~= (pattern: LeyNetError, value: any Error) -> Bool {
        guard let error = value as? LeyNetError else { return false }
        return pattern.code == error.code
    }
    public func hash(into hasher: inout Hasher) { hasher.combine(code) }

    public static let invalidArgument = LeyNetError(.invalidArgument)
    public static let configuration = LeyNetError(.configuration)
    public static let authentication = LeyNetError(.authentication)
    public static let unavailable = LeyNetError(.unavailable)
    public static let state = LeyNetError(.state)
    public static let denied = LeyNetError(.denied)
    public static let capacity = LeyNetError(.capacity)
    public static let noRoute = LeyNetError(.noRoute)
    public static let packet = LeyNetError(.packet)
    public static let timeout = LeyNetError(.timeout)
    public static let io = LeyNetError(.io)
    public static let deliveryUncertain = LeyNetError(.deliveryUncertain)
    public static let expired = LeyNetError(.expired)
    public static let cancelled = LeyNetError(.cancelled)
    public static let superseded = LeyNetError(.superseded)
    public static let internalError = LeyNetError(.internalError)

    /// Redacted explanation captured from the most recent native failure.
    /// Prefer reading `error.detail` on the caught `LeyNetError` instance.
    public static var lastDetail: String { LastErrorStore.shared.read() }
}

private final class LastErrorStore: @unchecked Sendable {
    static let shared = LastErrorStore()
    private let lock = NSLock()
    private var detail = ""

    func record(_ value: String) {
        lock.lock()
        detail = value
        lock.unlock()
    }

    func read() -> String {
        lock.lock()
        defer { lock.unlock() }
        return detail
    }
}

/// Threads for calls into LeyNet, which block. Swift's cooperative pool and
/// libdispatch have too few threads to lend some out for minutes.
///
/// Each kind of call has its own, so that the kinds never hold each other up. A
/// thread starts when a call would otherwise wait for another one. It serves
/// later calls too, and ends after ten seconds without one.
internal final class LeyNetWorker: @unchecked Sendable {
    /// Calls that answer in a moment. 64 run at the same time.
    static let short = LeyNetWorker("short", limit: 64)
    /// Calls that wait for another device, some of them without a limit. Each
    /// has a thread to itself, up to 1,024 in the whole process. Any more begin
    /// when others end.
    static let waiting = LeyNetWorker("waiting", limit: 1024)
    /// Calls that end those: shutting down, and withdrawing an invitation. They
    /// get through however many calls wait.
    static let ending = LeyNetWorker("ending", limit: 8)

    private let name: String
    private let limit: Int
    private let condition = NSCondition()
    private var jobs: [@Sendable () -> Void] = []
    private var threads = 0
    private var idle = 0

    private init(_ name: String, limit: Int) {
        self.name = "dev.bareword.leynet.\(name)"
        self.limit = limit
    }

    func enqueue(_ job: @escaping @Sendable () -> Void) {
        condition.lock()
        defer { condition.unlock() }
        jobs.append(job)
        guard jobs.count > idle, threads < limit else { return condition.signal() }
        threads += 1
        let thread = Thread { self.work() }
        thread.name = name
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    private func work() {
        condition.lock()
        while true {
            if jobs.isEmpty {
                idle += 1
                let called = condition.wait(until: Date(timeIntervalSinceNow: 10))
                idle -= 1
                if jobs.isEmpty {
                    if called { continue }
                    break
                }
            }
            let job = jobs.removeFirst()
            condition.unlock()
            autoreleasepool(invoking: job)
            condition.lock()
        }
        threads -= 1
        condition.unlock()
    }
}

internal func nativeLastError() -> String {
    guard let ptr = leynet_last_error() else { return "" }
    return String(cString: ptr)
}

internal func checked(_ status: LeyNetStatus) throws {
    if let code = LeyNetError.Code(status: status) {
        let error = LeyNetError(code, detail: nativeLastError())
        LastErrorStore.shared.record(error.detail)
        throw error
    }
}

/// Lend C copies of several optional strings for one call. A string with an
/// embedded NUL would be cut short, so it is refused.
internal func withCStrings<T>(
    _ values: [String?],
    _ body: ([UnsafePointer<CChar>?]) throws -> T
) throws -> T {
    var copies: [UnsafeMutablePointer<CChar>?] = []
    defer { copies.forEach { free($0) } }
    for value in values {
        guard let value else {
            copies.append(nil)
            continue
        }
        guard !value.utf8.contains(0) else { throw LeyNetError.invalidArgument }
        guard let copy = strdup(value) else { throw LeyNetError.internalError }
        copies.append(copy)
    }
    return try body(copies.map { $0.map { UnsafePointer($0) } })
}

internal func resultString(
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

internal func decode<T: Decodable>(_ text: String) throws -> T {
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    return try decoder.decode(T.self, from: Data(text.utf8))
}

// Never block Swift's cooperative executor. Name `.waiting` for a call that
// needs another device, or it can hold up those that answer at once.
internal func offload<T: Sendable>(
    _ worker: LeyNetWorker = .short,
    _ body: @escaping @Sendable () throws -> T
) async throws -> T {
    try Task.checkCancellation()
    return try await withCheckedThrowingContinuation { continuation in
        worker.enqueue {
            continuation.resume(with: Result(catching: body))
        }
    }
}

// Bound cancellation latency for idle reads and never discard a successful dequeue.
internal func pollRead<T: Sendable>(
    _ timeout: UInt32,
    _ read: @escaping @Sendable (UInt32) throws -> T
) async throws -> T {
    let end = DispatchTime.now().uptimeNanoseconds + UInt64(timeout) * 1_000_000
    while true {
        try Task.checkCancellation()
        let now = DispatchTime.now().uptimeNanoseconds
        let slice = now >= end ? 0 : UInt32(min(100, (end - now + 999_999) / 1_000_000))
        do {
            return try await offload(.waiting) { try read(slice) }
        } catch LeyNetError.timeout {
            try Task.checkCancellation()
            if DispatchTime.now().uptimeNanoseconds >= end { throw LeyNetError.timeout }
        }
    }
}

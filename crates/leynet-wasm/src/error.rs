//! Error codes and redacted error reporting for `leynet-wasm`.
//!
//! Error messages never include cryptographic keys, join codes, tokens, or
//! application payloads.

use std::sync::Mutex;

use leynet_core::Error as CoreError;

/// Stable negative C-ABI error codes returned by exported WASM functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum AbiErrorCode {
    /// Invalid pointer, length, UTF-8, hex, or JSON argument.
    InvalidArg = -1,
    /// Invalid configuration, key, contact card, or address plan.
    Configuration = -2,
    /// Cryptographic authentication, proof, or Noise verification failed.
    Authentication = -3,
    /// Malformed, truncated, or oversized protocol frame.
    Packet = -4,
    /// Operation denied by access policy or missing scope grant.
    Denied = -5,
    /// Invalid protocol or session state transition.
    State = -6,
    /// Handle table, queue, or buffer capacity limit reached.
    Capacity = -7,
    /// Peer or channel unavailable or timed out.
    Unavailable = -8,
    /// Host entropy source failed.
    Entropy = -9,
    /// Invalid or unreachable meeting-point endpoint.
    Meeting = -10,
    /// Pairing code format or SPAKE2 verification mismatch.
    WrongCode = -11,
    /// Pairing code expired or attempt budget exhausted.
    CodeExpired = -12,
    /// Unknown or already-destroyed handle ID.
    InvalidHandle = -13,
    /// Internal synchronization error.
    Internal = -14,
}

/// Structured error returned by the Rust `leynet-wasm` API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmError {
    code: AbiErrorCode,
    machine_code: &'static str,
    message: String,
}

impl WasmError {
    /// Construct an error with a redacted static or non-secret message.
    pub fn new(code: AbiErrorCode, machine_code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            machine_code,
            message: message.into(),
        }
    }

    /// Invalid input argument error.
    pub fn invalid_arg(message: impl Into<String>) -> Self {
        Self::new(AbiErrorCode::InvalidArg, "invalid_arg", message)
    }

    /// Unknown or closed handle error.
    pub fn invalid_handle() -> Self {
        Self::new(
            AbiErrorCode::InvalidHandle,
            "invalid_handle",
            "unknown or closed handle",
        )
    }

    /// Capacity limit exceeded error.
    pub fn capacity(message: impl Into<String>) -> Self {
        Self::new(AbiErrorCode::Capacity, "capacity", message)
    }

    /// Internal lock/state error.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(AbiErrorCode::Internal, "internal", message)
    }

    /// Stable negative ABI integer code.
    pub const fn abi_code(&self) -> i32 {
        self.code as i32
    }

    /// Machine-readable snake_case identifier.
    pub const fn machine_code(&self) -> &'static str {
        self.machine_code
    }

    /// Redacted human-readable diagnostic message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Format as `<code>: <message>` for the C-ABI last-error slot.
    pub fn to_abi_string(&self) -> String {
        format!("{}: {}", self.machine_code, self.message)
    }
}

impl std::fmt::Display for WasmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.machine_code, self.message)
    }
}

impl std::error::Error for WasmError {}

impl From<CoreError> for WasmError {
    fn from(err: CoreError) -> Self {
        let code = match err {
            CoreError::Configuration => AbiErrorCode::Configuration,
            CoreError::Authentication | CoreError::ServiceHandshake => AbiErrorCode::Authentication,
            CoreError::Packet | CoreError::ServiceReply => AbiErrorCode::Packet,
            CoreError::Denied
            | CoreError::Declined
            | CoreError::PassMissing
            | CoreError::PassRefused => AbiErrorCode::Denied,
            CoreError::State
            | CoreError::Cancelled
            | CoreError::Superseded
            | CoreError::DeliveryUncertain => AbiErrorCode::State,
            CoreError::Capacity => AbiErrorCode::Capacity,
            CoreError::Unavailable
            | CoreError::NoRoute
            | CoreError::ServiceUnavailable
            | CoreError::Expired => AbiErrorCode::Unavailable,
            CoreError::Entropy => AbiErrorCode::Entropy,
            CoreError::Meeting | CoreError::CodeUnavailable => AbiErrorCode::Meeting,
            CoreError::WrongCode => AbiErrorCode::WrongCode,
            CoreError::CodeExpired => AbiErrorCode::CodeExpired,
            CoreError::Interface | CoreError::Io(_) => AbiErrorCode::Internal,
        };
        Self::new(code, err.code(), err.to_string())
    }
}

/// Convenience result alias for `leynet-wasm`.
pub type WasmResult<T> = std::result::Result<T, WasmError>;

static LAST_ERROR: Mutex<String> = Mutex::new(String::new());

/// Clear the C-ABI last-error slot.
pub(crate) fn clear_last_error() {
    if let Ok(mut slot) = LAST_ERROR.lock() {
        slot.clear();
    }
}

/// Store a redacted error in the C-ABI last-error slot and return its negative code.
pub(crate) fn record_error(err: &WasmError) -> i32 {
    if let Ok(mut slot) = LAST_ERROR.lock() {
        *slot = err.to_abi_string();
    }
    err.abi_code()
}

/// Snapshot the current redacted error string.
pub(crate) fn snapshot_last_error() -> String {
    LAST_ERROR
        .lock()
        .map(|slot| slot.clone())
        .unwrap_or_else(|_| "internal: error slot unavailable".to_owned())
}

//! C ABI for LeyNet, with Swift, Kotlin, Python, and Node.js clients built on it.
//!
//! `leynet_network_*` and the handles opened from it are the application
//! layer, [`leynet_host::LeyNet`]. Start there. `leynet_host_*` is the packet
//! layer, [`leynet_host::Host`], for VPN extensions such as
//! `NEPacketTunnelProvider` and `VpnService`. `include/leynet.h` documents
//! every call, its ownership rules and its limits.

mod application;
mod hardware;
mod host;
#[cfg(test)]
mod tests;
pub use application::*;
pub use hardware::LeyNetKeyStore;
pub use host::*;

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char, c_void};
use std::net::SocketAddr;
use std::ptr;
use std::slice;
use std::sync::Mutex;
use std::time::Duration;

use leynet_core::channel::AppScope;
use leynet_core::config::{AddressPlan, PortPlan, app_domain_from_namespace};
use leynet_core::identity::{Id, parse_contact_card};
use leynet_core::mesh::{Contact, Layer};
use leynet_host::pass::MeetingPass;
use leynet_host::{ChannelHandle, ChannelInbound, Error, Host, HostConfig, Options, Profiles};
use serde::Deserialize;
use zeroize::Zeroizing;

/// Canonical ABI status codes returned by every `leynet_*` entry point.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeyNetStatus {
    Ok = 0,
    InvalidArgument = 1,
    Configuration = 2,
    Authentication = 3,
    Unavailable = 4,
    State = 5,
    Denied = 6,
    Capacity = 7,
    NoRoute = 8,
    Packet = 9,
    Timeout = 10,
    Empty = 11,
    Io = 12,
    Internal = 13,
    DeliveryUncertain = 14,
    Expired = 15,
    Cancelled = 16,
    Superseded = 17,
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

impl LeyNetStatus {
    pub(crate) fn default_message(self) -> &'static str {
        match self {
            Self::Ok | Self::Empty => "",
            Self::InvalidArgument => "Invalid argument.",
            Self::Configuration => "Invalid network configuration.",
            Self::Authentication => "Peer authentication failed.",
            Self::Unavailable => "Peer or service is unavailable.",
            Self::State => "Invalid handle or network state.",
            Self::Denied => "Operation is not permitted.",
            Self::Capacity => "Capacity limit reached.",
            Self::NoRoute => "No permitted online route.",
            Self::Packet => "Invalid packet or frame.",
            Self::Timeout => "Operation timed out.",
            Self::Io => "Local I/O error.",
            Self::Internal => "Internal library error.",
            Self::DeliveryUncertain => "Delivery is uncertain. Check peer state before retrying.",
            Self::Expired => "Operation or invitation expired.",
            Self::Cancelled => "Operation cancelled.",
            Self::Superseded => "Replaced by a newer update.",
        }
    }
}

pub(crate) fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        if !slot.borrow().as_bytes().is_empty() {
            *slot.borrow_mut() = CString::default();
        }
    });
}

pub(crate) fn set_last_error(message: &str) {
    let cleaned: String = message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(256)
        .collect();
    let trimmed = cleaned.trim();
    let cstr = CString::new(trimmed).unwrap_or_default();
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = cstr;
    });
}

pub(crate) fn fail(status: LeyNetStatus, message: &str) -> LeyNetStatus {
    set_last_error(message);
    status
}

pub(crate) fn finish(status: LeyNetStatus) -> LeyNetStatus {
    match status {
        LeyNetStatus::Ok | LeyNetStatus::Empty => {
            clear_last_error();
            status
        }
        other => {
            LAST_ERROR.with(|slot| {
                if slot.borrow().as_bytes().is_empty() {
                    *slot.borrow_mut() = CString::new(other.default_message()).unwrap_or_default();
                }
            });
            other
        }
    }
}

impl From<Error> for LeyNetStatus {
    fn from(err: Error) -> Self {
        set_last_error(&err.to_string());
        match err {
            Error::DeliveryUncertain => Self::DeliveryUncertain,
            Error::Expired | Error::CodeExpired => Self::Expired,
            Error::Cancelled => Self::Cancelled,
            Error::Superseded => Self::Superseded,
            Error::Configuration => Self::Configuration,
            Error::Authentication | Error::WrongCode => Self::Authentication,
            Error::Unavailable
            | Error::Meeting
            | Error::ServiceUnavailable
            | Error::CodeUnavailable => Self::Unavailable,
            Error::State | Error::Interface => Self::State,
            Error::Denied | Error::Declined | Error::PassMissing | Error::PassRefused => {
                Self::Denied
            }
            Error::Capacity => Self::Capacity,
            Error::NoRoute => Self::NoRoute,
            Error::Packet | Error::ServiceHandshake | Error::ServiceReply => Self::Packet,
            Error::Io(_) => Self::Io,
            Error::Entropy => Self::Internal,
        }
    }
}

/// Nonblocking IP packet delivery callback invoked on the LeyNet worker thread.
///
/// Must return `true` if accepted or `false` if dropped due to backpressure,
/// and MUST NOT re-enter the owning [`LeyNetHost`].
pub type LeyNetPacketCallback =
    unsafe extern "C" fn(user_data: *mut c_void, data: *const u8, len: usize) -> bool;

/// Opaque thread-safe handle to a running or stopped LeyNet host.
pub struct LeyNetHost {
    inner: Mutex<Host>,
}

/// Opaque handle to one open `path_revision`-fenced `LNC1` channel.
pub struct LeyNetChannel {
    inner: ChannelHandle,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FfiHostConfig {
    #[serde(default)]
    offline_window_seconds: Option<u32>,
    #[serde(default)]
    app_namespace: Option<String>,
    #[serde(default)]
    address_plan: Option<AddressPlan>,
    #[serde(default)]
    port_plan: Option<PortPlan>,
    #[serde(default)]
    stun: Option<String>,
    relay_fallback: Option<String>,
    meeting_pass: Option<MeetingPass>,
    #[serde(default)]
    local_discovery: bool,
    #[serde(default)]
    port_mapping: bool,
}

unsafe fn parse_host_config(
    json: *const c_char,
    namespace: Option<&str>,
) -> Result<HostConfig, LeyNetStatus> {
    let mut cfg = HostConfig::default();
    if namespace.is_some() {
        cfg.offline_window = leynet_host::DEFAULT_OFFLINE_WINDOW;
    }
    if !json.is_null() {
        let raw = unsafe { read_c_str(json) }?;
        let parsed: FfiHostConfig = serde_json::from_str(raw).map_err(|e| {
            set_last_error(&format!("config_json: {e}"));
            LeyNetStatus::Configuration
        })?;
        if let Some(ns) = parsed.app_namespace {
            if namespace.is_some_and(|expected| expected != ns) {
                return Err(fail(
                    LeyNetStatus::Configuration,
                    "config_json app_namespace does not match LeyNetOptions.app_namespace.",
                ));
            }
            cfg.app_domain = app_domain_from_namespace(&ns);
        }
        if let Some(plan) = parsed.address_plan {
            cfg.address_plan = plan;
        }
        if let Some(ports) = parsed.port_plan {
            cfg.port_plan = ports;
        }
        cfg.stun = parsed.stun;
        cfg.relay_fallback = parsed.relay_fallback;
        cfg.meeting_pass = parsed.meeting_pass;
        cfg.local_discovery = parsed.local_discovery;
        cfg.port_mapping = parsed.port_mapping;
        if let Some(seconds) = parsed.offline_window_seconds {
            cfg.offline_window = Duration::from_secs(seconds.into());
        }
    }
    Ok(cfg)
}

struct SendCallback {
    func: LeyNetPacketCallback,
    user_data: usize,
}

unsafe fn read_c_str<'a>(ptr: *const c_char) -> Result<&'a str, LeyNetStatus> {
    if ptr.is_null() {
        return Err(fail(
            LeyNetStatus::InvalidArgument,
            "Required string argument is null.",
        ));
    }
    // SAFETY: caller guarantees `ptr` is a valid NUL-terminated C string.
    unsafe { CStr::from_ptr(ptr) }.to_str().map_err(|_| {
        fail(
            LeyNetStatus::InvalidArgument,
            "String argument is not valid UTF-8.",
        )
    })
}

fn into_c_string(text: String) -> Result<*mut c_char, LeyNetStatus> {
    CString::new(text)
        .map(CString::into_raw)
        .map_err(|_| LeyNetStatus::Internal)
}

fn parse_layer(layer: u8) -> Result<Layer, LeyNetStatus> {
    match layer {
        0 => Ok(Layer::Ip),
        1 => Ok(Layer::Ethernet),
        _ => Err(LeyNetStatus::InvalidArgument),
    }
}

fn encode_layer(layer: Layer) -> u8 {
    match layer {
        Layer::Ip => 0,
        Layer::Ethernet => 1,
    }
}

/// Returns a static NUL-terminated protocol identifier (`"leynet/v1"`).
#[unsafe(no_mangle)]
pub extern "C" fn leynet_version() -> *const c_char {
    c"leynet/v1".as_ptr()
}

/// Calls `serve` again and again whenever this thread waits inside LeyNet, for
/// runtimes where only this thread can run callbacks. The call that waits fails
/// once `serve` returns false. Null ends it.
///
/// # Safety
/// `serve` and `context` must stay valid until this thread replaces them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_thread_serve(
    serve: Option<unsafe extern "C" fn(*mut c_void) -> bool>,
    context: *mut c_void,
) {
    leynet_host::serve_while_waiting(serve.map(|serve| -> Box<dyn Fn() -> bool> {
        // SAFETY: the caller keeps both valid while they are set.
        Box::new(move || unsafe { serve(context) })
    }));
}

/// Returns a static ASCII name for a `LeyNetStatus` code, or `"unknown"`.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_status_name(status: i32) -> *const c_char {
    match status {
        0 => c"ok",
        1 => c"invalid_argument",
        2 => c"configuration",
        3 => c"authentication",
        4 => c"unavailable",
        5 => c"state",
        6 => c"denied",
        7 => c"capacity",
        8 => c"no_route",
        9 => c"packet",
        10 => c"timeout",
        11 => c"empty",
        12 => c"io",
        13 => c"internal",
        14 => c"delivery_uncertain",
        15 => c"expired",
        16 => c"cancelled",
        17 => c"superseded",
        _ => c"unknown",
    }
    .as_ptr()
}

/// Returns a redacted UTF-8 explanation of the last failure on this thread,
/// or `""` if the last call returned `LEYNET_OK` or `LEYNET_EMPTY`.
///
/// The returned pointer remains valid until the next `leynet_*` call on the
/// same thread and must not be freed by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// Frees a C string allocated by a `leynet_*` function. Safe to call with NULL.
///
/// # Safety
/// `ptr` must either be NULL or have been returned by a `leynet_*` string output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: `ptr` came from `CString::into_raw`.
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

/// Frees a byte buffer allocated by a `leynet_*` function. Safe to call with NULL.
///
/// # Safety
/// `(ptr, len)` must either be `(NULL, 0)` or have been returned by a `leynet_*`
/// byte buffer output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_bytes_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        // SAFETY: allocated via `Box::into_raw(vec.into_boxed_slice())`.
        unsafe {
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, len)));
        }
    }
}

/// Validates a `lyn1-<64hex>` contact card without allocating host state.
///
/// # Safety
/// `card` must be a valid NUL-terminated UTF-8 string or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_contact_validate(card: *const c_char) -> LeyNetStatus {
    clear_last_error();
    // SAFETY: delegated to `read_c_str`.
    let Ok(text) = (unsafe { read_c_str(card) }) else {
        return finish(LeyNetStatus::InvalidArgument);
    };
    finish(match parse_contact_card(text) {
        Ok(_) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    })
}

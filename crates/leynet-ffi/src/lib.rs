//! C ABI for LeyNet, with Swift and Kotlin clients built on it.
//!
//! `leynet_network_*` and the handles opened from it are the application
//! layer, [`leynet_host::LeyNet`]. Start there. `leynet_host_*` is the packet
//! layer, [`leynet_host::Host`], for VPN extensions such as
//! `NEPacketTunnelProvider` and `VpnService`. `include/leynet.h` documents
//! every call, its ownership rules and its limits.

mod application;
mod hardware;
pub use application::*;
pub use hardware::LeyNetKeyStore;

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

impl From<Error> for LeyNetStatus {
    fn from(err: Error) -> Self {
        match err {
            Error::DeliveryUncertain => Self::DeliveryUncertain,
            Error::Expired => Self::Expired,
            Error::Cancelled => Self::Cancelled,
            Error::Superseded => Self::Superseded,
            Error::Configuration | Error::CodeUnavailable | Error::CodeExpired => {
                Self::Configuration
            }
            Error::Authentication | Error::WrongCode => Self::Authentication,
            Error::Unavailable | Error::Meeting | Error::ServiceUnavailable => Self::Unavailable,
            Error::State | Error::Interface => Self::State,
            Error::Denied => Self::Denied,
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
    #[serde(default)]
    local_discovery: bool,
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
        let parsed: FfiHostConfig =
            serde_json::from_str(raw).map_err(|_| LeyNetStatus::Configuration)?;
        if let Some(ns) = parsed.app_namespace {
            if namespace.is_some_and(|expected| expected != ns) {
                return Err(LeyNetStatus::Configuration);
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
        cfg.local_discovery = parsed.local_discovery;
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
        return Err(LeyNetStatus::InvalidArgument);
    }
    // SAFETY: caller guarantees `ptr` is a valid NUL-terminated C string.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| LeyNetStatus::InvalidArgument)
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
    // SAFETY: delegated to `read_c_str`.
    let Ok(text) = (unsafe { read_c_str(card) }) else {
        return LeyNetStatus::InvalidArgument;
    };
    match parse_contact_card(text) {
        Ok(_) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    }
}

/// Creates a new [`LeyNetHost`] from a 32-byte static root secret, optional
/// JSON [`HostConfig`], and optional serialized [`Profiles`] JSON.
///
/// # Safety
/// - `secret_32` must point to 32 readable bytes.
/// - `config_json` and `profiles_json` may be NULL or valid NUL-terminated JSON strings.
/// - `out_host` must be a valid non-null writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_create(
    secret_32: *const u8,
    config_json: *const c_char,
    profiles_json: *const c_char,
    out_host: *mut *mut LeyNetHost,
) -> LeyNetStatus {
    if secret_32.is_null() || out_host.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: caller guarantees `secret_32` points to 32 readable bytes.
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(unsafe { slice::from_raw_parts(secret_32, 32) });

    let cfg = match unsafe { parse_host_config(config_json, None) } {
        Ok(cfg) => cfg,
        Err(e) => return e,
    };

    let profiles = if profiles_json.is_null() {
        Profiles::personal(Vec::new())
    } else {
        // SAFETY: non-null NUL-terminated JSON string from caller.
        let Ok(raw) = (unsafe { read_c_str(profiles_json) }) else {
            return LeyNetStatus::InvalidArgument;
        };
        match Profiles::decode(raw.as_bytes()) {
            Ok(p) => p,
            Err(e) => return e.into(),
        }
    };

    match Host::restore(*secret, profiles, cfg) {
        Ok(host) => {
            let boxed = Box::new(LeyNetHost {
                inner: Mutex::new(host),
            });
            // SAFETY: `out_host` is non-null and valid for writing.
            unsafe {
                *out_host = Box::into_raw(boxed);
            }
            LeyNetStatus::Ok
        }
        Err(e) => e.into(),
    }
}

/// Stops and frees a [`LeyNetHost`]. Safe to call with NULL.
///
/// # Safety
/// `host` must either be NULL or have been returned by [`leynet_host_create`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_free(host: *mut LeyNetHost) {
    if !host.is_null() {
        // SAFETY: `host` came from `Box::into_raw`.
        let mut owned = unsafe { Box::from_raw(host) };
        if let Ok(inner) = owned.inner.get_mut() {
            inner.stop();
        }
    }
}

/// Writes the current JSON `Snapshot` to `*out_json`. Caller frees via [`leynet_string_free`].
///
/// # Safety
/// `host` and `out_json` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_snapshot_json(
    host: *mut LeyNetHost,
    out_json: *mut *mut c_char,
) -> LeyNetStatus {
    if host.is_null() || out_json.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: `host` is a live `LeyNetHost`.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    let snap = match guard.snapshot() {
        Ok(s) => s,
        Err(e) => return e.into(),
    };
    let Ok(json) = serde_json::to_string(&snap) else {
        return LeyNetStatus::Internal;
    };
    match into_c_string(json) {
        Ok(ptr) => {
            // SAFETY: `out_json` is non-null.
            unsafe {
                *out_json = ptr;
            }
            LeyNetStatus::Ok
        }
        Err(status) => status,
    }
}

/// Writes the serialized [`Profiles`] JSON to `*out_json`. Caller frees via [`leynet_string_free`].
///
/// # Safety
/// `host` and `out_json` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_profiles_json(
    host: *mut LeyNetHost,
    out_json: *mut *mut c_char,
) -> LeyNetStatus {
    if host.is_null() || out_json.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: `host` is a live `LeyNetHost`.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    let bytes = match guard.profiles().encode() {
        Ok(b) => b,
        Err(e) => return e.into(),
    };
    let Ok(text) = String::from_utf8(bytes.to_vec()) else {
        return LeyNetStatus::Internal;
    };
    match into_c_string(text) {
        Ok(ptr) => {
            // SAFETY: `out_json` is non-null.
            unsafe {
                *out_json = ptr;
            }
            LeyNetStatus::Ok
        }
        Err(status) => status,
    }
}

/// Starts the host with optional JSON [`Options`] (NULL selects defaults).
///
/// # Safety
/// `host` must be non-null; `options_json` may be NULL or a valid NUL-terminated JSON string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_start(
    host: *mut LeyNetHost,
    options_json: *const c_char,
) -> LeyNetStatus {
    if host.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    let options = if options_json.is_null() {
        Options::default()
    } else {
        // SAFETY: caller provided a NUL-terminated JSON string.
        let Ok(raw) = (unsafe { read_c_str(options_json) }) else {
            return LeyNetStatus::InvalidArgument;
        };
        match serde_json::from_str::<Options>(raw) {
            Ok(o) => o,
            Err(_) => return LeyNetStatus::Configuration,
        }
    };
    // SAFETY: `host` is valid.
    let Ok(mut guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    match guard.start(options) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    }
}

/// Stops the host cleanly.
///
/// # Safety
/// `host` must be valid and non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_stop(host: *mut LeyNetHost) -> LeyNetStatus {
    if host.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: `host` is valid.
    let Ok(mut guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    guard.stop();
    LeyNetStatus::Ok
}

/// Adds or updates a trusted contact (JSON `Contact`) on a stopped host and
/// optionally writes the updated serialized [`Profiles`] JSON to `*out_profiles_json`.
///
/// # Safety
/// `host` and `contact_json` must be non-null; `out_profiles_json` may be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_trust_contact(
    host: *mut LeyNetHost,
    contact_json: *const c_char,
    out_profiles_json: *mut *mut c_char,
) -> LeyNetStatus {
    if host.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: caller provides a NUL-terminated JSON string.
    let Ok(raw) = (unsafe { read_c_str(contact_json) }) else {
        return LeyNetStatus::InvalidArgument;
    };
    let Ok(contact) = serde_json::from_str::<Contact>(raw) else {
        return LeyNetStatus::Configuration;
    };
    // SAFETY: `host` is valid.
    let Ok(mut guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    let mut encoded: Option<Zeroizing<Vec<u8>>> = None;
    let res = guard.trust_contact(contact, |p| {
        encoded = Some(p.encode()?);
        Ok(())
    });
    if let Err(e) = res {
        return e.into();
    }
    if !out_profiles_json.is_null()
        && let Some(bytes) = encoded
    {
        let Ok(text) = String::from_utf8(bytes.to_vec()) else {
            return LeyNetStatus::Internal;
        };
        match into_c_string(text) {
            Ok(ptr) => {
                // SAFETY: `out_profiles_json` is non-null.
                unsafe {
                    *out_profiles_json = ptr;
                }
            }
            Err(status) => return status,
        }
    }
    LeyNetStatus::Ok
}

/// Removes a peer by its 16-hex peer ID and optionally returns updated serialized profiles.
///
/// # Safety
/// `host` and `peer_id_hex` must be non-null; `out_profiles_json` may be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_forget_peer(
    host: *mut LeyNetHost,
    peer_id_hex: *const c_char,
    out_profiles_json: *mut *mut c_char,
) -> LeyNetStatus {
    if host.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let Ok(raw) = (unsafe { read_c_str(peer_id_hex) }) else {
        return LeyNetStatus::InvalidArgument;
    };
    let id = match Id::parse(raw) {
        Ok(id) => id,
        Err(e) => return e.into(),
    };
    // SAFETY: `host` is valid.
    let Ok(mut guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    let mut encoded: Option<Zeroizing<Vec<u8>>> = None;
    let res = guard.forget_peer(id, |p| {
        encoded = Some(p.encode()?);
        Ok(())
    });
    if let Err(e) = res {
        return e.into();
    }
    if !out_profiles_json.is_null()
        && let Some(bytes) = encoded
    {
        let Ok(text) = String::from_utf8(bytes.to_vec()) else {
            return LeyNetStatus::Internal;
        };
        match into_c_string(text) {
            Ok(ptr) => {
                // SAFETY: `out_profiles_json` is non-null.
                unsafe {
                    *out_profiles_json = ptr;
                }
            }
            Err(status) => return status,
        }
    }
    LeyNetStatus::Ok
}

/// Feeds or clears a local-network sighting (`"ip:port"` or NULL) for a peer.
///
/// # Safety
/// `host` and `peer_id_hex` must be non-null; `endpoint_or_null` may be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_nearby(
    host: *mut LeyNetHost,
    peer_id_hex: *const c_char,
    endpoint_or_null: *const c_char,
) -> LeyNetStatus {
    if host.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let Ok(raw_id) = (unsafe { read_c_str(peer_id_hex) }) else {
        return LeyNetStatus::InvalidArgument;
    };
    let id = match Id::parse(raw_id) {
        Ok(id) => id,
        Err(e) => return e.into(),
    };
    let address = if endpoint_or_null.is_null() {
        None
    } else {
        // SAFETY: caller provides a NUL-terminated UTF-8 string.
        let Ok(raw_ep) = (unsafe { read_c_str(endpoint_or_null) }) else {
            return LeyNetStatus::InvalidArgument;
        };
        let Ok(parsed) = raw_ep.parse::<SocketAddr>() else {
            return LeyNetStatus::Configuration;
        };
        Some(parsed)
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    match guard.nearby(id, address) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    }
}

/// Injects one L3 IP (`layer = 0`) or L2 Ethernet (`layer = 1`) packet into the mesh.
///
/// # Safety
/// `host` must be valid; `data` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_inject(
    host: *mut LeyNetHost,
    layer: u8,
    data: *const u8,
    len: usize,
) -> LeyNetStatus {
    if host.is_null() || data.is_null() || len == 0 {
        return LeyNetStatus::InvalidArgument;
    }
    let Ok(parsed_layer) = parse_layer(layer) else {
        return LeyNetStatus::InvalidArgument;
    };
    // SAFETY: caller guarantees `data` is valid for `len` bytes during this call.
    let packet = unsafe { slice::from_raw_parts(data, len) };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    match guard.inject(parsed_layer, packet) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    }
}

/// Registers a nonblocking IP packet delivery callback for mobile/platform VPN
/// bridges (e.g. iOS `NEPacketTunnelProvider` or Android `VpnService`).
///
/// # Safety
/// `user_data` must remain valid for the lifetime of the running host session
/// and must be safe to access from the LeyNet worker thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_attach_ip_callback(
    host: *mut LeyNetHost,
    callback: Option<LeyNetPacketCallback>,
    user_data: *mut c_void,
) -> LeyNetStatus {
    if host.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    let Some(func) = callback else {
        return LeyNetStatus::InvalidArgument;
    };
    let cb = SendCallback {
        func,
        user_data: user_data as usize,
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    match guard.attach_ip(move |packet| {
        // SAFETY: caller guarantees `user_data` and `func` remain valid across worker calls.
        unsafe { (cb.func)(cb.user_data as *mut c_void, packet.as_ptr(), packet.len()) }
    }) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    }
}

/// Polls one inbound packet from the host queue (when no IP callback is attached).
/// Returns [`LeyNetStatus::Empty`] if no packet is queued; otherwise caller frees
/// `*out_data` via [`leynet_bytes_free`].
///
/// # Safety
/// All out-pointers must be valid and non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_read_packet(
    host: *mut LeyNetHost,
    out_layer: *mut u8,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> LeyNetStatus {
    if host.is_null() || out_layer.is_null() || out_data.is_null() || out_len.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    match guard.read() {
        Ok(None) => LeyNetStatus::Empty,
        Ok(Some((layer, bytes))) => {
            let len = bytes.len();
            let boxed = bytes.into_boxed_slice();
            let ptr = Box::into_raw(boxed) as *mut u8;
            // SAFETY: out-pointers checked non-null.
            unsafe {
                *out_layer = encode_layer(layer);
                *out_data = ptr;
                *out_len = len;
            }
            LeyNetStatus::Ok
        }
        Err(e) => e.into(),
    }
}

/// Grants an `LNC1` `AppScope(scope_tag)` (`1..=255`) to a peer.
///
/// # Safety
/// `host` and `peer_id_hex` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_grant_scope(
    host: *mut LeyNetHost,
    peer_id_hex: *const c_char,
    scope_tag: u8,
) -> LeyNetStatus {
    if host.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    let Some(scope) = AppScope::try_new(scope_tag) else {
        return LeyNetStatus::InvalidArgument;
    };
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let Ok(raw_id) = (unsafe { read_c_str(peer_id_hex) }) else {
        return LeyNetStatus::InvalidArgument;
    };
    let id = match Id::parse(raw_id) {
        Ok(id) => id,
        Err(e) => return e.into(),
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    match guard.grant_app_scope(id, scope) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    }
}

/// Revokes an `LNC1` `AppScope(scope_tag)` from a peer.
///
/// # Safety
/// `host` and `peer_id_hex` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_revoke_scope(
    host: *mut LeyNetHost,
    peer_id_hex: *const c_char,
    scope_tag: u8,
) -> LeyNetStatus {
    if host.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    let Some(scope) = AppScope::try_new(scope_tag) else {
        return LeyNetStatus::InvalidArgument;
    };
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let Ok(raw_id) = (unsafe { read_c_str(peer_id_hex) }) else {
        return LeyNetStatus::InvalidArgument;
    };
    let id = match Id::parse(raw_id) {
        Ok(id) => id,
        Err(e) => return e.into(),
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    match guard.revoke_app_scope(id, scope) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    }
}

/// Opens a `path_revision`-fenced `LNC1` channel handle for `(peer, scope_tag)`.
///
/// # Safety
/// `host`, `peer_id_hex`, and `out_channel` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_open_channel(
    host: *mut LeyNetHost,
    peer_id_hex: *const c_char,
    scope_tag: u8,
    out_channel: *mut *mut LeyNetChannel,
) -> LeyNetStatus {
    if host.is_null() || out_channel.is_null() {
        return LeyNetStatus::InvalidArgument;
    }
    let Some(scope) = AppScope::try_new(scope_tag) else {
        return LeyNetStatus::InvalidArgument;
    };
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let Ok(raw_id) = (unsafe { read_c_str(peer_id_hex) }) else {
        return LeyNetStatus::InvalidArgument;
    };
    let id = match Id::parse(raw_id) {
        Ok(id) => id,
        Err(e) => return e.into(),
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return LeyNetStatus::State;
    };
    match guard.open_channel(id, scope) {
        Ok(handle) => {
            // SAFETY: `out_channel` checked non-null.
            unsafe {
                *out_channel = Box::into_raw(Box::new(LeyNetChannel { inner: handle }));
            }
            LeyNetStatus::Ok
        }
        Err(e) => e.into(),
    }
}

/// Returns the `path_revision` captured when the channel opened (or `0` if NULL).
///
/// # Safety
/// `channel` must be NULL or a live [`LeyNetChannel`] handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_channel_path_revision(channel: *const LeyNetChannel) -> u64 {
    if channel.is_null() {
        return 0;
    }
    // SAFETY: `channel` is live.
    (unsafe { &*channel }).inner.path_revision()
}

/// Sends one encoded `LNC1` frame on an open [`LeyNetChannel`].
///
/// # Safety
/// `channel` must be valid; `frame` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_channel_send(
    channel: *mut LeyNetChannel,
    frame: *const u8,
    len: usize,
) -> LeyNetStatus {
    if channel.is_null() || frame.is_null() || len == 0 {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: caller guarantees `frame` is readable for `len` bytes.
    let bytes = unsafe { slice::from_raw_parts(frame, len) };
    // SAFETY: `channel` is valid.
    match (unsafe { &*channel }).inner.send_frame(bytes) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    }
}

/// Receives the next `LNC1` frame or path-reset event from a [`LeyNetChannel`].
///
/// On `LeyNetStatus::Ok`:
/// - If `*out_is_reset == true`, the path reset to `*out_path_revision` and `*out_data` is NULL.
/// - Otherwise `*out_data` holds `*out_len` bytes (free via [`leynet_bytes_free`]).
///
/// # Safety
/// All pointer arguments must be valid and non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_channel_recv(
    channel: *mut LeyNetChannel,
    timeout_ms: u32,
    out_is_reset: *mut bool,
    out_path_revision: *mut u64,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> LeyNetStatus {
    if channel.is_null()
        || out_is_reset.is_null()
        || out_path_revision.is_null()
        || out_data.is_null()
        || out_len.is_null()
    {
        return LeyNetStatus::InvalidArgument;
    }
    // SAFETY: `channel` is valid.
    match (unsafe { &*channel })
        .inner
        .recv_timeout(Duration::from_millis(timeout_ms as u64))
    {
        Ok(ChannelInbound::Frame {
            body,
            path_revision,
        }) => {
            let len = body.len();
            let ptr = Box::into_raw(body.into_boxed_slice()) as *mut u8;
            // SAFETY: out-pointers checked non-null.
            unsafe {
                *out_is_reset = false;
                *out_path_revision = path_revision;
                *out_data = ptr;
                *out_len = len;
            }
            LeyNetStatus::Ok
        }
        Ok(ChannelInbound::PathReset { new_revision }) => {
            // SAFETY: out-pointers checked non-null.
            unsafe {
                *out_is_reset = true;
                *out_path_revision = new_revision.unwrap_or(0);
                *out_data = ptr::null_mut();
                *out_len = 0;
            }
            LeyNetStatus::Ok
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => LeyNetStatus::Timeout,
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => LeyNetStatus::Unavailable,
    }
}

/// Closes and frees a [`LeyNetChannel`]. Safe to call with NULL.
///
/// # Safety
/// `channel` must either be NULL or have been returned by [`leynet_host_open_channel`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_channel_free(channel: *mut LeyNetChannel) {
    if !channel.is_null() {
        // SAFETY: `channel` came from `Box::into_raw`.
        unsafe {
            drop(Box::from_raw(channel));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Instant;

    unsafe extern "C" fn count_ip_packet(
        user_data: *mut c_void,
        _data: *const u8,
        len: usize,
    ) -> bool {
        if user_data.is_null() {
            return false;
        }
        let counter = unsafe { &*(user_data as *const AtomicUsize) };
        counter.fetch_add(len, Ordering::SeqCst);
        true
    }

    #[test]
    fn ffi_host_roundtrip_ip_callback_and_lnc1_channel() {
        let port_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let port_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let cfg = CString::new(r#"{"app_namespace":"example.org/ffi-test/v1"}"#).unwrap();
        let secret_a = [61u8; 32];
        let secret_b = [62u8; 32];
        let mut host_a: *mut LeyNetHost = ptr::null_mut();
        let mut host_b: *mut LeyNetHost = ptr::null_mut();

        unsafe {
            assert_eq!(
                CStr::from_ptr(leynet_version()).to_str().unwrap(),
                "leynet/v1"
            );
            assert_eq!(
                leynet_host_create(secret_a.as_ptr(), cfg.as_ptr(), ptr::null(), &mut host_a),
                LeyNetStatus::Ok
            );
            assert_eq!(
                leynet_host_create(secret_b.as_ptr(), cfg.as_ptr(), ptr::null(), &mut host_b),
                LeyNetStatus::Ok
            );

            let mut snap_a_ptr: *mut c_char = ptr::null_mut();
            let mut snap_b_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                leynet_host_snapshot_json(host_a, &mut snap_a_ptr),
                LeyNetStatus::Ok
            );
            assert_eq!(
                leynet_host_snapshot_json(host_b, &mut snap_b_ptr),
                LeyNetStatus::Ok
            );
            let snap_a: serde_json::Value =
                serde_json::from_str(CStr::from_ptr(snap_a_ptr).to_str().unwrap()).unwrap();
            let snap_b: serde_json::Value =
                serde_json::from_str(CStr::from_ptr(snap_b_ptr).to_str().unwrap()).unwrap();
            leynet_string_free(snap_a_ptr);
            leynet_string_free(snap_b_ptr);

            let card_a = snap_a["card"].as_str().unwrap();
            let card_b = snap_b["card"].as_str().unwrap();
            let id_a = CString::new(snap_a["id"].as_str().unwrap()).unwrap();
            let id_b = CString::new(snap_b["id"].as_str().unwrap()).unwrap();

            let card_a_c = CString::new(card_a).unwrap();
            assert_eq!(leynet_contact_validate(card_a_c.as_ptr()), LeyNetStatus::Ok);
            let bad_card = CString::new("invalid-card").unwrap();
            assert_eq!(
                leynet_contact_validate(bad_card.as_ptr()),
                LeyNetStatus::Configuration
            );

            let contact_b = CString::new(
                serde_json::json!({
                    "name": "Peer B",
                    "card": card_b,
                    "endpoint": format!("127.0.0.1:{port_b}"),
                    "access": "full"
                })
                .to_string(),
            )
            .unwrap();
            let contact_a = CString::new(
                serde_json::json!({
                    "name": "Peer A",
                    "card": card_a,
                    "endpoint": format!("127.0.0.1:{port_a}"),
                    "access": "full"
                })
                .to_string(),
            )
            .unwrap();
            assert_eq!(
                leynet_host_trust_contact(host_a, contact_b.as_ptr(), ptr::null_mut()),
                LeyNetStatus::Ok
            );
            assert_eq!(
                leynet_host_trust_contact(host_b, contact_a.as_ptr(), ptr::null_mut()),
                LeyNetStatus::Ok
            );

            let opts_a = CString::new(format!(r#"{{"port":{port_a}}}"#)).unwrap();
            let opts_b = CString::new(format!(r#"{{"port":{port_b}}}"#)).unwrap();
            assert_eq!(leynet_host_start(host_a, opts_a.as_ptr()), LeyNetStatus::Ok);
            assert_eq!(leynet_host_start(host_b, opts_b.as_ptr()), LeyNetStatus::Ok);

            let delivered = Box::new(AtomicUsize::new(0));
            let delivered_ptr: *const AtomicUsize = &*delivered;
            assert_eq!(
                leynet_host_attach_ip_callback(
                    host_b,
                    Some(count_ip_packet),
                    delivered_ptr as *mut c_void,
                ),
                LeyNetStatus::Ok
            );

            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let mut sp: *mut c_char = ptr::null_mut();
                assert_eq!(leynet_host_snapshot_json(host_a, &mut sp), LeyNetStatus::Ok);
                let v: serde_json::Value =
                    serde_json::from_str(CStr::from_ptr(sp).to_str().unwrap()).unwrap();
                leynet_string_free(sp);
                if v["peers"][0]["online"] == true {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }

            // Inject L3 IPv4 packet from A -> B and verify callback receipt.
            let src: Ipv4Addr = snap_a["address"].as_str().unwrap().parse().unwrap();
            let dst: Ipv4Addr = snap_b["address"].as_str().unwrap().parse().unwrap();
            let mut pkt = [0u8; 64];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            assert_eq!(
                leynet_host_inject(host_a, 0, pkt.as_ptr(), pkt.len()),
                LeyNetStatus::Ok
            );
            while Instant::now() < deadline && delivered.load(Ordering::SeqCst) < 64 {
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(delivered.load(Ordering::SeqCst), 64);

            // Grant and exchange an LNC1 channel frame over AppScope(9).
            assert_eq!(
                leynet_host_grant_scope(host_a, id_b.as_ptr(), 9),
                LeyNetStatus::Ok
            );
            assert_eq!(
                leynet_host_grant_scope(host_b, id_a.as_ptr(), 9),
                LeyNetStatus::Ok
            );
            let mut ch_a: *mut LeyNetChannel = ptr::null_mut();
            let mut ch_b: *mut LeyNetChannel = ptr::null_mut();
            assert_eq!(
                leynet_host_open_channel(host_a, id_b.as_ptr(), 9, &mut ch_a),
                LeyNetStatus::Ok
            );
            assert_eq!(
                leynet_host_open_channel(host_b, id_a.as_ptr(), 9, &mut ch_b),
                LeyNetStatus::Ok
            );
            let frame = b"LNC1-ffi-probe";
            assert_eq!(
                leynet_channel_send(ch_a, frame.as_ptr(), frame.len()),
                LeyNetStatus::Ok
            );
            let mut is_reset = false;
            let mut rev = 0u64;
            let mut out_ptr: *mut u8 = ptr::null_mut();
            let mut out_len = 0usize;
            assert_eq!(
                leynet_channel_recv(
                    ch_b,
                    5000,
                    &mut is_reset,
                    &mut rev,
                    &mut out_ptr,
                    &mut out_len
                ),
                LeyNetStatus::Ok
            );
            assert!(!is_reset);
            assert_eq!(slice::from_raw_parts(out_ptr, out_len), frame);
            leynet_bytes_free(out_ptr, out_len);

            leynet_channel_free(ch_a);
            leynet_channel_free(ch_b);
            assert_eq!(leynet_host_stop(host_a), LeyNetStatus::Ok);
            assert_eq!(leynet_host_stop(host_b), LeyNetStatus::Ok);
            leynet_host_free(host_a);
            leynet_host_free(host_b);
            drop(delivered);
        }
    }
}

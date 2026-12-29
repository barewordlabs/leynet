//! Safe, bounded linear-memory C-ABI exported by `leynet-wasm`.
//!
//! All stateful protocol objects (`WasmOfferer`, `WasmJoiner`, `WasmMesh`) live
//! in bounded integer handle tables so JavaScript/host callers never hold raw
//! Rust struct pointers. Temporary linear-memory buffers are zeroized on
//! [`wasm_dealloc`], and the shared output buffer is backed by `Zeroizing`.

use std::alloc::{Layout, alloc, dealloc};
use std::collections::BTreeMap;
use std::ptr;
use std::slice;
use std::sync::{Mutex, OnceLock};

use leynet_core::channel::AppScope;
use leynet_core::identity::Id;
use leynet_core::mesh::DATAGRAM;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{WasmError, WasmResult, clear_last_error, record_error, snapshot_last_error};
use crate::identity::{
    MAX_CARD_LEN, MAX_NAMESPACE_LEN, derive_app_domain, derive_profile_identity, generate_identity,
    identity_from_secret_bytes, validate_contact_card,
};
use crate::mesh::{
    MAX_CHANNEL_MESSAGE_BYTES, MeshCreateConfig, OpenChannelConfig, WasmContactInput, WasmMesh,
};
use crate::named::NamedChannelConfig;
use crate::pairing::{
    JoinerConfig, MAX_PAIR_INPUT_LEN, OffererConfig, WasmJoiner, WasmOfferer, format_pair_code,
    parse_pair_code,
};

/// Maximum single linear-memory allocation accepted by [`wasm_alloc`] (4 MiB).
pub const MAX_ALLOC_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total outstanding bytes across live [`wasm_alloc`] buffers (16 MiB).
pub const MAX_TOTAL_ALLOC_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of concurrent live [`wasm_alloc`] allocations.
pub const MAX_LIVE_ALLOCS: usize = 4096;
/// Maximum JSON input length accepted across C-ABI entrypoints (2 MiB).
pub const MAX_JSON_INPUT_LEN: usize = 2 * 1024 * 1024;
/// Maximum handles per handle table.
pub const MAX_HANDLES: usize = 256;

struct AllocRegistry {
    live: BTreeMap<usize, usize>,
    total_bytes: usize,
}

impl AllocRegistry {
    const fn new() -> Self {
        Self {
            live: BTreeMap::new(),
            total_bytes: 0,
        }
    }
}

struct HandleTable<T> {
    next_id: i32,
    entries: BTreeMap<i32, T>,
}

impl<T> HandleTable<T> {
    const fn new() -> Self {
        Self {
            next_id: 1,
            entries: BTreeMap::new(),
        }
    }

    fn insert(&mut self, value: T) -> WasmResult<i32> {
        if self.entries.len() >= MAX_HANDLES {
            return Err(WasmError::capacity("handle table limit reached"));
        }
        // Scan up to MAX_HANDLES + 1 slots in case IDs wrapped over a long session.
        for _ in 0..=MAX_HANDLES {
            let candidate = self.next_id;
            self.next_id = if candidate >= i32::MAX - 1 {
                1
            } else {
                candidate + 1
            };
            if candidate > 0 && !self.entries.contains_key(&candidate) {
                self.entries.insert(candidate, value);
                return Ok(candidate);
            }
        }
        Err(WasmError::capacity("handle table exhausted"))
    }

    fn get(&self, handle: i32) -> WasmResult<&T> {
        self.entries
            .get(&handle)
            .ok_or_else(WasmError::invalid_handle)
    }

    fn get_mut(&mut self, handle: i32) -> WasmResult<&mut T> {
        self.entries
            .get_mut(&handle)
            .ok_or_else(WasmError::invalid_handle)
    }

    fn remove(&mut self, handle: i32) -> WasmResult<T> {
        self.entries
            .remove(&handle)
            .ok_or_else(WasmError::invalid_handle)
    }
}

static ALLOC_REGISTRY: Mutex<AllocRegistry> = Mutex::new(AllocRegistry::new());
static RESULT_BUF: OnceLock<Mutex<Zeroizing<Vec<u8>>>> = OnceLock::new();
static LAST_ERROR_BUF: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
static OFFERERS: Mutex<HandleTable<WasmOfferer>> = Mutex::new(HandleTable::new());
static JOINERS: Mutex<HandleTable<WasmJoiner>> = Mutex::new(HandleTable::new());
static MESHES: Mutex<HandleTable<WasmMesh>> = Mutex::new(HandleTable::new());
static HASHERS: Mutex<HandleTable<Sha256>> = Mutex::new(HandleTable::new());

fn result_buf() -> &'static Mutex<Zeroizing<Vec<u8>>> {
    RESULT_BUF.get_or_init(|| Mutex::new(Zeroizing::new(Vec::new())))
}

fn error_buf() -> &'static Mutex<Vec<u8>> {
    LAST_ERROR_BUF.get_or_init(|| Mutex::new(Vec::new()))
}

fn store_result_bytes(bytes: Vec<u8>) -> WasmResult<i32> {
    let len = i32::try_from(bytes.len())
        .map_err(|_| WasmError::capacity("result buffer exceeds i32 length"))?;
    let mut guard = result_buf()
        .lock()
        .map_err(|_| WasmError::internal("result buffer lock poisoned"))?;
    *guard = Zeroizing::new(bytes);
    Ok(len)
}

fn store_result_json<T: Serialize>(value: &T) -> WasmResult<i32> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| WasmError::internal("failed to serialize ABI JSON"))?;
    store_result_bytes(bytes)
}

fn store_error_bytes() {
    let msg = snapshot_last_error().into_bytes();
    if let Ok(mut guard) = error_buf().lock() {
        *guard = msg;
    }
}

fn run_abi<F>(f: F) -> i32
where
    F: FnOnce() -> WasmResult<i32>,
{
    clear_last_error();
    if let Ok(mut guard) = error_buf().lock() {
        guard.clear();
    }
    match f() {
        Ok(code) => code,
        Err(err) => {
            let code = record_error(&err);
            store_error_bytes();
            code
        }
    }
}

/// Safely borrow an input byte slice from WASM linear memory after validating
/// pointer nullness and length ceiling.
unsafe fn read_input_slice<'a>(ptr: *const u8, len: usize, max_len: usize) -> WasmResult<&'a [u8]> {
    if len > max_len {
        return Err(WasmError::invalid_arg(
            "input buffer exceeds maximum length",
        ));
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(WasmError::invalid_arg(
            "null input pointer for non-empty length",
        ));
    }
    // SAFETY: Caller guarantees `ptr` points to `len` readable bytes in WASM linear memory.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

unsafe fn read_utf8<'a>(ptr: *const u8, len: usize, max_len: usize) -> WasmResult<&'a str> {
    // SAFETY: Validated by `read_input_slice`.
    let bytes = unsafe { read_input_slice(ptr, len, max_len)? };
    std::str::from_utf8(bytes).map_err(|_| WasmError::invalid_arg("input must be valid UTF-8"))
}

unsafe fn read_peer_id(ptr: *const u8, len: usize) -> WasmResult<Id> {
    // SAFETY: Bounds checked to 16 bytes for hex peer ID.
    let text = unsafe { read_utf8(ptr, len, 16)? };
    if text.len() != 16 {
        return Err(WasmError::invalid_arg(
            "peer_id must be exactly 16 hex characters",
        ));
    }
    Ok(Id::parse(text)?)
}

fn parse_scope(raw: u32) -> WasmResult<AppScope> {
    let byte = u8::try_from(raw).map_err(|_| WasmError::invalid_arg("scope must be in 1..=255"))?;
    AppScope::try_new(byte).ok_or_else(|| WasmError::invalid_arg("scope must be in 1..=255"))
}

/// A raw channel has a scope. Zero stands for a named channel, and the channel ID
/// is then its number.
fn parse_channel_scope(raw: u32) -> WasmResult<Option<AppScope>> {
    (raw != 0).then(|| parse_scope(raw)).transpose()
}

/// Allocate `len` bytes in linear memory for host-to-WASM input transfer.
///
/// Returns null if `len == 0`, `len > MAX_ALLOC_BYTES`, or total live allocation
/// limits would be exceeded.
#[unsafe(no_mangle)]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_ALLOC_BYTES {
        return ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return ptr::null_mut();
    };
    let Ok(mut reg) = ALLOC_REGISTRY.lock() else {
        return ptr::null_mut();
    };
    if reg.live.len() >= MAX_LIVE_ALLOCS
        || reg.total_bytes.saturating_add(len) > MAX_TOTAL_ALLOC_BYTES
    {
        return ptr::null_mut();
    }
    // SAFETY: `layout.size() > 0` and alignment is 1.
    let raw = unsafe { alloc(layout) };
    if raw.is_null() {
        return ptr::null_mut();
    }
    reg.live.insert(raw as usize, len);
    reg.total_bytes = reg.total_bytes.saturating_add(len);
    raw
}

/// Zeroize and free a linear-memory buffer previously returned by [`wasm_alloc`].
///
/// Unknown pointers or mismatched lengths are ignored safely without touching memory.
///
/// # Safety
///
/// `ptr` must have been allocated by [`wasm_alloc`] with exact length `len` and
/// must not be aliased during deallocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let Ok(mut reg) = ALLOC_REGISTRY.lock() else {
        return;
    };
    let addr = ptr as usize;
    if reg.live.get(&addr) != Some(&len) {
        return;
    }
    reg.live.remove(&addr);
    reg.total_bytes = reg.total_bytes.saturating_sub(len);
    drop(reg);

    // SAFETY: `ptr` was registered by `wasm_alloc` with exact length `len` and alignment 1.
    unsafe {
        slice::from_raw_parts_mut(ptr, len).zeroize();
        if let Ok(layout) = Layout::from_size_align(len, 1) {
            dealloc(ptr, layout);
        }
    }
}

/// Write the crate semantic version string into `out_ptr` (if non-null) and
/// populate the result buffer, returning the byte length.
///
/// # Safety
///
/// If `out_ptr` is non-null, it must be valid for writes of at least `out_cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_version(out_ptr: *mut u8, out_cap: usize) -> i32 {
    run_abi(|| {
        let ver = env!("CARGO_PKG_VERSION").as_bytes();
        store_result_bytes(ver.to_vec())?;
        if !out_ptr.is_null() {
            if out_cap < ver.len() {
                return Err(WasmError::capacity("version output buffer too small"));
            }
            // SAFETY: Caller guarantees `out_ptr` is writable for `out_cap >= ver.len()` bytes.
            unsafe {
                ptr::copy_nonoverlapping(ver.as_ptr(), out_ptr, ver.len());
            }
        }
        i32::try_from(ver.len()).map_err(|_| WasmError::internal("version length overflow"))
    })
}

/// Pointer to the latest result payload in linear memory (valid until the next
/// ABI call or [`leynet_wasm_clear_result`]).
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_result_ptr() -> *const u8 {
    result_buf()
        .lock()
        .map(|guard| guard.as_ptr())
        .unwrap_or(ptr::null())
}

/// Byte length of the latest result payload in linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_result_len() -> usize {
    result_buf().lock().map(|guard| guard.len()).unwrap_or(0)
}

/// Zeroize and clear the shared result buffer immediately after copying out
/// secret-bearing data (such as generated keys or pairing codes).
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_clear_result() {
    if let Ok(mut guard) = result_buf().lock() {
        guard.zeroize();
        guard.clear();
    }
}

/// Copy the redacted last error string into `out_ptr` (up to `out_cap` bytes)
/// and return the number of bytes written (or total error length when `out_ptr` is null).
///
/// # Safety
///
/// If `out_ptr` is non-null, it must be valid for writes of at least `out_cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_last_error(out_ptr: *mut u8, out_cap: usize) -> i32 {
    let msg = snapshot_last_error();
    let bytes = msg.as_bytes();
    if let Ok(mut guard) = error_buf().lock() {
        *guard = bytes.to_vec();
    }
    if out_ptr.is_null() {
        return i32::try_from(bytes.len()).unwrap_or(0);
    }
    let copy_len = bytes.len().min(out_cap);
    if copy_len > 0 {
        // SAFETY: Caller guarantees `out_ptr` is valid for writes of `out_cap >= copy_len` bytes.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr, copy_len);
        }
    }
    i32::try_from(copy_len).unwrap_or(0)
}

/// Pointer to the redacted last error UTF-8 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_last_error_ptr() -> *const u8 {
    error_buf()
        .lock()
        .map(|guard| guard.as_ptr())
        .unwrap_or(ptr::null())
}

/// Byte length of the redacted last error UTF-8 string.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_last_error_len() -> usize {
    error_buf().lock().map(|guard| guard.len()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Identity, contact cards & app domain
// ---------------------------------------------------------------------------

/// Generate a fresh X25519 identity; stores JSON in the result buffer.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_identity_generate() -> i32 {
    run_abi(|| {
        let generated = generate_identity()?;
        store_result_json(&generated)
    })
}

/// Derive public identity JSON from a raw 32-byte X25519 secret.
///
/// # Safety
///
/// `secret_ptr` must be valid for reads of `secret_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_identity_from_secret(
    secret_ptr: *const u8,
    secret_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_input_slice`.
        let raw = unsafe { read_input_slice(secret_ptr, secret_len, 32)? };
        let public = identity_from_secret_bytes(raw)?;
        store_result_json(&public)
    })
}

/// Derive a profile identity from a 32-byte root secret and 16-byte salt.
///
/// # Safety
///
/// `root_ptr` (`root_len` bytes) and `salt_ptr` (`salt_len` bytes) must be valid readable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_identity_derive_profile(
    root_ptr: *const u8,
    root_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_input_slice`.
        let root = unsafe { read_input_slice(root_ptr, root_len, 32)? };
        // SAFETY: Validated inside `read_input_slice`.
        let salt = unsafe { read_input_slice(salt_ptr, salt_len, 16)? };
        let derived = derive_profile_identity(root, salt)?;
        store_result_json(&derived)
    })
}

/// Validate a `lyn1-<64hex>` contact card; stores normalized public identity JSON.
///
/// # Safety
///
/// `card_ptr` must be valid for reads of `card_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_validate_card(card_ptr: *const u8, card_len: usize) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let card = unsafe { read_utf8(card_ptr, card_len, MAX_CARD_LEN)? };
        let valid = validate_contact_card(card)?;
        store_result_json(&valid)
    })
}

/// Derive an 8-byte `app_domain` from a namespace string; stores 8 raw bytes in result buffer.
///
/// # Safety
///
/// `ns_ptr` must be valid for reads of `ns_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_app_domain(ns_ptr: *const u8, ns_len: usize) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let ns = unsafe { read_utf8(ns_ptr, ns_len, MAX_NAMESPACE_LEN)? };
        let domain = derive_app_domain(ns)?;
        store_result_bytes(domain.to_vec())
    })
}

// ---------------------------------------------------------------------------
// Pairing codes & deep links
// ---------------------------------------------------------------------------

/// Format `(endpoint, digits)` into `lyn1/<endpoint>/<8digits>` and `leynet://pair/<hex>`.
///
/// # Safety
///
/// `ep_ptr` (`ep_len` bytes) and `digits_ptr` (`digits_len` bytes) must be valid readable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_format_pair_code(
    ep_ptr: *const u8,
    ep_len: usize,
    digits_ptr: *const u8,
    digits_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let ep = unsafe { read_utf8(ep_ptr, ep_len, 255)? };
        // SAFETY: Validated inside `read_utf8`.
        let digits = unsafe { read_utf8(digits_ptr, digits_len, 32)? };
        let formatted = format_pair_code(ep, digits)?;
        store_result_json(&formatted)
    })
}

/// Parse either `lyn1/<endpoint>/<8digits>` or `leynet://pair/<hex>`.
///
/// # Safety
///
/// `input_ptr` must be valid for reads of `input_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_parse_pair_code(
    input_ptr: *const u8,
    input_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let input = unsafe { read_utf8(input_ptr, input_len, MAX_PAIR_INPUT_LEN)? };
        let parsed = parse_pair_code(input)?;
        store_result_json(&parsed)
    })
}

// ---------------------------------------------------------------------------
// SPAKE2 Pairing Offerer & Joiner state machines
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct OffererCreatedJson {
    handle: i32,
    #[serde(serialize_with = "crate::serde_zeroizing::serialize")]
    code: Zeroizing<String>,
    reserve_frame_hex: String,
    fixed_frame_hex: String,
}

/// Create a SPAKE2 pairing offerer handle from JSON config; returns handle ID (`>= 1`).
///
/// # Safety
///
/// `config_ptr` must be valid for reads of `config_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_offerer_create(
    config_ptr: *const u8,
    config_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let json = unsafe { read_utf8(config_ptr, config_len, MAX_JSON_INPUT_LEN)? };
        let cfg: OffererConfig = serde_json::from_str(json)
            .map_err(|_| WasmError::invalid_arg("invalid offerer config JSON"))?;
        let offerer = WasmOfferer::from_config(cfg)?;
        let code = offerer.code_string()?;
        let reserve_frame = offerer.reserve_registration_frame()?;
        let fixed_frame = offerer.fixed_registration_frame()?;
        let handle = OFFERERS
            .lock()
            .map_err(|_| WasmError::internal("offerer table lock poisoned"))?
            .insert(offerer)?;
        store_result_json(&OffererCreatedJson {
            handle,
            code,
            reserve_frame_hex: hex::encode(reserve_frame),
            fixed_frame_hex: hex::encode(fixed_frame),
        })?;
        Ok(handle)
    })
}

/// Feed one binary switch message to an offerer handle; stores [`crate::pairing::PairingStep`] JSON.
///
/// # Safety
///
/// `msg_ptr` must be valid for reads of `msg_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_offerer_step(
    handle: i32,
    msg_ptr: *const u8,
    msg_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_input_slice`.
        let msg = unsafe { read_input_slice(msg_ptr, msg_len, DATAGRAM)? };
        let step = {
            let mut table = OFFERERS
                .lock()
                .map_err(|_| WasmError::internal("offerer table lock poisoned"))?;
            table.get_mut(handle)?.step(msg)?
        };
        store_result_json(&step)
    })
}

/// Release the final 32-byte `offerer_proof` after peer verification; stores 32 raw bytes.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_offerer_confirm(handle: i32) -> i32 {
    run_abi(|| {
        let proof = {
            let mut table = OFFERERS
                .lock()
                .map_err(|_| WasmError::internal("offerer table lock poisoned"))?;
            table.get_mut(handle)?.confirm()?
        };
        store_result_bytes(proof.to_vec())
    })
}

/// Refuse a verified joiner; stores the 32 raw bytes to send to it instead of the proof.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_offerer_refuse(handle: i32) -> i32 {
    run_abi(|| {
        let refusal = {
            let mut table = OFFERERS
                .lock()
                .map_err(|_| WasmError::internal("offerer table lock poisoned"))?;
            table.get_mut(handle)?.refuse()?
        };
        store_result_bytes(refusal.to_vec())
    })
}

/// Reset an offerer for a retry attempt (max 3 total); stores 48-byte `ROLE_OFFERER` frame.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_offerer_reset_for_retry(handle: i32) -> i32 {
    run_abi(|| {
        let frame = {
            let mut table = OFFERERS
                .lock()
                .map_err(|_| WasmError::internal("offerer table lock poisoned"))?;
            table.get_mut(handle)?.reset_for_retry()?
        };
        store_result_bytes(frame.to_vec())
    })
}

/// Destroy an offerer handle and zeroize its secret code.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_offerer_destroy(handle: i32) -> i32 {
    run_abi(|| {
        let mut table = OFFERERS
            .lock()
            .map_err(|_| WasmError::internal("offerer table lock poisoned"))?;
        let _ = table.remove(handle)?;
        Ok(0)
    })
}

#[derive(Serialize)]
struct JoinerCreatedJson {
    handle: i32,
    registration_frame_hex: String,
}

/// Create a SPAKE2 pairing joiner handle from JSON config; returns handle ID (`>= 1`).
///
/// # Safety
///
/// `config_ptr` must be valid for reads of `config_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_joiner_create(
    config_ptr: *const u8,
    config_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let json = unsafe { read_utf8(config_ptr, config_len, MAX_JSON_INPUT_LEN)? };
        let cfg: JoinerConfig = serde_json::from_str(json)
            .map_err(|_| WasmError::invalid_arg("invalid joiner config JSON"))?;
        let joiner = WasmJoiner::from_config(cfg)?;
        let reg_frame = joiner.registration_frame()?;
        let handle = JOINERS
            .lock()
            .map_err(|_| WasmError::internal("joiner table lock poisoned"))?
            .insert(joiner)?;
        store_result_json(&JoinerCreatedJson {
            handle,
            registration_frame_hex: hex::encode(reg_frame),
        })?;
        Ok(handle)
    })
}

/// Feed one binary switch message to a joiner handle; stores [`crate::pairing::PairingStep`] JSON.
///
/// # Safety
///
/// `msg_ptr` must be valid for reads of `msg_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_joiner_step(
    handle: i32,
    msg_ptr: *const u8,
    msg_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_input_slice`.
        let msg = unsafe { read_input_slice(msg_ptr, msg_len, DATAGRAM)? };
        let step = {
            let mut table = JOINERS
                .lock()
                .map_err(|_| WasmError::internal("joiner table lock poisoned"))?;
            table.get_mut(handle)?.step(msg)?
        };
        store_result_json(&step)
    })
}

/// Destroy a joiner handle and zeroize its secret code.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_joiner_destroy(handle: i32) -> i32 {
    run_abi(|| {
        let mut table = JOINERS
            .lock()
            .map_err(|_| WasmError::internal("joiner table lock poisoned"))?;
        let _ = table.remove(handle)?;
        Ok(0)
    })
}

// ---------------------------------------------------------------------------
// Authenticated Noise KK Mesh + LNR1 Relay + LNC1 Channels
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct MeshCreatedJson {
    handle: i32,
    id: String,
    card: String,
    app_domain_hex: String,
}

/// Create a [`WasmMesh`] handle from JSON config; returns handle ID (`>= 1`).
///
/// # Safety
///
/// `config_ptr` must be valid for reads of `config_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_create(config_ptr: *const u8, config_len: usize) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let json = unsafe { read_utf8(config_ptr, config_len, MAX_JSON_INPUT_LEN)? };
        let cfg: MeshCreateConfig = serde_json::from_str(json)
            .map_err(|_| WasmError::invalid_arg("invalid mesh config JSON"))?;
        let mesh = WasmMesh::from_config(cfg)?;
        let id = mesh.id().text();
        let card = mesh.card().to_owned();
        let app_domain_hex = hex::encode(mesh.app_domain());
        let handle = MESHES
            .lock()
            .map_err(|_| WasmError::internal("mesh table lock poisoned"))?
            .insert(mesh)?;
        store_result_json(&MeshCreatedJson {
            handle,
            id,
            card,
            app_domain_hex,
        })?;
        Ok(handle)
    })
}

/// Restore a [`WasmMesh`] handle from exported state JSON; returns handle ID (`>= 1`).
///
/// # Safety
///
/// `json_ptr` must be valid for reads of `json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_import_state(
    json_ptr: *const u8,
    json_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let json = unsafe { read_utf8(json_ptr, json_len, MAX_JSON_INPUT_LEN)? };
        let mesh = WasmMesh::import_state_json(json)?;
        let id = mesh.id().text();
        let card = mesh.card().to_owned();
        let app_domain_hex = hex::encode(mesh.app_domain());
        let handle = MESHES
            .lock()
            .map_err(|_| WasmError::internal("mesh table lock poisoned"))?
            .insert(mesh)?;
        store_result_json(&MeshCreatedJson {
            handle,
            id,
            card,
            app_domain_hex,
        })?;
        Ok(handle)
    })
}

/// Export mesh state as JSON into the zeroizing result buffer.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_mesh_export_state(handle: i32, include_secret: i32) -> i32 {
    run_abi(|| {
        let json = {
            let table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get(handle)?.export_state_json(include_secret != 0)?
        };
        store_result_bytes(json.as_bytes().to_vec())
    })
}

/// Destroy a mesh handle and zeroize its secret key material.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_mesh_destroy(handle: i32) -> i32 {
    run_abi(|| {
        let mut table = MESHES
            .lock()
            .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
        let _ = table.remove(handle)?;
        Ok(0)
    })
}

#[derive(Serialize)]
struct ContactAddedJson {
    id: String,
    card: String,
}

/// Add or update a contact on a mesh handle.
///
/// # Safety
///
/// `json_ptr` must be valid for reads of `json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_add_contact(
    handle: i32,
    json_ptr: *const u8,
    json_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let json = unsafe { read_utf8(json_ptr, json_len, MAX_JSON_INPUT_LEN)? };
        let input: WasmContactInput = serde_json::from_str(json)
            .map_err(|_| WasmError::invalid_arg("invalid contact JSON"))?;
        let card_validated = validate_contact_card(&input.card)?;
        let id = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.add_contact(input)?
        };
        store_result_json(&ContactAddedJson {
            id: id.text(),
            card: card_validated.card,
        })
    })
}

#[derive(Serialize)]
struct ContactRemovedJson {
    removed: bool,
}

/// Pin the sole owner of a managed network on a fresh mesh handle.
///
/// # Safety
///
/// `json_ptr` must be valid for reads of `json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_pin_owner(
    handle: i32,
    json_ptr: *const u8,
    json_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let json = unsafe { read_utf8(json_ptr, json_len, MAX_JSON_INPUT_LEN)? };
        let input: WasmContactInput = serde_json::from_str(json)
            .map_err(|_| WasmError::invalid_arg("invalid owner contact JSON"))?;
        let id = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.pin_owner(input)?
        };
        store_result_json(&id.text())
    })
}

/// Remove a contact (16-char hex peer ID) from a mesh handle.
///
/// # Safety
///
/// `peer_ptr` must be valid for reads of `peer_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_remove_contact(
    handle: i32,
    peer_ptr: *const u8,
    peer_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_peer_id`.
        let peer_id = unsafe { read_peer_id(peer_ptr, peer_len)? };
        let removed = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.remove_contact(peer_id)?
        };
        store_result_json(&ContactRemovedJson { removed })
    })
}

/// Compute bilateral `/v1/meet` `LNR1` `KIND_DATA` registration frame metadata for `peer`.
///
/// # Safety
///
/// `peer_ptr` must be valid for reads of `peer_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_data_registration(
    handle: i32,
    peer_ptr: *const u8,
    peer_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_peer_id`.
        let peer_id = unsafe { read_peer_id(peer_ptr, peer_len)? };
        let info = {
            let table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get(handle)?.data_registration(peer_id)?
        };
        store_result_json(&info)
    })
}

/// Query mesh & per-peer status JSON at `now_ms`.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_mesh_status(handle: i32, now_ms: u64) -> i32 {
    run_abi(|| {
        let status = {
            let table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get(handle)?.status(now_ms)
        };
        store_result_json(&status)
    })
}

/// Grant `scope` (`1..=255`) for `peer` on a mesh handle.
///
/// # Safety
///
/// `peer_ptr` must be valid for reads of `peer_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_grant_scope(
    handle: i32,
    peer_ptr: *const u8,
    peer_len: usize,
    scope: u32,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_peer_id`.
        let peer_id = unsafe { read_peer_id(peer_ptr, peer_len)? };
        let scope = parse_scope(scope)?;
        let mut table = MESHES
            .lock()
            .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
        table.get_mut(handle)?.grant_app_scope(peer_id, scope)?;
        Ok(0)
    })
}

/// Revoke `scope` (`1..=255`) for `peer` on a mesh handle.
///
/// # Safety
///
/// `peer_ptr` must be valid for reads of `peer_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_revoke_scope(
    handle: i32,
    peer_ptr: *const u8,
    peer_len: usize,
    scope: u32,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_peer_id`.
        let peer_id = unsafe { read_peer_id(peer_ptr, peer_len)? };
        let scope = parse_scope(scope)?;
        let mut table = MESHES
            .lock()
            .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
        table.get_mut(handle)?.revoke_app_scope(peer_id, scope);
        Ok(0)
    })
}

/// Ingest one incoming encrypted `LNM1` datagram; stores [`crate::mesh::StepSummary`] JSON.
///
/// Pass `peer_ptr = null, peer_len = 0` when ingesting from a shared carrier, or
/// a 16-char hex peer ID to enforce source-peer pinning.
///
/// # Safety
///
/// `peer_ptr` (when `peer_len > 0`) and `data_ptr` (`data_len` bytes) must be valid readable buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_ingest_datagram(
    handle: i32,
    peer_ptr: *const u8,
    peer_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    now_ms: u64,
) -> i32 {
    run_abi(|| {
        let expected_peer = if peer_len == 0 {
            None
        } else {
            // SAFETY: Validated inside `read_peer_id`.
            Some(unsafe { read_peer_id(peer_ptr, peer_len)? })
        };
        // SAFETY: Validated inside `read_input_slice`.
        let data = unsafe { read_input_slice(data_ptr, data_len, DATAGRAM)? };
        let summary = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table
                .get_mut(handle)?
                .ingest_datagram(expected_peer, data, now_ms)?
        };
        store_result_json(&summary)
    })
}

/// Advance Noise KK & `LNC1` protocol timers at `now_ms`; stores [`crate::mesh::StepSummary`] JSON.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_mesh_tick(handle: i32, now_ms: u64) -> i32 {
    run_abi(|| {
        let summary = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.tick(now_ms)?
        };
        store_result_json(&summary)
    })
}

/// Drain all queued outbound encrypted `LNM1` datagrams into the result buffer
/// using the compact binary batch layout:
///
/// `count (u32 BE) || repeat(peer_id[8] || len (u32 BE) || frame[len])`
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_mesh_drain_outbound(handle: i32) -> i32 {
    run_abi(|| {
        let batch = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.drain_outbound()
        };
        let total_size: usize = 4usize.saturating_add(
            batch
                .iter()
                .map(|d| 8usize.saturating_add(4).saturating_add(d.bytes.len()))
                .sum(),
        );
        let mut out = Vec::with_capacity(total_size);
        let count = u32::try_from(batch.len())
            .map_err(|_| WasmError::capacity("outbound batch count overflow"))?;
        out.extend_from_slice(&count.to_be_bytes());
        for dgram in batch {
            out.extend_from_slice(dgram.peer_id.as_bytes());
            let frame_len = u32::try_from(dgram.bytes.len())
                .map_err(|_| WasmError::capacity("datagram length overflow"))?;
            out.extend_from_slice(&frame_len.to_be_bytes());
            out.extend_from_slice(&dgram.bytes);
        }
        store_result_bytes(out)
    })
}

/// Open a reliable ordered `LNC1` channel from JSON config at `now_ms`.
///
/// # Safety
///
/// `json_ptr` must be valid for reads of `json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_open_channel(
    handle: i32,
    json_ptr: *const u8,
    json_len: usize,
    now_ms: u64,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let json = unsafe { read_utf8(json_ptr, json_len, MAX_JSON_INPUT_LEN)? };
        let cfg: OpenChannelConfig = serde_json::from_str(json)
            .map_err(|_| WasmError::invalid_arg("invalid open_channel JSON"))?;
        let peer_id = Id::parse(&cfg.peer_id)?;
        let scope = AppScope::from_wire_tag(cfg.scope)?;
        let summary = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.open_channel(
                peer_id,
                scope,
                cfg.channel_id,
                cfg.profile,
                now_ms,
            )?
        };
        store_result_json(&summary)
    })
}

/// Open a named channel from [`NamedChannelConfig`] JSON at `now_ms`; stores
/// [`crate::mesh::OpenChannelSummary`] JSON with scope 0. Pass that scope and the
/// channel ID to the calls below.
///
/// # Safety
///
/// `json_ptr` must be valid for reads of `json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_open_named_channel(
    handle: i32,
    json_ptr: *const u8,
    json_len: usize,
    now_ms: u64,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_utf8`.
        let json = unsafe { read_utf8(json_ptr, json_len, MAX_JSON_INPUT_LEN)? };
        let config: NamedChannelConfig = serde_json::from_str(json)
            .map_err(|_| WasmError::invalid_arg("invalid named channel JSON"))?;
        let summary = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.open_named_channel(&config, now_ms)?
        };
        store_result_json(&summary)
    })
}

/// Send a binary message on an open raw or named channel.
///
/// # Safety
///
/// `peer_ptr` (`peer_len` bytes) and `payload_ptr` (`payload_len` bytes) must be valid readable buffers.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn leynet_wasm_mesh_send_message(
    handle: i32,
    peer_ptr: *const u8,
    peer_len: usize,
    scope: u32,
    channel_id: u32,
    stream_id: u32,
    is_mutation: i32,
    payload_ptr: *const u8,
    payload_len: usize,
    now_ms: u64,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_peer_id`.
        let peer_id = unsafe { read_peer_id(peer_ptr, peer_len)? };
        let scope = parse_channel_scope(scope)?;
        // SAFETY: Validated inside `read_input_slice`.
        let payload =
            unsafe { read_input_slice(payload_ptr, payload_len, MAX_CHANNEL_MESSAGE_BYTES)? };
        let summary = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            let mesh = table.get_mut(handle)?;
            match scope {
                Some(scope) => mesh.send_message(
                    peer_id,
                    scope,
                    channel_id,
                    stream_id,
                    payload,
                    is_mutation != 0,
                    now_ms,
                )?,
                None => mesh.send_named(peer_id, channel_id, stream_id, payload, now_ms)?,
            }
        };
        store_result_json(&summary)
    })
}

/// Pop the next complete inbound message.
///
/// Returns `0` when no message is queued, or `> 0` (the byte length written to
/// the result buffer) with binary layout:
///
/// `peer_id[8] || scope[1] || is_mutation[1] || channel_id (u32 BE) || stream_id (u32 BE) || payload_len (u32 BE) || payload[payload_len] || expires_ms (u64 BE)`
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_mesh_recv_message(handle: i32) -> i32 {
    run_abi(|| {
        let msg = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.recv_message()
        };
        let Some(msg) = msg else {
            store_result_bytes(Vec::new())?;
            return Ok(0);
        };
        let payload_len = u32::try_from(msg.payload.len())
            .map_err(|_| WasmError::capacity("message payload length overflow"))?;
        let mut out = Vec::with_capacity(30usize.saturating_add(msg.payload.len()));
        out.extend_from_slice(msg.peer_id.as_bytes());
        out.push(msg.scope.map_or(0, AppScope::wire_tag));
        out.push(u8::from(msg.is_mutation));
        out.extend_from_slice(&msg.channel_id.to_be_bytes());
        out.extend_from_slice(&msg.stream_id.to_be_bytes());
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&msg.payload);
        out.extend_from_slice(&msg.expires_ms.to_be_bytes());
        store_result_bytes(out)
    })
}

#[derive(Serialize)]
struct OutboundCountJson {
    outbound_count: usize,
}

/// Gracefully close a raw or named channel on a mesh handle.
///
/// # Safety
///
/// `peer_ptr` must be valid for reads of `peer_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_close_channel(
    handle: i32,
    peer_ptr: *const u8,
    peer_len: usize,
    scope: u32,
    channel_id: u32,
    now_ms: u64,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_peer_id`.
        let peer_id = unsafe { read_peer_id(peer_ptr, peer_len)? };
        let scope = parse_channel_scope(scope)?;
        let outbound_count = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            let mesh = table.get_mut(handle)?;
            match scope {
                Some(scope) => mesh.close_channel(peer_id, scope, channel_id, now_ms)?,
                None => mesh.close_named(peer_id, channel_id, now_ms),
            }
        };
        store_result_json(&OutboundCountJson { outbound_count })
    })
}

/// Say how many frames of a channel's messages the application has not read yet.
/// They use up the window, so that the peer waits for a slow reader.
///
/// # Safety
///
/// `peer_ptr` must be valid for reads of `peer_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_set_channel_unread(
    handle: i32,
    peer_ptr: *const u8,
    peer_len: usize,
    scope: u32,
    channel_id: u32,
    frames: u32,
    now_ms: u64,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_peer_id`.
        let peer_id = unsafe { read_peer_id(peer_ptr, peer_len)? };
        let scope = parse_channel_scope(scope)?;
        let mut table = MESHES
            .lock()
            .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
        let (mesh, frames) = (table.get_mut(handle)?, frames as usize);
        match scope {
            Some(scope) => mesh.set_channel_unread(peer_id, scope, channel_id, frames, now_ms)?,
            None => mesh.set_named_unread(peer_id, channel_id, frames, now_ms)?,
        }
        Ok(0)
    })
}

/// Reset a peer's transport path and fence active channels; stores reset events JSON.
///
/// # Safety
///
/// `peer_ptr` must be valid for reads of `peer_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_mesh_reset_peer_path(
    handle: i32,
    peer_ptr: *const u8,
    peer_len: usize,
    now_ms: u64,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_peer_id`.
        let peer_id = unsafe { read_peer_id(peer_ptr, peer_len)? };
        let events = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.reset_peer_path(peer_id, now_ms)
        };
        store_result_json(&events)
    })
}

/// Emit `BYE` frames to all connected peers and clear local channel sessions.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_mesh_farewell(handle: i32, now_ms: u64) -> i32 {
    run_abi(|| {
        let outbound_count = {
            let mut table = MESHES
                .lock()
                .map_err(|_| WasmError::internal("mesh table lock poisoned"))?;
            table.get_mut(handle)?.farewell(now_ms)?
        };
        store_result_json(&OutboundCountJson { outbound_count })
    })
}

// ---------------------------------------------------------------------------
// Incremental streaming SHA-256 (for O(1)-RAM LFT1 & blob verification)
// ---------------------------------------------------------------------------

/// Create a new incremental SHA-256 hasher handle (`>= 1`).
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_sha256_new() -> i32 {
    run_abi(|| {
        HASHERS
            .lock()
            .map_err(|_| WasmError::internal("hasher table lock poisoned"))?
            .insert(Sha256::new())
    })
}

/// Feed `data_len` bytes into an incremental SHA-256 hasher handle.
///
/// # Safety
///
/// `data_ptr` must be valid for reads of `data_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_wasm_sha256_update(
    handle: i32,
    data_ptr: *const u8,
    data_len: usize,
) -> i32 {
    run_abi(|| {
        // SAFETY: Validated inside `read_input_slice`.
        let chunk = unsafe { read_input_slice(data_ptr, data_len, MAX_ALLOC_BYTES)? };
        let mut table = HASHERS
            .lock()
            .map_err(|_| WasmError::internal("hasher table lock poisoned"))?;
        table.get_mut(handle)?.update(chunk);
        Ok(0)
    })
}

/// Finalize and consume an incremental SHA-256 hasher handle, writing the
/// 32-byte digest to the shared result buffer and returning `32`.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_sha256_finalize(handle: i32) -> i32 {
    run_abi(|| {
        let hasher = HASHERS
            .lock()
            .map_err(|_| WasmError::internal("hasher table lock poisoned"))?
            .remove(handle)?;
        let digest = hasher.finalize();
        store_result_bytes(digest.to_vec())
    })
}

/// Destroy an incremental SHA-256 hasher handle without finalizing.
#[unsafe(no_mangle)]
pub extern "C" fn leynet_wasm_sha256_destroy(handle: i32) -> i32 {
    run_abi(|| {
        let mut table = HASHERS
            .lock()
            .map_err(|_| WasmError::internal("hasher table lock poisoned"))?;
        let _ = table.remove(handle)?;
        Ok(0)
    })
}

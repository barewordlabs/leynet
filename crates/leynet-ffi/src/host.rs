//! Packet-layer `leynet_host_*` and `leynet_channel_*` C ABI.

use super::*;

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
    clear_last_error();
    if secret_32.is_null() || out_host.is_null() {
        return fail(
            LeyNetStatus::InvalidArgument,
            "secret_32 and out_host must be non-null.",
        );
    }
    // SAFETY: caller guarantees `secret_32` points to 32 readable bytes.
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(unsafe { slice::from_raw_parts(secret_32, 32) });

    let cfg = match unsafe { parse_host_config(config_json, None) } {
        Ok(cfg) => cfg,
        Err(e) => return finish(e),
    };

    let profiles = if profiles_json.is_null() {
        Profiles::personal(Vec::new())
    } else {
        // SAFETY: non-null NUL-terminated JSON string from caller.
        let raw = match unsafe { read_c_str(profiles_json) } {
            Ok(raw) => raw,
            Err(e) => return finish(e),
        };
        match Profiles::decode(raw.as_bytes()) {
            Ok(p) => p,
            Err(e) => return finish(e.into()),
        }
    };

    finish(match Host::restore(*secret, profiles, cfg) {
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
    })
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
    clear_last_error();
    if host.is_null() || out_json.is_null() {
        return fail(
            LeyNetStatus::InvalidArgument,
            "host and out_json must be non-null.",
        );
    }
    // SAFETY: `host` is a live `LeyNetHost`.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    let snap = match guard.snapshot() {
        Ok(s) => s,
        Err(e) => return finish(e.into()),
    };
    let Ok(json) = serde_json::to_string(&snap) else {
        return finish(LeyNetStatus::Internal);
    };
    match into_c_string(json) {
        Ok(ptr) => {
            // SAFETY: `out_json` is non-null.
            unsafe {
                *out_json = ptr;
            }
            finish(LeyNetStatus::Ok)
        }
        Err(status) => finish(status),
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
    clear_last_error();
    if host.is_null() || out_json.is_null() {
        return fail(
            LeyNetStatus::InvalidArgument,
            "host and out_json must be non-null.",
        );
    }
    // SAFETY: `host` is a live `LeyNetHost`.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    let bytes = match guard.profiles().encode() {
        Ok(b) => b,
        Err(e) => return finish(e.into()),
    };
    let Ok(text) = String::from_utf8(bytes.to_vec()) else {
        return finish(LeyNetStatus::Internal);
    };
    match into_c_string(text) {
        Ok(ptr) => {
            // SAFETY: `out_json` is non-null.
            unsafe {
                *out_json = ptr;
            }
            finish(LeyNetStatus::Ok)
        }
        Err(status) => finish(status),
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
    clear_last_error();
    if host.is_null() {
        return fail(LeyNetStatus::InvalidArgument, "host must be non-null.");
    }
    let options = if options_json.is_null() {
        Options::default()
    } else {
        // SAFETY: caller provided a NUL-terminated JSON string.
        let raw = match unsafe { read_c_str(options_json) } {
            Ok(raw) => raw,
            Err(e) => return finish(e),
        };
        match serde_json::from_str::<Options>(raw) {
            Ok(o) => o,
            Err(e) => return fail(LeyNetStatus::Configuration, &format!("options_json: {e}")),
        }
    };
    // SAFETY: `host` is valid.
    let Ok(mut guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    finish(match guard.start(options) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    })
}

/// Stops the host cleanly.
///
/// # Safety
/// `host` must be valid and non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_host_stop(host: *mut LeyNetHost) -> LeyNetStatus {
    clear_last_error();
    if host.is_null() {
        return fail(LeyNetStatus::InvalidArgument, "host must be non-null.");
    }
    // SAFETY: `host` is valid.
    let Ok(mut guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    guard.stop();
    finish(LeyNetStatus::Ok)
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
    clear_last_error();
    if host.is_null() {
        return fail(LeyNetStatus::InvalidArgument, "host must be non-null.");
    }
    // SAFETY: caller provides a NUL-terminated JSON string.
    let raw = match unsafe { read_c_str(contact_json) } {
        Ok(raw) => raw,
        Err(e) => return finish(e),
    };
    let Ok(contact) = serde_json::from_str::<Contact>(raw) else {
        return fail(LeyNetStatus::Configuration, "Invalid contact JSON.");
    };
    // SAFETY: `host` is valid.
    let Ok(mut guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    let mut encoded: Option<Zeroizing<Vec<u8>>> = None;
    let res = guard.trust_contact(contact, |p| {
        encoded = Some(p.encode()?);
        Ok(())
    });
    if let Err(e) = res {
        return finish(e.into());
    }
    if !out_profiles_json.is_null()
        && let Some(bytes) = encoded
    {
        let Ok(text) = String::from_utf8(bytes.to_vec()) else {
            return finish(LeyNetStatus::Internal);
        };
        match into_c_string(text) {
            Ok(ptr) => {
                // SAFETY: `out_profiles_json` is non-null.
                unsafe {
                    *out_profiles_json = ptr;
                }
            }
            Err(status) => return finish(status),
        }
    }
    finish(LeyNetStatus::Ok)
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
    clear_last_error();
    if host.is_null() {
        return fail(LeyNetStatus::InvalidArgument, "host must be non-null.");
    }
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let raw = match unsafe { read_c_str(peer_id_hex) } {
        Ok(raw) => raw,
        Err(e) => return finish(e),
    };
    let id = match Id::parse(raw) {
        Ok(id) => id,
        Err(e) => return finish(e.into()),
    };
    // SAFETY: `host` is valid.
    let Ok(mut guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    let mut encoded: Option<Zeroizing<Vec<u8>>> = None;
    let res = guard.forget_peer(id, |p| {
        encoded = Some(p.encode()?);
        Ok(())
    });
    if let Err(e) = res {
        return finish(e.into());
    }
    if !out_profiles_json.is_null()
        && let Some(bytes) = encoded
    {
        let Ok(text) = String::from_utf8(bytes.to_vec()) else {
            return finish(LeyNetStatus::Internal);
        };
        match into_c_string(text) {
            Ok(ptr) => {
                // SAFETY: `out_profiles_json` is non-null.
                unsafe {
                    *out_profiles_json = ptr;
                }
            }
            Err(status) => return finish(status),
        }
    }
    finish(LeyNetStatus::Ok)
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
    clear_last_error();
    if host.is_null() {
        return fail(LeyNetStatus::InvalidArgument, "host must be non-null.");
    }
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let raw_id = match unsafe { read_c_str(peer_id_hex) } {
        Ok(raw) => raw,
        Err(e) => return finish(e),
    };
    let id = match Id::parse(raw_id) {
        Ok(id) => id,
        Err(e) => return finish(e.into()),
    };
    let address = if endpoint_or_null.is_null() {
        None
    } else {
        // SAFETY: caller provides a NUL-terminated UTF-8 string.
        let raw_ep = match unsafe { read_c_str(endpoint_or_null) } {
            Ok(raw) => raw,
            Err(e) => return finish(e),
        };
        let Ok(parsed) = raw_ep.parse::<SocketAddr>() else {
            return fail(
                LeyNetStatus::Configuration,
                "Nearby endpoint must be a literal ip:port socket address.",
            );
        };
        Some(parsed)
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    finish(match guard.nearby(id, address) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    })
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
    clear_last_error();
    if host.is_null() || data.is_null() || len == 0 || len > 65_536 {
        return fail(
            LeyNetStatus::InvalidArgument,
            "Invalid packet buffer or host handle.",
        );
    }
    let Ok(parsed_layer) = parse_layer(layer) else {
        return fail(
            LeyNetStatus::InvalidArgument,
            "Unknown packet layer (expected 0=IP, 1=Ethernet).",
        );
    };
    // SAFETY: caller guarantees `data` is valid for `len` bytes during this call.
    let packet = unsafe { slice::from_raw_parts(data, len) };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    finish(match guard.inject(parsed_layer, packet) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    })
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
    clear_last_error();
    if host.is_null() {
        return fail(LeyNetStatus::InvalidArgument, "host must be non-null.");
    }
    let Some(func) = callback else {
        return fail(LeyNetStatus::InvalidArgument, "callback must be non-null.");
    };
    let cb = SendCallback {
        func,
        user_data: user_data as usize,
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    finish(
        match guard.attach_ip(move |packet| {
            // SAFETY: caller guarantees `user_data` and `func` remain valid across worker calls.
            unsafe { (cb.func)(cb.user_data as *mut c_void, packet.as_ptr(), packet.len()) }
        }) {
            Ok(()) => LeyNetStatus::Ok,
            Err(e) => e.into(),
        },
    )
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
    clear_last_error();
    if host.is_null() || out_layer.is_null() || out_data.is_null() || out_len.is_null() {
        return fail(
            LeyNetStatus::InvalidArgument,
            "Output pointers and host must be non-null.",
        );
    }
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    finish(match guard.read() {
        Ok(None) => LeyNetStatus::Empty,
        Ok(Some((layer, bytes))) => {
            let len = bytes.len();
            let ptr = if bytes.is_empty() {
                ptr::null_mut()
            } else {
                Box::into_raw(bytes.into_boxed_slice()) as *mut u8
            };
            // SAFETY: out-pointers checked non-null.
            unsafe {
                *out_layer = encode_layer(layer);
                *out_data = ptr;
                *out_len = len;
            }
            LeyNetStatus::Ok
        }
        Err(e) => e.into(),
    })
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
    clear_last_error();
    if host.is_null() {
        return fail(LeyNetStatus::InvalidArgument, "host must be non-null.");
    }
    let Some(scope) = AppScope::try_new(scope_tag) else {
        return fail(
            LeyNetStatus::InvalidArgument,
            "scope_tag must be in 1..=255.",
        );
    };
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let raw_id = match unsafe { read_c_str(peer_id_hex) } {
        Ok(raw) => raw,
        Err(e) => return finish(e),
    };
    let id = match Id::parse(raw_id) {
        Ok(id) => id,
        Err(e) => return finish(e.into()),
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    finish(match guard.grant_app_scope(id, scope) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    })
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
    clear_last_error();
    if host.is_null() {
        return fail(LeyNetStatus::InvalidArgument, "host must be non-null.");
    }
    let Some(scope) = AppScope::try_new(scope_tag) else {
        return fail(
            LeyNetStatus::InvalidArgument,
            "scope_tag must be in 1..=255.",
        );
    };
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let raw_id = match unsafe { read_c_str(peer_id_hex) } {
        Ok(raw) => raw,
        Err(e) => return finish(e),
    };
    let id = match Id::parse(raw_id) {
        Ok(id) => id,
        Err(e) => return finish(e.into()),
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    finish(match guard.revoke_app_scope(id, scope) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    })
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
    clear_last_error();
    if host.is_null() || out_channel.is_null() {
        return fail(
            LeyNetStatus::InvalidArgument,
            "host and out_channel must be non-null.",
        );
    }
    let Some(scope) = AppScope::try_new(scope_tag) else {
        return fail(
            LeyNetStatus::InvalidArgument,
            "scope_tag must be in 1..=255.",
        );
    };
    // SAFETY: caller provides a NUL-terminated UTF-8 string.
    let raw_id = match unsafe { read_c_str(peer_id_hex) } {
        Ok(raw) => raw,
        Err(e) => return finish(e),
    };
    let id = match Id::parse(raw_id) {
        Ok(id) => id,
        Err(e) => return finish(e.into()),
    };
    // SAFETY: `host` is valid.
    let Ok(guard) = (unsafe { &*host }).inner.lock() else {
        return finish(LeyNetStatus::State);
    };
    finish(match guard.open_channel(id, scope) {
        Ok(handle) => {
            // SAFETY: `out_channel` checked non-null.
            unsafe {
                *out_channel = Box::into_raw(Box::new(LeyNetChannel { inner: handle }));
            }
            LeyNetStatus::Ok
        }
        Err(e) => e.into(),
    })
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
    clear_last_error();
    if channel.is_null() || frame.is_null() || len == 0 || len > 65_536 {
        return fail(
            LeyNetStatus::InvalidArgument,
            "Invalid channel handle or invalid frame length.",
        );
    }
    // SAFETY: caller guarantees `frame` is readable for `len` bytes.
    let bytes = unsafe { slice::from_raw_parts(frame, len) };
    // SAFETY: `channel` is valid.
    finish(match (unsafe { &*channel }).inner.send_frame(bytes) {
        Ok(()) => LeyNetStatus::Ok,
        Err(e) => e.into(),
    })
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
    clear_last_error();
    if channel.is_null()
        || out_is_reset.is_null()
        || out_path_revision.is_null()
        || out_data.is_null()
        || out_len.is_null()
    {
        return fail(
            LeyNetStatus::InvalidArgument,
            "Channel handle and outputs must be non-null.",
        );
    }
    // SAFETY: `channel` is valid.
    finish(
        match (unsafe { &*channel })
            .inner
            .recv_timeout(Duration::from_millis(timeout_ms as u64))
        {
            Ok(ChannelInbound::Frame {
                body,
                path_revision,
            }) => {
                let len = body.len();
                let ptr = if body.is_empty() {
                    ptr::null_mut()
                } else {
                    Box::into_raw(body.into_boxed_slice()) as *mut u8
                };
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
        },
    )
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

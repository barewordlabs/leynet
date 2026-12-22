//! Independent event cursors and local administrative controls.
use super::*;

pub struct LeyNetEvents(
    tokio::sync::Mutex<Option<tokio::sync::broadcast::Receiver<leynet_host::NetworkEvent>>>,
);
impl LeyNetEvents {
    pub(super) fn open(net: &LeyNet) -> Self {
        Self(tokio::sync::Mutex::new(Some(net.subscribe())))
    }
    pub(super) fn next(&self, timeout_ms: u32) -> Call<*mut c_char> {
        let event = run(async {
            Ok(
                tokio::time::timeout(Duration::from_millis(timeout_ms.into()), async {
                    let mut receiver = self.0.lock().await;
                    let Some(rx) = receiver.as_mut() else {
                        return Err(Status::State);
                    };
                    match rx.recv().await {
                        Ok(event) => {
                            if matches!(event, leynet_host::NetworkEvent::Shutdown) {
                                *receiver = None;
                            }
                            Ok(event)
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            Err(Status::Capacity)
                        }
                        Err(_) => Err(Status::State),
                    }
                })
                .await,
            )
        })?
        .map_err(|_| Status::Timeout)??;
        into_c_string(serde_json::to_string(&event).map_err(|_| Status::Internal)?)
    }
}
/// # Safety
/// Supply a live network and writable handle output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_events_open(
    n: *const LeyNetNetwork,
    out: *mut *mut LeyNetEvents,
) -> Status {
    unsafe {
        output(out, || {
            let net = network(n)?;
            let events = LeyNetEvents::open(net);
            net.snapshot()?;
            Ok(Box::into_raw(Box::new(events)))
        })
    }
}
/// # Safety
/// Live subscription and writable JSON output. Free strings using leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_events_next(
    events: *const LeyNetEvents,
    timeout_ms: u32,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            events
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .next(timeout_ms)
        })
    }
}
/// # Safety
/// A null pointer or a unique idle subscription returned by leynet_events_open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_events_free(events: *mut LeyNetEvents) {
    if !events.is_null() {
        unsafe {
            drop(Box::from_raw(events));
        }
    }
}
/// # Safety
/// Live network and writable JSON output. Free using leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_inventory(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            into_c_string(
                serde_json::to_string(&run(network(n)?.recovery().inventory())?)
                    .map_err(|_| Status::Internal)?,
            )
        })
    }
}
/// # Safety
/// Live network and writable JSON output. Free using leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_resources(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            into_c_string(
                serde_json::to_string(&run(network(n)?.resources())?)
                    .map_err(|_| Status::Internal)?,
            )
        })
    }
}
/// # Safety
/// Live network and NUL-terminated operation key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_archive(
    n: *const LeyNetNetwork,
    key: *const c_char,
) -> Status {
    unsafe { status((|| run(network(n)?.recovery().archive(read_c_str(key)?)))()) }
}
/// # Safety
/// Live network for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_archive_limit(n: *const LeyNetNetwork, limit: u32) -> Status {
    status(
        unsafe { network(n) }.and_then(|net| run(net.recovery().set_archive_limit(limit as usize))),
    )
}
/// # Safety
/// Live network for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_conditions(
    n: *const LeyNetNetwork,
    generation: u64,
    metered: u8,
    flags: u8,
    background_weight: u8,
    normal_weight: u8,
    interactive_weight: u8,
    channel_kinds: u8,
) -> Status {
    if flags & !7 != 0 {
        return Status::InvalidArgument;
    }
    status(unsafe { network(n) }.and_then(|net| {
        Ok(net.set_conditions(leynet_host::NetworkConditions {
            generation,
            metered,
            low_battery: flags & 1 != 0,
            thermal_pressure: flags & 2 != 0,
            background: flags & 4 != 0,
            weights: [background_weight, normal_weight, interactive_weight],
            channel_kinds,
        })?)
    }))
}

/// # Safety
/// Live network, NUL-terminated peer ID and writable JSON output. Release with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_connectivity(
    n: *const LeyNetNetwork,
    id: *const c_char,
    kind: u8,
    out: *mut *mut c_char,
) -> Status {
    use leynet_host::ChannelKind::*;
    unsafe {
        output(out, || {
            let kind = *[
                Messages, Service, Stream, File, Datagram, Sequenced, Latest, Rpc,
            ]
            .get(kind as usize)
            .ok_or(Status::InvalidArgument)?;
            let report = network(n)?
                .peer(Id::parse(read_c_str(id)?)?)?
                .connectivity_for(kind)?;
            into_c_string(serde_json::to_string(&report).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Live network and NUL-terminated peer ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_peer_limits(
    n: *const LeyNetNetwork,
    id: *const c_char,
    kinds: u8,
    rate: u32,
) -> Status {
    unsafe {
        status((|| {
            network(n)?
                .peer(Id::parse(read_c_str(id)?)?)?
                .set_limits(leynet_host::PeerLimits {
                    channel_kinds: kinds,
                    bytes_per_second: rate,
                })?;
            Ok(())
        })())
    }
}
/// # Safety
/// Live network and writable JSON output. Release with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_resume_safe(
    n: *const LeyNetNetwork,
    timeout_ms: u32,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let report = run(network(n)?
                .recovery()
                .resume_safe(Duration::from_millis(timeout_ms.into())))?;
            into_c_string(serde_json::to_string(&report).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Live network and writable generation output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_discovery_generation(
    n: *const LeyNetNetwork,
    out: *mut u64,
) -> Status {
    unsafe { output(out, || Ok(network(n)?.discovery_generation()?)) }
}
/// # Safety
/// Live network and a NUL-terminated UTF-8 JSON array of discovery hints.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_validate_discovery(
    n: *const LeyNetNetwork,
    generation: u64,
    hints: *const c_char,
) -> Status {
    unsafe {
        status((|| {
            let data = read_c_str(hints)?;
            if data.len() > 2 * 1024 * 1024 {
                return Err(Status::Capacity);
            }
            let devices = serde_json::from_str(data).map_err(|_| Status::Configuration)?;
            network(n)?.validate_discovery(generation, devices)?;
            Ok(())
        })())
    }
}

/// # Safety
/// Supply a valid callback table and count consecutive 16-byte salts.
/// The salts buffer may be null when count is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_key_store_check(
    keys: *const LeyNetKeyStore,
    salts: *const u8,
    count: usize,
) -> Status {
    unsafe {
        status((|| {
            if count >= leynet_host::MAX_NETWORKS {
                return Err(Status::Capacity);
            }
            let profiles = if count == 0 {
                &[]
            } else if salts.is_null() {
                return Err(Status::InvalidArgument);
            } else {
                slice::from_raw_parts(salts.cast::<[u8; 16]>(), count)
            };
            let device = keys
                .as_ref()
                .and_then(|table| table.acquire())
                .ok_or(Status::InvalidArgument)?;
            Ok(leynet_host::check_key_store(&device, profiles)?)
        })())
    }
}

/// # Safety
/// Pass live handles, valid C strings and a writable receipt. The path is
/// application-supplied and must match the existing transfer journal.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_reopen_transfer(
    t: *const LeyNetTransfer,
    n: *const LeyNetNetwork,
    key: *const c_char,
    path: *const c_char,
    attempts: u8,
    reconcile: bool,
    out: *mut LeyNetTransferReceipt,
) -> Status {
    unsafe {
        output(out, || {
            if !(1..=10).contains(&attempts) {
                return Err(Status::InvalidArgument);
            }
            let control = &t.as_ref().ok_or(Status::InvalidArgument)?.0;
            let mut job = run(network(n)?
                .recovery()
                .reopen_transfer(read_c_str(key)?, read_c_str(path)?))?;
            finish_transfer(&mut job, control, attempts, reconcile)
        })
    }
}

/// A coalescing cursor, independent of the network's lifetime. A cancelled
/// cursor stays cancelled, including when cancellation precedes the wait.
pub struct LeyNetRecoveryWatch {
    cursor: tokio::sync::Mutex<leynet_host::RecoveryWatch>,
    cancelled: tokio::sync::watch::Sender<bool>,
}

/// # Safety
/// Live network and writable handle output. Subscribe before the first pass.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_watch(
    n: *const LeyNetNetwork,
    out: *mut *mut LeyNetRecoveryWatch,
) -> Status {
    unsafe {
        output(out, || {
            let cursor = network(n)?.recovery().watch();
            Ok(Box::into_raw(Box::new(LeyNetRecoveryWatch {
                cursor: tokio::sync::Mutex::new(cursor),
                cancelled: tokio::sync::watch::channel(false).0,
            })))
        })
    }
}

/// # Safety
/// Supply a live watch with at most one waiting thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_wait(
    watch: *const LeyNetRecoveryWatch,
    timeout_ms: u32,
) -> Status {
    let Some(watch) = (unsafe { watch.as_ref() }) else {
        return Status::InvalidArgument;
    };
    let Ok(mut cursor) = watch.cursor.try_lock() else {
        return Status::State;
    };
    let mut cancelled = watch.cancelled.subscribe();
    match run(async {
        tokio::select! {
            biased;
            _ = cancelled.wait_for(|stop| *stop) => Err(Error::Cancelled),
            changed = cursor.changed() => Ok(changed),
            _ = tokio::time::sleep(Duration::from_millis(timeout_ms.into())) => Ok(true),
        }
    }) {
        Ok(true) => Status::Ok,
        Ok(false) => Status::Empty,
        Err(e) => e,
    }
}

/// # Safety
/// A live watch or NULL. Safe concurrently with wait.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_cancel(watch: *const LeyNetRecoveryWatch) {
    if let Some(watch) = unsafe { watch.as_ref() } {
        watch.cancelled.send_replace(true);
    }
}

/// # Safety
/// A unique idle watch or NULL. Join the waiter before releasing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_watch_free(watch: *mut LeyNetRecoveryWatch) {
    if !watch.is_null() {
        drop(unsafe { Box::from_raw(watch) });
    }
}

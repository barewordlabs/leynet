//! The blocking C interface drives the same asynchronous application handles.
//! No application mutex is held while waiting for another peer or receiving.
use super::*;
use leynet_host::{
    FileStorage, LeyNet, MemoryStorage, MessageChannel, PairCode, identity::Identity, mesh::Access,
};
use std::future::Future;

pub struct LeyNetNetwork(LeyNet, LeyNetEvents);
pub struct LeyNetMessages(MessageChannel);
type Status = LeyNetStatus;
type Call<T> = Result<T, Status>;

fn run<T>(future: impl Future<Output = leynet_host::Result<T>>) -> Call<T> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(Status::State);
    }
    let rt = leynet_host::meeting::runtime()?;
    rt.block_on(future).map_err(Into::into)
}

fn status(res: Call<()>) -> Status {
    res.err().unwrap_or(Status::Ok)
}

// SAFETY: each exported call requires valid, nonoverlapping inputs and writable
// outputs for its duration. Handles must not be freed concurrently.
unsafe fn output<T>(out: *mut T, make: impl FnOnce() -> Call<T>) -> Status {
    if out.is_null() {
        return Status::InvalidArgument;
    }
    status(make().map(|v| unsafe { out.write(v) }))
}

unsafe fn network<'a>(n: *const LeyNetNetwork) -> Call<&'a LeyNet> {
    unsafe { n.as_ref() }
        .map(|n| &n.0)
        .ok_or(Status::InvalidArgument)
}
unsafe fn channel<'a>(ch: *const LeyNetMessages) -> Call<&'a MessageChannel> {
    unsafe { ch.as_ref() }
        .map(|ch| &ch.0)
        .ok_or(Status::InvalidArgument)
}

/// # Safety
/// Supply 32 readable key bytes, valid UTF-8 C strings and writable output.
/// The directory and meeting strings may be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_create(
    key: *const u8,
    ns: *const c_char,
    directory: *const c_char,
    meeting: *const c_char,
    out: *mut *mut LeyNetNetwork,
) -> Status {
    unsafe { leynet_network_create_configured(key, ns, directory, meeting, ptr::null(), out) }
}

/// # Safety
/// Same conditions as leynet_network_create. Configuration is a UTF-8 host
/// configuration string or NULL. The supplied namespace must agree with it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_create_configured(
    key: *const u8,
    ns: *const c_char,
    directory: *const c_char,
    meeting: *const c_char,
    config_json: *const c_char,
    out: *mut *mut LeyNetNetwork,
) -> Status {
    unsafe { leynet_network_create_profile(key, ns, directory, meeting, config_json, 2, out) }
}

/// # Safety
/// Same contract as leynet_network_create_configured.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_create_profile(
    key: *const u8,
    ns: *const c_char,
    directory: *const c_char,
    meeting: *const c_char,
    config_json: *const c_char,
    profile: u8,
    out: *mut *mut LeyNetNetwork,
) -> Status {
    if key.is_null() {
        return Status::InvalidArgument;
    }
    let mut secret = Zeroizing::new([0; 32]);
    secret.copy_from_slice(unsafe { slice::from_raw_parts(key, 32) });
    let identity = match Identity::from_secret(*secret) {
        Ok(id) => id,
        Err(e) => return e.into(),
    };
    unsafe {
        create(
            LeyNet::builder().identity(identity),
            ns,
            directory,
            meeting,
            config_json,
            profile,
            out,
        )
    }
}

/// # Safety
/// The table and strings must be readable during this call. All callbacks
/// must obey the ownership, concurrency and buffer rules in leynet.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_create_hardware(
    store: *const LeyNetKeyStore,
    ns: *const c_char,
    directory: *const c_char,
    meeting: *const c_char,
    config_json: *const c_char,
    profile: u8,
    out: *mut *mut LeyNetNetwork,
) -> Status {
    let Some(store) = (unsafe { store.as_ref() }) else {
        return Status::InvalidArgument;
    };
    let Some(store) = (unsafe { store.acquire() }) else {
        return Status::InvalidArgument;
    };
    unsafe {
        create(
            LeyNet::builder().key_store(store),
            ns,
            directory,
            meeting,
            config_json,
            profile,
            out,
        )
    }
}

unsafe fn create(
    builder: leynet_host::Builder,
    ns: *const c_char,
    directory: *const c_char,
    meeting: *const c_char,
    config_json: *const c_char,
    profile: u8,
    out: *mut *mut LeyNetNetwork,
) -> Status {
    unsafe {
        output(out, || {
            extensions::construct(
                builder,
                ns,
                directory,
                meeting,
                config_json,
                profile,
                None::<MemoryStorage>,
            )
        })
    }
}

/// # Safety
/// Pass a live network and a writable output. Use leynet_code_free on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_invite(
    n: *const LeyNetNetwork,
    access: u8,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let access = parse_access(access)?;
            let code = run(network(n)?.invite_with_access(access))?;
            into_c_string(code.expose().into())
        })
    }
}

/// # Safety
/// Pass the unchanged invitation pointer exactly once, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_code_free(code: *mut c_char) {
    if !code.is_null() {
        use zeroize::Zeroize;
        unsafe { CString::from_raw(code) }
            .into_bytes_with_nul()
            .zeroize();
    }
}

/// # Safety
/// Pass a live network, a valid invitation string and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_pair(
    n: *const LeyNetNetwork,
    code: *const c_char,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            into_c_string(
                run(network(n)?.pair(decode_code(read_c_str(code)?)?))?
                    .id()
                    .text(),
            )
        })
    }
}

/// # Safety
/// Pass a live network and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_accept(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            into_c_string(run(network(n)?.accept())?.id().text())
        })
    }
}

/// # Safety
/// Pass a live network.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_cancel_invite(n: *const LeyNetNetwork) -> Status {
    status(unsafe { network(n) }.and_then(|n| run(n.cancel_invite())))
}

fn parse_access(access: u8) -> Call<Access> {
    match access {
        0 => Ok(Access::Full),
        1 => Ok(Access::Services),
        2 => Ok(Access::Packets),
        _ => Err(Status::InvalidArgument),
    }
}

/// # Safety
/// Pass a live network, UTF-8 member name and valid peer ID string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_set_member(
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    access: u8,
) -> Status {
    status(unsafe { network(n) }.and_then(|n| unsafe {
        run(n.set_member(
            Id::parse(read_c_str(id)?)?,
            read_c_str(name)?,
            parse_access(access)?,
        ))
    }))
}

/// # Safety
/// Pass a live network and a valid peer ID string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_forget(
    n: *const LeyNetNetwork,
    id: *const c_char,
) -> Status {
    status(
        unsafe { network(n) }.and_then(|n| run(n.forget(Id::parse(unsafe { read_c_str(id) }?)?))),
    )
}

/// # Safety
/// Pass a live network and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_snapshot(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            into_c_string(
                serde_json::to_string(&network(n)?.snapshot()?).map_err(|_| Status::Internal)?,
            )
        })
    }
}

/// # Safety
/// Supply a live network and len readable packet bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_inject(
    n: *const LeyNetNetwork,
    layer: u8,
    data: *const u8,
    len: usize,
) -> Status {
    if data.is_null() || len == 0 || len > 1518 {
        return Status::InvalidArgument;
    }
    status(unsafe { network(n) }.and_then(|n| {
        n.inject(parse_layer(layer)?, unsafe {
            slice::from_raw_parts(data, len)
        })
        .map_err(Into::into)
    }))
}

/// # Safety
/// Supply a live network and distinct writable outputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_read(
    n: *const LeyNetNetwork,
    layer: *mut u8,
    data: *mut *mut u8,
    len: *mut usize,
) -> Status {
    if layer.is_null() || data.is_null() || len.is_null() {
        return Status::InvalidArgument;
    }
    status(unsafe { network(n) }.and_then(|n| {
        let (kind, bytes) = n.read()?.ok_or(Status::Empty)?;
        unsafe {
            layer.write(encode_layer(kind));
            len.write(bytes.len());
            data.write(Box::into_raw(bytes.into_boxed_slice()).cast());
        }
        Ok(())
    }))
}

/// # Safety
/// Pass a live network, UTF-8 peer ID and channel name and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_open(
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    service: bool,
    out: *mut *mut LeyNetMessages,
) -> Status {
    unsafe {
        output(out, || {
            let peer = network(n)?.peer(Id::parse(read_c_str(id)?)?)?;
            let name = read_c_str(name)?;
            let spec = if service {
                peer.service(name)
            } else {
                peer.channel(name)
            };
            Ok(Box::into_raw(Box::new(LeyNetMessages(run(spec
                .reliable()
                .ordered()
                .open())?))))
        })
    }
}

/// # Safety
/// Pass a live channel and len readable bytes. NULL is allowed for an empty message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_send(
    ch: *const LeyNetMessages,
    stream: u32,
    data: *const u8,
    len: usize,
) -> Status {
    if len > leynet_host::MAX_MESSAGE || (data.is_null() && len != 0) {
        return Status::InvalidArgument;
    }
    let bytes = if len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    status(unsafe { channel(ch) }.and_then(|ch| run(ch.send_on(stream, bytes))))
}

/// # Safety
/// Pass a live channel and distinct writable outputs. Free the returned bytes once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_receive(
    ch: *const LeyNetMessages,
    timeout_ms: u32,
    stream: *mut u32,
    data: *mut *mut u8,
    len: *mut usize,
) -> Status {
    if stream.is_null() || data.is_null() || len.is_null() {
        return Status::InvalidArgument;
    }
    status(unsafe { channel(ch) }.and_then(|ch| {
        let m = run(async {
            Ok(tokio::time::timeout(
                Duration::from_millis(timeout_ms.into()),
                ch.receive_message(),
            )
            .await
            .ok())
        })?
        .ok_or(Status::Timeout)??;
        unsafe {
            stream.write(m.stream_id);
            len.write(m.payload.len());
            data.write(if m.payload.is_empty() {
                ptr::null_mut()
            } else {
                Box::into_raw(m.payload.into_boxed_slice()).cast()
            });
        }
        Ok(())
    }))
}

/// # Safety
/// Pass a live channel and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_stats(
    ch: *const LeyNetMessages,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            into_c_string(
                serde_json::to_string(&channel(ch)?.stats()?).map_err(|_| Status::Internal)?,
            )
        })
    }
}

/// # Safety
/// Pass a live handle exactly once, with no outstanding calls, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_free(ch: *mut LeyNetMessages) {
    if !ch.is_null() {
        let ch = unsafe { Box::from_raw(ch) };
        let _ = run(async move {
            ch.0.close().await;
            Ok(())
        });
    }
}

/// # Safety
/// Pass a live network exactly once, with no outstanding calls, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_free(n: *mut LeyNetNetwork) {
    if !n.is_null() {
        let n = unsafe { Box::from_raw(n) };
        let _ = run(n.0.shutdown());
    }
}

/// # Safety
/// Pass a live network, peer and name strings and a writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_stream_open(
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    stream: u32,
    out: *mut *mut LeyNetMessages,
) -> Status {
    unsafe {
        output(out, || {
            let peer = network(n)?.peer(Id::parse(read_c_str(id)?)?)?;
            let ch = run(peer.open_stream(read_c_str(name)?, stream))?;
            Ok(Box::into_raw(Box::new(LeyNetMessages(ch))))
        })
    }
}

#[repr(C)]
pub struct LeyNetTransferReceipt {
    pub bytes: u64,
    pub resumed_from: u64,
    pub sha256: [u8; 32],
}
impl From<leynet_host::TransferReceipt> for LeyNetTransferReceipt {
    fn from(r: leynet_host::TransferReceipt) -> Self {
        Self {
            bytes: r.bytes,
            resumed_from: r.resumed_from,
            sha256: r.sha256,
        }
    }
}

/// # Safety
/// Pass a live network, NUL-terminated UTF-8 strings and a writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_send_file(
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    path: *const c_char,
    out: *mut LeyNetTransferReceipt,
) -> Status {
    unsafe {
        output(out, || {
            let peer = network(n)?.peer(Id::parse(read_c_str(id)?)?)?;
            Ok(run(peer.send_file(read_c_str(name)?, read_c_str(path)?))?.into())
        })
    }
}

/// # Safety
/// Pass a live network, NUL-terminated UTF-8 strings and a writable output.
/// The embedding application must control the destination directory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_receive_file(
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    path: *const c_char,
    limit: u64,
    out: *mut LeyNetTransferReceipt,
) -> Status {
    unsafe {
        output(out, || {
            let peer = network(n)?.peer(Id::parse(read_c_str(id)?)?)?;
            Ok(run(peer.receive_file(read_c_str(name)?, read_c_str(path)?, limit))?.into())
        })
    }
}

/// # Safety
/// Supply a live network and writable output. Read events in order from one consumer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_event(
    n: *const LeyNetNetwork,
    timeout_ms: u32,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let events = &n.as_ref().ok_or(Status::InvalidArgument)?.1;
            events.next(timeout_ms)
        })
    }
}
/// # Safety
/// Pass a valid network for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_lifecycle(
    n: *const LeyNetNetwork,
    operation: u8,
) -> Status {
    status(unsafe { network(n) }.and_then(|n| match operation {
        0 => run(n.suspend()),
        1 => run(n.resume()),
        2 => run(n.rebind()),
        _ => Err(Status::InvalidArgument),
    }))
}
/// # Safety
/// Input is a NUL-terminated invitation or deep link. Free the output with leynet_code_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_code_format(
    code: *const c_char,
    format: u8,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let code = decode_code(read_c_str(code)?)?;
            let text = match format {
                0 => code.expose().to_string(),
                1 => code.deep_link().to_string(),
                2 => code.qr_svg()?.to_string(),
                _ => return Err(Status::InvalidArgument),
            };
            into_c_string(text)
        })
    }
}
fn decode_code(value: &str) -> Call<PairCode> {
    if value.starts_with("leynet://") {
        Ok(PairCode::from_link(value)?)
    } else {
        Ok(PairCode::parse(value.into())?)
    }
}
/// # Safety
/// Pass a live network, UTF-8 peer ID and name and a writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_connect(
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    mode: u8,
    priority: u8,
    ttl_ms: u32,
    passive: bool,
    timeout_ms: u32,
    out: *mut *mut LeyNetMessages,
) -> Status {
    use leynet_host::Priority;
    unsafe {
        output(out, || {
            let peer = network(n)?.peer(Id::parse(read_c_str(id)?)?)?;
            let name = read_c_str(name)?;
            let priority = match priority {
                0 => Priority::Background,
                1 => Priority::Normal,
                2 => Priority::Interactive,
                _ => return Err(Status::InvalidArgument),
            };
            if mode > 3 || mode == 0 && ttl_ms != 0 {
                return Err(Status::InvalidArgument);
            }
            let spec = peer.channel(name).priority(priority);
            let ch = run(async {
                Ok(
                    tokio::time::timeout(Duration::from_millis(timeout_ms.into()), async {
                        if mode == 0 {
                            return if passive {
                                spec.accept().await
                            } else {
                                spec.open().await
                            };
                        }
                        let mut spec = spec.unreliable();
                        if mode == 2 {
                            spec = spec.sequenced()
                        }
                        if mode == 3 {
                            spec = spec.latest_only()
                        }
                        if ttl_ms != 0 {
                            spec = spec.expires_after(Duration::from_millis(ttl_ms.into()))
                        }
                        if passive {
                            spec.accept().await
                        } else {
                            spec.open().await
                        }
                    })
                    .await
                    .ok(),
                )
            })?
            .ok_or(Status::Timeout)??;
            Ok(Box::into_raw(Box::new(LeyNetMessages(ch))))
        })
    }
}
/// # Safety
/// Pass a live channel and len readable bytes, or NULL for zero length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_send_with_timeout(
    ch: *const LeyNetMessages,
    data: *const u8,
    len: usize,
    timeout_ms: u32,
) -> Status {
    if len > leynet_host::MAX_MESSAGE || data.is_null() && len != 0 {
        return Status::InvalidArgument;
    }
    let data = if len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    status(unsafe { channel(ch) }.and_then(|ch| {
        run(async {
            ch.send_with_deadline(
                data,
                tokio::time::Instant::now() + Duration::from_millis(timeout_ms.into()),
            )
            .await
        })
    }))
}
pub struct LeyNetTransfer(leynet_host::TransferControl);
#[unsafe(no_mangle)]
pub extern "C" fn leynet_transfer_create() -> *mut LeyNetTransfer {
    Box::into_raw(Box::new(LeyNetTransfer(Default::default())))
}
/// # Safety
/// Pass a live transfer handle. May run concurrently with leynet_transfer_file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_transfer_command(t: *const LeyNetTransfer, op: u8) -> Status {
    let Some(t) = (unsafe { t.as_ref() }) else {
        return Status::InvalidArgument;
    };
    match op {
        0 => t.0.pause(),
        1 => t.0.resume(),
        2 => t.0.cancel(),
        _ => return Status::InvalidArgument,
    }
    Status::Ok
}
/// # Safety
/// Pass a live transfer and writable string output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_transfer_progress(
    t: *const LeyNetTransfer,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let p = *t
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .progress()
                .borrow();
            into_c_string(serde_json::to_string(&p).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Pass a fresh transfer, live network, NUL-terminated UTF-8 inputs, and writable receipt.
/// The application must control the destination directory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_transfer_file(
    t: *const LeyNetTransfer,
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    path: *const c_char,
    receive: bool,
    limit: u64,
    out: *mut LeyNetTransferReceipt,
) -> Status {
    unsafe {
        output(out, || {
            let control = &t.as_ref().ok_or(Status::InvalidArgument)?.0;
            let peer = network(n)?.peer(Id::parse(read_c_str(id)?)?)?;
            let (name, path) = (read_c_str(name)?, read_c_str(path)?);
            Ok(if receive {
                run(peer.receive_file_with(name, path, limit, control))?
            } else {
                run(peer.send_file_with(name, path, control))?
            }
            .into())
        })
    }
}
/// # Safety
/// Free once, after all calls using the transfer have returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_transfer_free(t: *mut LeyNetTransfer) {
    if !t.is_null() {
        drop(unsafe { Box::from_raw(t) })
    }
}

mod services;
pub use services::*;

/// # Safety
/// Pass a live network and UTF-8 strings for the display name and socket address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_announce(
    n: *const LeyNetNetwork,
    name: *const c_char,
    address: *const c_char,
) -> Status {
    status(unsafe { network(n) }.and_then(|n| unsafe {
        run(n.announce(
            read_c_str(name)?,
            read_c_str(address)?
                .parse()
                .map_err(|_| Status::Configuration)?,
        ))
    }))
}
/// # Safety
/// Pass a live network, UTF-8 bind address and writable string output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_discover(
    n: *const LeyNetNetwork,
    address: *const c_char,
    timeout_ms: u32,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let n = network(n)?;
            let provider = n.nearby(
                read_c_str(address)?
                    .parse()
                    .map_err(|_| Status::Configuration)?,
            )?;
            let devices = run(n.discover(provider, Duration::from_millis(timeout_ms.into())))?;
            into_c_string(serde_json::to_string(&devices).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Pass a live network, invitation, verified device JSON, and writable peer ID output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_pair_verified(
    n: *const LeyNetNetwork,
    code: *const c_char,
    device: *const c_char,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let json = read_c_str(device)?;
            if json.len() > 2048 {
                return Err(Status::InvalidArgument);
            }
            let hint = serde_json::from_str(json).map_err(|_| Status::Configuration)?;
            into_c_string(
                run(network(n)?.pair_verified(decode_code(read_c_str(code)?)?, &hint))?
                    .id()
                    .text(),
            )
        })
    }
}

pub struct LeyNetApproval(Mutex<Option<leynet_host::PendingApproval>>);

/// # Safety
/// Supply a live network and distinct writable outputs for the public contact
/// card, access mode and approval. Free both owned results after use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_review(
    n: *const LeyNetNetwork,
    card: *mut *mut c_char,
    access: *mut u8,
    out: *mut *mut LeyNetApproval,
) -> Status {
    if card.is_null() || access.is_null() {
        return Status::InvalidArgument;
    }
    unsafe {
        output(out, || {
            let pending = run(network(n)?.review())?;
            let req = pending.enrollment();
            card.write(into_c_string(leynet_host::identity::format_contact_card(
                &req.public_key,
            ))?);
            access.write(match req.access {
                Access::Full => 0,
                Access::Services => 1,
                Access::Packets => 2,
            });
            Ok(Box::into_raw(Box::new(LeyNetApproval(Mutex::new(Some(
                pending,
            ))))))
        })
    }
}
/// # Safety
/// Pass one live approval and writable peer ID output. Consumes the decision.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_approval_confirm(
    a: *const LeyNetApproval,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let pending = a
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .lock()
                .map_err(|_| Status::State)?
                .take()
                .ok_or(Status::State)?;
            into_c_string(run(pending.approve())?.id().text())
        })
    }
}
/// # Safety
/// Free once after the last call. An undecided invitation is declined.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_approval_free(a: *mut LeyNetApproval) {
    if !a.is_null() {
        drop(unsafe { Box::from_raw(a) })
    }
}
/// # Safety
/// Pass a live network and writable string output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_pending(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let ids: Vec<_> = network(n)?
                .pending_enrollments()?
                .iter()
                .map(|id| id.text())
                .collect();
            into_c_string(serde_json::to_string(&ids).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Pass a live network and a NUL-terminated peer ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_reconcile(
    n: *const LeyNetNetwork,
    id: *const c_char,
    timeout_ms: u32,
) -> Status {
    status(unsafe { network(n) }.and_then(|net| unsafe {
        run(net.reconcile(
            Id::parse(read_c_str(id)?)?,
            Duration::from_millis(timeout_ms.into()),
        ))
        .map(|_| ())
    }))
}
fn finish_transfer(
    job: &mut leynet_host::TransferJob,
    control: &leynet_host::TransferControl,
    attempts: u8,
    reconcile: bool,
) -> Call<LeyNetTransferReceipt> {
    Ok(if reconcile {
        run(job.reconcile(control, attempts))?
    } else {
        run(job.run(control, attempts))?
    }
    .into())
}

/// # Safety
/// Same as leynet_transfer_file. Supply a private job directory as a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_transfer_job(
    t: *const LeyNetTransfer,
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    path: *const c_char,
    receive: bool,
    limit: u64,
    directory: *const c_char,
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
            let peer = network(n)?.peer(Id::parse(read_c_str(id)?)?)?;
            let mut job = run(leynet_host::TransferJob::open(
                peer,
                read_c_str(name)?,
                read_c_str(path)?,
                receive.then_some(limit),
                read_c_str(directory)?,
            ))?;
            finish_transfer(&mut job, control, attempts, reconcile)
        })
    }
}

/// # Safety
/// Same as leynet_transfer_file. Supply a profile job key as a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_recovery_transfer(
    t: *const LeyNetTransfer,
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    path: *const c_char,
    receive: bool,
    limit: u64,
    key: *const c_char,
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
            let mut job = run(network(n)?.recovery().transfer(
                read_c_str(key)?,
                Id::parse(read_c_str(id)?)?,
                read_c_str(name)?,
                read_c_str(path)?,
                receive.then_some(limit),
            ))?;
            finish_transfer(&mut job, control, attempts, reconcile)
        })
    }
}

/// # Safety
/// Pass a live network and a valid peer ID string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_revoke(
    n: *const LeyNetNetwork,
    id: *const c_char,
) -> Status {
    status(
        unsafe { network(n) }.and_then(|n| run(n.revoke(Id::parse(unsafe { read_c_str(id) }?)?))),
    )
}

/// # Safety
/// Pass a live network and a valid peer ID string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_allow_reenrollment(
    n: *const LeyNetNetwork,
    id: *const c_char,
) -> Status {
    status(
        unsafe { network(n) }
            .and_then(|n| run(n.allow_reenrollment(Id::parse(unsafe { read_c_str(id) }?)?))),
    )
}

/// # Safety
/// Pass a live network and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_diagnostics(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            into_c_string(
                serde_json::to_string(&network(n)?.diagnostics()?).map_err(|_| Status::Internal)?,
            )
        })
    }
}

/// # Safety
/// Pass a live network and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_revoked(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            into_c_string(
                serde_json::to_string(
                    &network(n)?
                        .revoked()?
                        .iter()
                        .map(|id| id.text())
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| Status::Internal)?,
            )
        })
    }
}

/// # Safety
/// Supply the previous peer ID as a NUL-terminated string.
/// Pass one live approval and writable peer ID output. Consumes the decision.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_approval_replace(
    a: *const LeyNetApproval,
    previous: *const c_char,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let old = Id::parse(read_c_str(previous)?)?;
            let pending = a
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .lock()
                .map_err(|_| Status::State)?
                .take()
                .ok_or(Status::State)?;
            into_c_string(run(pending.replace(old))?.id().text())
        })
    }
}

pub struct LeyNetGroup(leynet_host::GroupChannel);
/// # Safety
/// Live network, comma-separated peer IDs, UTF-8 topic and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_group_open(
    n: *const LeyNetNetwork,
    ids: *const c_char,
    name: *const c_char,
    out: *mut *mut LeyNetGroup,
) -> Status {
    unsafe {
        output(out, || {
            let net = network(n)?;
            let list = read_c_str(ids)?;
            if list.len() > 17 * net.resource_budget().channels {
                return Err(Status::Capacity);
            }
            let ids = list
                .split(',')
                .map(Id::parse)
                .collect::<leynet_host::Result<Vec<_>>>()?;
            let group = run(net.open_group(read_c_str(name)?, ids))?;
            Ok(Box::into_raw(Box::new(LeyNetGroup(group))))
        })
    }
}
/// # Safety
/// Live group, len readable bytes and writable receipt output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_group_send(
    g: *const LeyNetGroup,
    data: *const u8,
    len: usize,
    out: *mut *mut c_char,
) -> Status {
    if len > leynet_host::MAX_MESSAGE || (len > 0 && data.is_null()) {
        return Status::InvalidArgument;
    }
    unsafe {
        output(out, || {
            let group = g.as_ref().ok_or(Status::InvalidArgument)?;
            let bytes = if len == 0 {
                &[][..]
            } else {
                slice::from_raw_parts(data, len)
            };
            let receipt = run(group.0.send(bytes))?;
            into_c_string(serde_json::to_string(&receipt).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Free once after all group calls finish.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_group_free(g: *mut LeyNetGroup) {
    if !g.is_null() {
        drop(unsafe { Box::from_raw(g) });
    }
}

/// # Safety
/// Supply a network, comma-separated IDs, topic, readable payload and private directory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_publication_stage(
    n: *const LeyNetNetwork,
    ids: *const c_char,
    name: *const c_char,
    data: *const u8,
    len: usize,
    directory: *const c_char,
) -> Status {
    if len > leynet_host::MAX_MESSAGE || (len > 0 && data.is_null()) {
        return Status::InvalidArgument;
    }
    status(unsafe { network(n) }.and_then(|net| unsafe {
        let ids = managed::members(read_c_str(ids)?, leynet_host::GroupJob::MAX_RECIPIENTS)?;
        let bytes = if len == 0 {
            &[][..]
        } else {
            slice::from_raw_parts(data, len)
        };
        let store = FileStorage::open_publication(read_c_str(directory)?)?;
        run(leynet_host::GroupJob::stage(
            net,
            read_c_str(name)?,
            ids,
            bytes,
            store,
        ))
        .map(drop)
    }))
}
/// # Safety
/// Supply a live group or NULL for inspection only, directory and writable JSON output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_publication_deliver(
    g: *const LeyNetGroup,
    directory: *const c_char,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let store = FileStorage::open_publication(read_c_str(directory)?)?;
            let mut job = run(leynet_host::GroupJob::restore(store))?;
            if let Some(group) = g.as_ref() {
                job = run(job.deliver(&group.0))?;
            }
            into_c_string(serde_json::to_string(&job.receipt()).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Supply valid directory, peer ID and a confirmed outcome (0 or 1).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_publication_reconcile(
    directory: *const c_char,
    id: *const c_char,
    received: u8,
) -> Status {
    if received > 1 {
        return Status::InvalidArgument;
    }
    status(unsafe { read_c_str(directory) }.and_then(|dir| {
        let job = run(leynet_host::GroupJob::restore(
            FileStorage::open_publication(dir)?,
        ))?;
        run(job.reconcile(Id::parse(unsafe { read_c_str(id) }?)?, received == 1)).map(drop)
    }))
}

/// # Safety
/// Supply a live network and 1 to defer new sessions or 0 to connect eagerly.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_set_on_demand(
    n: *const LeyNetNetwork,
    enabled: u8,
) -> Status {
    if enabled > 1 {
        return Status::InvalidArgument;
    }
    status(
        unsafe { network(n) }.and_then(|net| net.set_on_demand(enabled == 1).map_err(Into::into)),
    )
}

mod extensions;
pub use extensions::*;
mod integration;
pub use integration::*;
mod managed;
pub use managed::*;

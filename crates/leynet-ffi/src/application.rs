//! The blocking C interface drives the same asynchronous application handles.
//! No application mutex is held while waiting for another peer or receiving.
use super::*;
use leynet_host::{
    FileStorage, LeyNet, MemoryStorage, MessageChannel, PairCode, identity::Identity, mesh::Access,
};
use std::future::Future;

pub struct LeyNetNetwork(LeyNet, std::sync::atomic::AtomicBool);
impl LeyNetNetwork {
    pub(crate) fn new(net: LeyNet) -> Self {
        Self(net, std::sync::atomic::AtomicBool::new(false))
    }
}
type Pending = std::pin::Pin<Box<dyn Future<Output = leynet_host::Result<()>> + Send>>;
/// Sends that [`leynet_messages_queue`] has not seen confirmed yet.
const PENDING: usize = 256;
pub struct LeyNetMessages {
    channel: MessageChannel,
    pending: tokio::sync::Mutex<std::collections::VecDeque<Pending>>,
    cancel: Cancel,
}
impl LeyNetMessages {
    fn new(channel: MessageChannel) -> *mut Self {
        Box::into_raw(Box::new(Self {
            channel,
            pending: Default::default(),
            cancel: Cancel::new(),
        }))
    }
}
/// Ends the calls that wait on a handle, and those that begin later.
struct Cancel(tokio::sync::watch::Sender<bool>);
impl Cancel {
    fn new() -> Self {
        Self(tokio::sync::watch::channel(false).0)
    }
    fn set(&self) {
        self.0.send_replace(true);
    }
    /// Waits for `call`, or until this is set. A dropped send withdraws its
    /// message, unless that has begun to leave.
    fn wait<T>(&self, call: impl Future<Output = leynet_host::Result<T>>) -> Call<T> {
        let mut cancelled = self.0.subscribe();
        run(async {
            tokio::select! {
                biased;
                _ = cancelled.wait_for(|stop| *stop) => Err(Error::Cancelled),
                result = call => result,
            }
        })
    }
}
type Status = LeyNetStatus;
type Call<T> = Result<T, Status>;

fn run<T>(future: impl Future<Output = leynet_host::Result<T>>) -> Call<T> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(fail(
            Status::State,
            "Cannot call blocking LeyNet FFI functions from a Tokio runtime thread.",
        ));
    }
    let rt = leynet_host::meeting::runtime()?;
    leynet_host::block_on(rt, future)?.map_err(Into::into)
}

fn run_status(make: impl FnOnce() -> Call<()>) -> Status {
    clear_last_error();
    finish(make().err().unwrap_or(Status::Ok))
}

// SAFETY: each exported call requires valid, nonoverlapping inputs and writable
// outputs for its duration. Handles must not be freed concurrently.
unsafe fn output<T>(out: *mut T, make: impl FnOnce() -> Call<T>) -> Status {
    clear_last_error();
    if out.is_null() {
        return fail(Status::InvalidArgument, "Output pointer is null.");
    }
    finish(
        make()
            .map(|v| unsafe { out.write(v) })
            .err()
            .unwrap_or(Status::Ok),
    )
}

/// Every options structure starts with its size. Refuse any other size, so a
/// field this library does not know is never ignored.
unsafe fn options<'a, T>(value: *const T) -> Call<&'a T> {
    if value.is_null() {
        return Err(fail(Status::InvalidArgument, "Options pointer is null."));
    }
    if unsafe { value.cast::<usize>().read() } != size_of::<T>() {
        return Err(fail(
            Status::InvalidArgument,
            "Options struct size does not match this LeyNet library.",
        ));
    }
    unsafe { value.as_ref() }
        .ok_or_else(|| fail(Status::InvalidArgument, "Options pointer is null."))
}
fn flag(value: u8) -> Call<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Status::InvalidArgument),
    }
}
/// Zero waits without a limit.
fn deadline(ms: u32) -> Option<tokio::time::Instant> {
    (ms != 0).then(|| tokio::time::Instant::now() + Duration::from_millis(ms.into()))
}
unsafe fn payload<'a>(data: *const u8, len: usize) -> Call<&'a [u8]> {
    if len > leynet_host::MAX_MESSAGE || (data.is_null() && len != 0) {
        return Err(Status::InvalidArgument);
    }
    Ok(if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    })
}

unsafe fn network<'a>(n: *const LeyNetNetwork) -> Call<&'a LeyNet> {
    unsafe { n.as_ref() }
        .map(|n| &n.0)
        .ok_or(Status::InvalidArgument)
}
unsafe fn messages<'a>(ch: *const LeyNetMessages) -> Call<&'a LeyNetMessages> {
    unsafe { ch.as_ref() }.ok_or(Status::InvalidArgument)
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
    run_status(|| unsafe { network(n) }.and_then(|n| run(n.cancel_invite())))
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
    run_status(|| {
        unsafe { network(n) }.and_then(|n| unsafe {
            run(n.set_member(
                Id::parse(read_c_str(id)?)?,
                read_c_str(name)?,
                parse_access(access)?,
            ))
        })
    })
}

/// # Safety
/// Pass a live network and a valid peer ID string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_forget(
    n: *const LeyNetNetwork,
    id: *const c_char,
) -> Status {
    run_status(|| {
        unsafe { network(n) }.and_then(|n| run(n.forget(Id::parse(unsafe { read_c_str(id) }?)?)))
    })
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
    run_status(|| {
        if data.is_null() || len == 0 || len > 1518 {
            return Err(Status::InvalidArgument);
        }
        let n = unsafe { network(n) }?;
        n.inject(parse_layer(layer)?, unsafe {
            slice::from_raw_parts(data, len)
        })
        .map_err(Into::into)
    })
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
    run_status(|| {
        if layer.is_null() || data.is_null() || len.is_null() {
            return Err(Status::InvalidArgument);
        }
        let n = unsafe { network(n) }?;
        let (kind, bytes) = n.read()?.ok_or(Status::Empty)?;
        unsafe {
            layer.write(encode_layer(kind));
            len.write(bytes.len());
            data.write(if bytes.is_empty() {
                ptr::null_mut()
            } else {
                Box::into_raw(bytes.into_boxed_slice()).cast()
            });
        }
        Ok(())
    })
}

#[repr(C)]
pub struct LeyNetChannelOptions {
    pub size: usize,
    pub peer: *const c_char,
    pub name: *const c_char,
    pub stream: u32,
    pub ttl_ms: u32,
    pub timeout_ms: u32,
    pub mode: u8,
    pub priority: u8,
    pub service: u8,
    pub passive: u8,
}

/// # Safety
/// Pass a live network, options that follow leynet.h and a writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_open(
    n: *const LeyNetNetwork,
    options_in: *const LeyNetChannelOptions,
    out: *mut *mut LeyNetMessages,
) -> Status {
    use leynet_host::Priority;
    unsafe {
        output(out, || {
            let o = options(options_in)?;
            let peer = network(n)?.peer(Id::parse(read_c_str(o.peer)?)?)?;
            let name = read_c_str(o.name)?;
            let priority = match o.priority {
                0 => Priority::Normal,
                1 => Priority::Background,
                2 => Priority::Interactive,
                _ => return Err(Status::InvalidArgument),
            };
            let (service, passive) = (flag(o.service)?, flag(o.passive)?);
            let ordered = o.mode == 0;
            // An independent stream has one fixed delivery and is symmetric.
            let plain = !service && !passive && ordered && o.priority == 0;
            if o.mode > 3
                || (ordered && o.ttl_ms != 0)
                || (!ordered && service)
                || (o.stream != 0 && !plain)
            {
                return Err(Status::InvalidArgument);
            }
            let open = async {
                if o.stream != 0 {
                    return peer.open_stream(name, o.stream).await;
                }
                let spec = if service {
                    peer.service(name)
                } else {
                    peer.channel(name)
                }
                .priority(priority);
                if ordered {
                    return if passive {
                        spec.accept().await
                    } else {
                        spec.open().await
                    };
                }
                let mut spec = spec.unreliable();
                match o.mode {
                    2 => spec = spec.sequenced(),
                    3 => spec = spec.latest_only(),
                    _ => {}
                }
                if o.ttl_ms != 0 {
                    spec = spec.expires_after(Duration::from_millis(o.ttl_ms.into()));
                }
                if passive {
                    spec.accept().await
                } else {
                    spec.open().await
                }
            };
            let channel = run(async {
                Ok(match deadline(o.timeout_ms) {
                    Some(end) => tokio::time::timeout_at(end, open).await.ok(),
                    None => Some(open.await),
                })
            })?
            .ok_or(Status::Timeout)??;
            Ok(LeyNetMessages::new(channel))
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
    timeout_ms: u32,
) -> Status {
    run_status(|| {
        let ch = unsafe { messages(ch) }?;
        let data = unsafe { payload(data, len) }?;
        ch.cancel.wait(async {
            match deadline(timeout_ms) {
                Some(end) => ch.channel.send_on_with_deadline(stream, data, end).await,
                None => ch.channel.send_on(stream, data).await,
            }
        })
    })
}

/// # Safety
/// Pass a live channel and len readable bytes. NULL is allowed for an empty message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_queue(
    ch: *const LeyNetMessages,
    stream: u32,
    data: *const u8,
    len: usize,
) -> Status {
    run_status(|| {
        let ch = unsafe { messages(ch) }?;
        let data = unsafe { payload(data, len) }?;
        ch.cancel.wait(async {
            let mut pending = ch.pending.lock().await;
            // Receipts complete in order, so the oldest is the first to fail.
            while pending.len() >= PENDING
                && let Some(oldest) = pending.pop_front()
            {
                oldest.await?;
            }
            let receipt = ch.channel.queue_on(stream, data).await?;
            pending.push_back(Box::pin(receipt.delivered()));
            Ok(())
        })
    })
}

/// # Safety
/// Pass a live channel.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_flush(
    ch: *const LeyNetMessages,
    timeout_ms: u32,
) -> Status {
    run_status(|| {
        let ch = unsafe { messages(ch) }?;
        let complete = ch.cancel.wait(async {
            let end = deadline(timeout_ms);
            let mut pending = ch.pending.lock().await;
            let mut first = Ok(());
            while let Some(oldest) = pending.front_mut() {
                let result = match end {
                    // A receipt that is still waiting stays for the next flush.
                    Some(end) => match tokio::time::timeout_at(end, oldest).await {
                        Ok(result) => result,
                        Err(_) => return Ok(false),
                    },
                    None => oldest.await,
                };
                pending.pop_front();
                first = first.and(result);
            }
            first.map(|()| true)
        })?;
        complete.then_some(()).ok_or(Status::Timeout)
    })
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
    run_status(|| {
        if stream.is_null() || data.is_null() || len.is_null() {
            return Err(Status::InvalidArgument);
        }
        let ch = unsafe { messages(ch) }?;
        let m = ch
            .cancel
            .wait(async {
                Ok(tokio::time::timeout(
                    Duration::from_millis(timeout_ms.into()),
                    ch.channel.receive_message(),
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
    })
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
                serde_json::to_string(&messages(ch)?.channel.stats()?)
                    .map_err(|_| Status::Internal)?,
            )
        })
    }
}

/// # Safety
/// Pass a live channel. May run concurrently with calls that use it. Do not free
/// it until they return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_cancel(ch: *const LeyNetMessages) -> Status {
    run_status(|| {
        unsafe { messages(ch) }?.cancel.set();
        Ok(())
    })
}

/// # Safety
/// Pass a live handle exactly once, with no outstanding calls, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_messages_free(ch: *mut LeyNetMessages) {
    if !ch.is_null() {
        let ch = unsafe { Box::from_raw(ch) };
        let _ = run(async move {
            ch.channel.close().await;
            Ok(())
        });
    }
}

/// # Safety
/// Pass a live network with no concurrent calls that depend on active sockets.
/// Idempotent; safe to call before `leynet_network_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_shutdown(n: *const LeyNetNetwork) -> Status {
    clear_last_error();
    let Some(net) = (unsafe { n.as_ref() }) else {
        return fail(Status::InvalidArgument, "Network handle is null.");
    };
    if net.1.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return Status::Ok;
    }
    match run(net.0.shutdown()) {
        Ok(()) | Err(Status::State) => {
            clear_last_error();
            Status::Ok
        }
        Err(other) => finish(other),
    }
}

/// # Safety
/// Pass a live network exactly once, with no outstanding calls, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_free(n: *mut LeyNetNetwork) {
    if !n.is_null() {
        let n = unsafe { Box::from_raw(n) };
        if !n.1.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let _ = run(n.0.shutdown());
        }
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
/// Pass a valid network for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_lifecycle(
    n: *const LeyNetNetwork,
    operation: u8,
) -> Status {
    run_status(|| {
        unsafe { network(n) }.and_then(|n| match operation {
            0 => run(n.suspend()),
            1 => run(n.resume()),
            2 => run(n.rebind()),
            _ => Err(Status::InvalidArgument),
        })
    })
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
                3 => code.qr_unicode()?.to_string(),
                _ => return Err(Status::InvalidArgument),
            };
            into_c_string(text)
        })
    }
}
/// # Safety
/// Pass a live network and writable output. Returns `LEYNET_EMPTY` (and NULL)
/// when this device owns the network or has not joined one. Free with `leynet_string_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_owner(
    n: *const LeyNetNetwork,
    out: *mut *mut c_char,
) -> Status {
    clear_last_error();
    let Some(slot) = (unsafe { out.as_mut() }) else {
        return fail(Status::InvalidArgument, "Output pointer is null.");
    };
    *slot = ptr::null_mut();
    let net = match unsafe { network(n) } {
        Ok(net) => net,
        Err(code) => return finish(code),
    };
    match net.owner() {
        Ok(Some(peer)) => match into_c_string(peer.id().text()) {
            Ok(ptr) => {
                *slot = ptr;
                Status::Ok
            }
            Err(code) => finish(code),
        },
        Ok(None) => Status::Empty,
        Err(err) => finish(Status::from(err)),
    }
}
fn decode_code(value: &str) -> Call<PairCode> {
    if value.starts_with("leynet://") {
        Ok(PairCode::from_link(value)?)
    } else {
        Ok(PairCode::parse(value.into())?)
    }
}
pub struct LeyNetTransfer(leynet_host::TransferControl);
#[unsafe(no_mangle)]
pub extern "C" fn leynet_transfer_create() -> *mut LeyNetTransfer {
    Box::into_raw(Box::new(LeyNetTransfer(Default::default())))
}
/// # Safety
/// Pass a live transfer handle. May run concurrently with leynet_transfer_run.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_transfer_command(t: *const LeyNetTransfer, op: u8) -> Status {
    run_status(|| {
        let t = unsafe { t.as_ref() }.ok_or(Status::InvalidArgument)?;
        match op {
            0 => t.0.pause(),
            1 => t.0.resume(),
            2 => t.0.cancel(),
            _ => return Err(Status::InvalidArgument),
        }
        Ok(())
    })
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
#[repr(C)]
pub struct LeyNetTransferOptions {
    pub size: usize,
    pub peer: *const c_char,
    pub name: *const c_char,
    pub path: *const c_char,
    pub key: *const c_char,
    pub limit: u64,
    pub receive: u8,
    pub attempts: u8,
    pub reconcile: u8,
}

/// # Safety
/// Pass a fresh transfer or NULL, a live network, options that follow leynet.h
/// and a writable receipt. The application must control the destination.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_transfer_run(
    t: *const LeyNetTransfer,
    n: *const LeyNetNetwork,
    options_in: *const LeyNetTransferOptions,
    out: *mut LeyNetTransferReceipt,
) -> Status {
    unsafe {
        output(out, || {
            let o = options(options_in)?;
            let net = network(n)?;
            let path = read_c_str(o.path)?;
            let (receive, reconcile) = (flag(o.receive)?, flag(o.reconcile)?);
            if !receive && o.limit != 0 {
                return Err(Status::InvalidArgument);
            }
            let unattended = leynet_host::TransferControl::default();
            let control = t.as_ref().map_or(&unattended, |t| &t.0);
            if o.key.is_null() {
                if o.attempts > 1 || reconcile {
                    return Err(Status::InvalidArgument);
                }
                let peer = net.peer(Id::parse(read_c_str(o.peer)?)?)?;
                let name = read_c_str(o.name)?;
                return Ok(if receive {
                    run(peer.receive_file_with(name, path, o.limit, control))?
                } else {
                    run(peer.send_file_with(name, path, control))?
                }
                .into());
            }
            let key = read_c_str(o.key)?;
            let recovery = net.recovery();
            let mut job = if o.peer.is_null() {
                if !o.name.is_null() || receive {
                    return Err(Status::InvalidArgument);
                }
                run(recovery.reopen_transfer(key, path))?
            } else {
                run(recovery.transfer(
                    key,
                    Id::parse(read_c_str(o.peer)?)?,
                    read_c_str(o.name)?,
                    path,
                    receive.then_some(o.limit),
                ))?
            };
            let attempts = match o.attempts {
                0 => 3,
                n @ 1..=10 => n,
                _ => return Err(Status::InvalidArgument),
            };
            Ok(if reconcile {
                run(job.reconcile(control, attempts))?
            } else {
                run(job.run(control, attempts))?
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
    run_status(|| {
        unsafe { network(n) }.and_then(|n| unsafe {
            run(n.announce(
                read_c_str(name)?,
                read_c_str(address)?
                    .parse()
                    .map_err(|_| Status::Configuration)?,
            ))
        })
    })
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
    unsafe {
        output(out, || {
            if card.is_null() || access.is_null() {
                return Err(Status::InvalidArgument);
            }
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
/// Pass one live approval, NULL or a previous peer ID, and a writable peer ID
/// output. Consumes the decision.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_approval_confirm(
    a: *const LeyNetApproval,
    threshold: u8,
    previous: *const c_char,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let old = if previous.is_null() {
                None
            } else {
                Some(Id::parse(read_c_str(previous)?)?)
            };
            let pending = a
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .lock()
                .map_err(|_| Status::State)?
                .take()
                .ok_or(Status::State)?;
            let peer = match (threshold, old) {
                (0, None) => run(pending.approve())?,
                (0, Some(old)) => run(pending.replace(old))?,
                (votes, old) => run(pending.delegated(votes.into(), old))?,
            };
            into_c_string(peer.id().text())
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
    run_status(|| {
        unsafe { network(n) }.and_then(|net| unsafe {
            run(net.reconcile(
                Id::parse(read_c_str(id)?)?,
                Duration::from_millis(timeout_ms.into()),
            ))
            .map(|_| ())
        })
    })
}

/// # Safety
/// Pass a live network and a valid peer ID string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_revoke(
    n: *const LeyNetNetwork,
    id: *const c_char,
) -> Status {
    run_status(|| {
        unsafe { network(n) }.and_then(|n| run(n.revoke(Id::parse(unsafe { read_c_str(id) }?)?)))
    })
}

/// # Safety
/// Pass a live network and a valid peer ID string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_allow_reenrollment(
    n: *const LeyNetNetwork,
    id: *const c_char,
) -> Status {
    run_status(|| {
        unsafe { network(n) }
            .and_then(|n| run(n.allow_reenrollment(Id::parse(unsafe { read_c_str(id) }?)?)))
    })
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

pub struct LeyNetGroup {
    group: leynet_host::GroupChannel,
    cancel: Cancel,
}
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
            Ok(Box::into_raw(Box::new(LeyNetGroup {
                group,
                cancel: Cancel::new(),
            })))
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
    unsafe {
        output(out, || {
            if len > leynet_host::MAX_MESSAGE || (len > 0 && data.is_null()) {
                return Err(Status::InvalidArgument);
            }
            let group = g.as_ref().ok_or(Status::InvalidArgument)?;
            let bytes = if len == 0 {
                &[][..]
            } else {
                slice::from_raw_parts(data, len)
            };
            let receipt = group.cancel.wait(group.group.send(bytes))?;
            into_c_string(serde_json::to_string(&receipt).map_err(|_| Status::Internal)?)
        })
    }
}
/// # Safety
/// Pass a live group. May run concurrently with calls that use it. Do not free it
/// until they return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_group_cancel(g: *const LeyNetGroup) -> Status {
    run_status(|| {
        let group = unsafe { g.as_ref() }.ok_or(Status::InvalidArgument)?;
        group.cancel.set();
        Ok(())
    })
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
/// Supply a live network and 1 to defer new sessions or 0 to connect eagerly.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_network_set_on_demand(
    n: *const LeyNetNetwork,
    enabled: u8,
) -> Status {
    run_status(|| {
        if enabled > 1 {
            return Err(Status::InvalidArgument);
        }
        unsafe { network(n) }.and_then(|net| net.set_on_demand(enabled == 1).map_err(Into::into))
    })
}

mod extensions;
pub use extensions::*;
mod integration;
pub use integration::*;
mod managed;
pub use managed::*;
mod network_io;
pub use network_io::*;

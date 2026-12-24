//! Opaque service handles share Rust's call routing and cancellation state.
use super::*;
use leynet_host::{Request, Responses, ServiceClient, ServiceListener};

pub struct LeyNetService(Endpoint);
enum Endpoint {
    Client(ServiceClient),
    Members(tokio::sync::Mutex<leynet_host::Services>),
    Listener(tokio::sync::Mutex<ServiceListener>),
}
pub struct LeyNetCall(Mutex<CallState>, tokio::sync::watch::Sender<bool>);
enum CallState {
    Incoming(Option<Request>, bool),
    Command(Option<Box<leynet_host::Transition>>),
    Outgoing(Responses),
}

/// # Safety
/// Supply a live network, NUL-terminated strings and a writable result.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_service_open(
    n: *const LeyNetNetwork,
    id: *const c_char,
    name: *const c_char,
    listen: bool,
    timeout_ms: u32,
    out: *mut *mut LeyNetService,
) -> Status {
    unsafe {
        output(out, || {
            let peer = network(n)?.peer(Id::parse(read_c_str(id)?)?)?;
            let name = read_c_str(name)?;
            let role = run(async {
                Ok(
                    tokio::time::timeout(Duration::from_millis(timeout_ms.into()), async {
                        if listen {
                            peer.listen_service(name)
                                .await
                                .map(|v| Endpoint::Listener(tokio::sync::Mutex::new(v)))
                        } else {
                            peer.service_client(name).await.map(Endpoint::Client)
                        }
                    })
                    .await
                    .ok(),
                )
            })?
            .ok_or(Status::Timeout)??;
            Ok(Box::into_raw(Box::new(LeyNetService(role))))
        })
    }
}
/// # Safety
/// Pass a live client and readable input bytes. The result must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_service_call(
    s: *const LeyNetService,
    data: *const u8,
    len: usize,
    timeout_ms: u32,
    out: *mut *mut LeyNetCall,
) -> Status {
    unsafe {
        output(out, || {
            let Endpoint::Client(client) = &s.as_ref().ok_or(Status::InvalidArgument)?.0 else {
                return Err(Status::State);
            };
            let results = run(client.call(
                payload(data, len)?,
                Duration::from_millis(timeout_ms.into()),
            ))?;
            Ok(make_call(CallState::Outgoing(results)))
        })
    }
}
fn make_call(state: CallState) -> *mut LeyNetCall {
    Box::into_raw(Box::new(LeyNetCall(
        Mutex::new(state),
        tokio::sync::watch::channel(false).0,
    )))
}
unsafe fn payload<'a>(data: *const u8, len: usize) -> Call<&'a [u8]> {
    if len > leynet_host::MAX_MESSAGE || len != 0 && data.is_null() {
        return Err(Status::InvalidArgument);
    }
    Ok(if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    })
}
/// # Safety
/// Pass a live network, a service name and a null or comma-separated list of peers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_serve(
    n: *const LeyNetNetwork,
    name: *const c_char,
    ids: *const c_char,
    out: *mut *mut LeyNetService,
) -> Status {
    unsafe {
        output(out, || {
            let service = network(n)?.serve(read_c_str(name)?);
            let service = if ids.is_null() {
                service.allow_members()
            } else {
                service.allow(super::managed::members(
                    read_c_str(ids)?,
                    leynet_host::mesh::LIMIT,
                )?)
            };
            service.validate()?;
            Ok(Box::into_raw(Box::new(LeyNetService(Endpoint::Members(
                tokio::sync::Mutex::new(service),
            )))))
        })
    }
}
/// # Safety
/// Read before answering an incoming call. Free the result with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_call_peer(c: *const LeyNetCall, out: *mut *mut c_char) -> Status {
    unsafe {
        output(out, || {
            let state = c
                .as_ref()
                .ok_or(Status::InvalidArgument)?
                .0
                .try_lock()
                .map_err(|_| Status::State)?;
            let CallState::Incoming(Some(request), _) = &*state else {
                return Err(Status::State);
            };
            into_c_string(request.peer().id().text())
        })
    }
}
/// # Safety
/// Pass a live listener and writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_service_accept(
    s: *const LeyNetService,
    timeout_ms: u32,
    out: *mut *mut LeyNetCall,
) -> Status {
    unsafe {
        output(out, || {
            let endpoint = &s.as_ref().ok_or(Status::InvalidArgument)?.0;
            if matches!(endpoint, Endpoint::Client(_)) {
                return Err(Status::State);
            }
            let request = run(async {
                Ok(
                    tokio::time::timeout(Duration::from_millis(timeout_ms.into()), async {
                        match endpoint {
                            Endpoint::Listener(l) => l.lock().await.accept().await,
                            Endpoint::Members(l) => l.lock().await.accept().await,
                            Endpoint::Client(_) => Err(Error::State),
                        }
                    })
                    .await
                    .ok(),
                )
            })?
            .ok_or(Status::Timeout)??;
            Ok(make_call(CallState::Incoming(Some(request), false)))
        })
    }
}
/// # Safety
/// May run concurrently with next or reply. Do not free until both return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_call_cancel(c: *const LeyNetCall) -> Status {
    run_status(|| {
        let call = unsafe { c.as_ref() }.ok_or(Status::InvalidArgument)?;
        call.1.send_replace(true);
        if let Ok(mut guard) = call.0.try_lock() {
            match &mut *guard {
                CallState::Outgoing(rx) => rx.cancel(),
                CallState::Incoming(request, _) => {
                    request.take();
                }
                CallState::Command(transition) => {
                    transition.take();
                }
            }
        }
        Ok(())
    })
}
/// # Safety
/// Pass a live call and distinct writable outputs. Free bytes once. EMPTY denotes stream end.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_call_next(
    c: *const LeyNetCall,
    data: *mut *mut u8,
    len: *mut usize,
) -> Status {
    run_status(|| {
        if data.is_null() || len.is_null() {
            return Err(Status::InvalidArgument);
        }
        let call = unsafe { c.as_ref() }.ok_or(Status::InvalidArgument)?;
        let mut cancelled = call.1.subscribe();
        let mut state = call.0.try_lock().map_err(|_| Status::State)?;
        let bytes = match &mut *state {
            CallState::Outgoing(rx) => run(async {
                tokio::select! {biased;
                    _=cancelled.wait_for(|v|*v)=>{rx.cancel(); Err(Error::Cancelled)}
                    item=rx.next()=>item,
                }
            })?
            .ok_or(Status::Empty)?,
            CallState::Incoming(Some(request), read) if !*read => {
                *read = true;
                std::mem::take(&mut request.body)
            }
            _ => return Err(Status::Empty),
        };
        unsafe { give(bytes, data, len) }
        Ok(())
    })
}
/// Pass ownership of the bytes to C. Free them with leynet_bytes_free.
unsafe fn give(bytes: Vec<u8>, data: *mut *mut u8, len: *mut usize) {
    unsafe {
        len.write(bytes.len());
        data.write(if bytes.is_empty() {
            ptr::null_mut()
        } else {
            Box::into_raw(bytes.into_boxed_slice()).cast()
        });
    }
}
/// # Safety
/// Pass a live incoming call, a NUL-terminated private directory and four
/// distinct writable outputs. Free both byte buffers once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_call_begin(
    c: *const LeyNetCall,
    directory: *const c_char,
    state: *mut *mut u8,
    state_len: *mut usize,
    command: *mut *mut u8,
    command_len: *mut usize,
) -> Status {
    run_status(|| {
        if state.is_null() || state_len.is_null() || command.is_null() || command_len.is_null() {
            return Err(Status::InvalidArgument);
        }
        let call = unsafe { c.as_ref() }.ok_or(Status::InvalidArgument)?;
        let directory = unsafe { read_c_str(directory) }?;
        let mut current = call.0.try_lock().map_err(|_| Status::State)?;
        let CallState::Incoming(request, false) = &mut *current else {
            return Err(Status::State);
        };
        let request = request.take().ok_or(Status::State)?;
        match run(request.begin(directory))? {
            leynet_host::Begin::Repeated(_) => Err(Status::Empty),
            leynet_host::Begin::New(transition) => {
                unsafe {
                    give(transition.state().to_vec(), state, state_len);
                    give(transition.command().to_vec(), command, command_len);
                }
                *current = CallState::Command(Some(transition));
                Ok(())
            }
        }
    })
}
/// # Safety
/// Pass a live call after leynet_call_begin returned OK, and len readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_call_commit(
    c: *const LeyNetCall,
    state: *const u8,
    len: usize,
) -> Status {
    run_status(|| {
        let call = unsafe { c.as_ref() }.ok_or(Status::InvalidArgument)?;
        let state = unsafe { payload(state, len) }?.to_vec();
        let mut current = call.0.try_lock().map_err(|_| Status::State)?;
        let CallState::Command(transition) = &mut *current else {
            return Err(Status::State);
        };
        let transition = transition.take().ok_or(Status::State)?;
        run(transition.commit(state)).map(drop)
    })
}
/// # Safety
/// Pass a live incoming call. Supply len readable bytes for a chunk or NULL and 0 to finish.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_call_reply(
    c: *const LeyNetCall,
    data: *const u8,
    len: usize,
    finish: bool,
) -> Status {
    run_status(|| {
        let call = unsafe { c.as_ref() }.ok_or(Status::InvalidArgument)?;
        let mut cancelled = call.1.subscribe();
        let mut state = call.0.try_lock().map_err(|_| Status::State)?;
        let CallState::Incoming(request, _) = &mut *state else {
            return Err(Status::State);
        };
        if finish && len != 0 {
            return Err(Status::InvalidArgument);
        }
        let bytes = unsafe { payload(data, len) }?;
        let result = run(async {
            tokio::select! {biased;
                _=cancelled.wait_for(|v|*v)=>Err(Error::Cancelled),
                result=async{
                    if finish{request.take().ok_or(Error::State)?.finish().await}
                    else{request.as_mut().ok_or(Error::State)?.chunk(bytes).await}
                }=>result
            }
        });
        if matches!(result, Err(Status::Cancelled)) {
            request.take();
        }
        result
    })
}
/// # Safety
/// Free exactly once after all operations on this call have returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_call_free(c: *mut LeyNetCall) {
    if !c.is_null() {
        drop(unsafe { Box::from_raw(c) })
    }
}
/// # Safety
/// Free exactly once after calls on this service have returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_service_free(s: *mut LeyNetService) {
    if !s.is_null() {
        drop(unsafe { Box::from_raw(s) })
    }
}

/// # Safety
/// Supply a live service client, readable command bytes and a writable JSON
/// receipt output. Free the receipt with leynet_string_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_service_commit(
    s: *const LeyNetService,
    sequence: u64,
    data: *const u8,
    len: usize,
    timeout_ms: u32,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let Endpoint::Client(client) = &s.as_ref().ok_or(Status::InvalidArgument)?.0 else {
                return Err(Status::State);
            };
            let receipt = run(client.commit(
                sequence,
                payload(data, len)?,
                Duration::from_millis(timeout_ms.into()),
            ))?;
            into_c_string(serde_json::to_string(&receipt).map_err(|_| Status::Internal)?)
        })
    }
}

/// # Safety
/// Live client, NUL-terminated writer ID, len readable bytes and writable JSON output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leynet_service_submit(
    s: *const LeyNetService,
    key: *const c_char,
    data: *const u8,
    len: usize,
    timeout_ms: u32,
    out: *mut *mut c_char,
) -> Status {
    unsafe {
        output(out, || {
            let Endpoint::Client(client) = &s.as_ref().ok_or(Status::InvalidArgument)?.0 else {
                return Err(Status::State);
            };
            let receipt = run(client.submit(
                read_c_str(key)?,
                payload(data, len)?,
                Duration::from_millis(timeout_ms.into()),
            ))?;
            into_c_string(serde_json::to_string(&receipt).map_err(|_| Status::Internal)?)
        })
    }
}

//! Adversarial C ABI safety, fault-injection, callback-lifetime, and
//! multi-threaded concurrency tests for `leynet-ffi`.

use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use leynet_ffi::{
    LeyNetChannel, LeyNetChannelOptions, LeyNetEvents, LeyNetExtensions, LeyNetGroup, LeyNetHost,
    LeyNetKeyStore, LeyNetListener, LeyNetMessages, LeyNetNetwork, LeyNetOptions, LeyNetService,
    LeyNetStatus, LeyNetTopic, leynet_bytes_free, leynet_channel_free, leynet_channel_send,
    leynet_code_free, leynet_contact_validate, leynet_events_free, leynet_events_next,
    leynet_events_open, leynet_group_cancel, leynet_group_free, leynet_group_open,
    leynet_group_send, leynet_host_create, leynet_host_free, leynet_host_snapshot_json,
    leynet_key_store_check, leynet_last_error, leynet_listener_accept, leynet_listener_free,
    leynet_listener_open, leynet_messages_cancel, leynet_messages_flush, leynet_messages_free,
    leynet_messages_open, leynet_messages_queue, leynet_messages_receive, leynet_messages_send,
    leynet_messages_stats, leynet_network_accept, leynet_network_archive_limit,
    leynet_network_cancel_invite, leynet_network_create, leynet_network_free,
    leynet_network_health, leynet_network_inventory, leynet_network_invite, leynet_network_pair,
    leynet_network_resources, leynet_network_revoke, leynet_network_set_member,
    leynet_network_shutdown, leynet_network_snapshot, leynet_recovery_deliver,
    leynet_recovery_stage, leynet_service_free, leynet_service_open, leynet_string_free,
    leynet_thread_serve, leynet_topic_advance, leynet_topic_free, leynet_topic_lag,
    leynet_topic_start,
};

struct CallbackAccounting {
    retains: AtomicIsize,
    releases: AtomicIsize,
    fail_commit: AtomicBool,
    fail_load: AtomicBool,
    blob: std::sync::Mutex<Option<Vec<u8>>>,
}

impl CallbackAccounting {
    fn new() -> *mut Self {
        Box::into_raw(Box::new(Self {
            retains: AtomicIsize::new(0),
            releases: AtomicIsize::new(0),
            fail_commit: AtomicBool::new(false),
            fail_load: AtomicBool::new(false),
            blob: std::sync::Mutex::new(None),
        }))
    }
}

unsafe extern "C" fn acc_retain(ctx: *mut c_void) {
    let acc = unsafe { &*(ctx as *const CallbackAccounting) };
    acc.retains.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn acc_release(ctx: *mut c_void) {
    let acc = unsafe { &*(ctx as *const CallbackAccounting) };
    acc.releases.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn acc_load(ctx: *mut c_void, out: *mut u8, cap: usize) -> i64 {
    let acc = unsafe { &*(ctx as *const CallbackAccounting) };
    if acc.fail_load.load(Ordering::SeqCst) {
        return -1;
    }
    let guard = acc.blob.lock().unwrap();
    let Some(data) = guard.as_ref() else {
        return 0;
    };
    if out.is_null() {
        return data.len() as i64;
    }
    if cap < data.len() {
        return -1;
    }
    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    data.len() as i64
}

unsafe extern "C" fn acc_commit(ctx: *mut c_void, data: *const u8, len: usize) -> bool {
    let acc = unsafe { &*(ctx as *const CallbackAccounting) };
    if acc.fail_commit.load(Ordering::SeqCst) {
        return false;
    }
    let slice = if len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data, len) }
    };
    *acc.blob.lock().unwrap() = Some(slice.to_vec());
    true
}

unsafe extern "C" fn bad_ks_pubkey(_ctx: *mut c_void, _salt: *const u8, out32: *mut u8) -> bool {
    // Deliberately write all-zero low-order public key (must fail closed).
    unsafe { ptr::write_bytes(out32, 0, 32) };
    true
}

unsafe extern "C" fn fail_ks_pubkey(_ctx: *mut c_void, _salt: *const u8, _out32: *mut u8) -> bool {
    false
}

unsafe extern "C" fn fail_ks_agree(
    _ctx: *mut c_void,
    _salt: *const u8,
    _pub32: *const u8,
    _peer32: *const u8,
    _out32: *mut u8,
) -> bool {
    false
}

fn default_opts(secret: &[u8; 32], ns: &CString) -> LeyNetOptions {
    LeyNetOptions {
        size: std::mem::size_of::<LeyNetOptions>(),
        secret32: secret.as_ptr(),
        keys: ptr::null(),
        app_namespace: ns.as_ptr(),
        directory: ptr::null(),
        meeting: ptr::null(),
        config_json: ptr::null(),
        extensions: ptr::null(),
        network_io: ptr::null(),
        profile: 0,
        wrapped: 0,
        require_protection: 0,
    }
}

#[test]
fn c_abi_null_pointers_wrong_sizes_and_invalid_utf8_fail_closed() {
    unsafe {
        // Null free functions are safe no-ops.
        leynet_string_free(ptr::null_mut());
        leynet_code_free(ptr::null_mut());
        leynet_bytes_free(ptr::null_mut(), 0);
        leynet_network_free(ptr::null_mut());
        leynet_host_free(ptr::null_mut());
        leynet_channel_free(ptr::null_mut());
        leynet_messages_free(ptr::null_mut());
        leynet_listener_free(ptr::null_mut());
        leynet_events_free(ptr::null_mut());
        leynet_service_free(ptr::null_mut());

        // Null pointers across entry points fail closed with InvalidArgument.
        let mut net_out: *mut LeyNetNetwork = ptr::null_mut();
        assert_eq!(
            leynet_network_create(ptr::null(), &mut net_out),
            LeyNetStatus::InvalidArgument
        );
        assert!(net_out.is_null());

        let mut str_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            leynet_network_health(ptr::null(), &mut str_out),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_network_snapshot(ptr::null(), &mut str_out),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_network_invite(ptr::null(), 0, &mut str_out),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_network_cancel_invite(ptr::null()),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_network_pair(ptr::null(), ptr::null(), &mut str_out),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_network_revoke(ptr::null(), ptr::null()),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_network_set_member(ptr::null(), ptr::null(), ptr::null(), 0),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_network_shutdown(ptr::null()),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_contact_validate(ptr::null()),
            LeyNetStatus::InvalidArgument
        );

        let mut host_out: *mut LeyNetHost = ptr::null_mut();
        assert_eq!(
            leynet_host_create(ptr::null(), ptr::null(), ptr::null(), &mut host_out),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_host_snapshot_json(ptr::null_mut(), &mut str_out),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_channel_send(ptr::null_mut(), ptr::null(), 0),
            LeyNetStatus::InvalidArgument
        );
        let mut ch_out: *mut LeyNetMessages = ptr::null_mut();
        assert_eq!(
            leynet_messages_open(ptr::null(), ptr::null(), &mut ch_out),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_messages_cancel(ptr::null()),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_group_cancel(ptr::null()),
            LeyNetStatus::InvalidArgument
        );
        let mut ev_out: *mut LeyNetEvents = ptr::null_mut();
        assert_eq!(
            leynet_events_open(ptr::null(), &mut ev_out),
            LeyNetStatus::InvalidArgument
        );
        let mut lst_out: *mut LeyNetListener = ptr::null_mut();
        assert_eq!(
            leynet_listener_open(ptr::null(), ptr::null(), ptr::null(), &mut lst_out),
            LeyNetStatus::InvalidArgument
        );
        let mut srv_out: *mut LeyNetService = ptr::null_mut();
        assert_eq!(
            leynet_service_open(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                false,
                100,
                &mut srv_out
            ),
            LeyNetStatus::InvalidArgument
        );

        // Wrong struct size rejected fail-closed.
        let ns = CString::new("com.example.ffi.badsize").unwrap();
        let secret = [0x11u8; 32];
        let mut bad_opts = default_opts(&secret, &ns);
        bad_opts.size = 4;
        assert_eq!(
            leynet_network_create(&bad_opts, &mut net_out),
            LeyNetStatus::InvalidArgument
        );
        assert!(net_out.is_null());

        // Invalid UTF-8 bytes in namespace or contact card fail closed.
        let bad_utf8: [c_char; 4] = [0xffu8 as c_char, 0xfeu8 as c_char, b'a' as c_char, 0];
        let mut utf8_opts = default_opts(&secret, &ns);
        utf8_opts.app_namespace = bad_utf8.as_ptr();
        assert_eq!(
            leynet_network_create(&utf8_opts, &mut net_out),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(
            leynet_contact_validate(bad_utf8.as_ptr()),
            LeyNetStatus::InvalidArgument
        );
        let last = CStr::from_ptr(leynet_last_error()).to_str().unwrap();
        assert!(!last.is_empty());

        // Unused type marker keeps handle type covered.
        let _unused: *mut LeyNetChannel = ptr::null_mut();
    }
}

#[repr(C)]
struct TestKeyStore {
    size: usize,
    context: *mut c_void,
    retain: Option<unsafe extern "C" fn(*mut c_void)>,
    release: Option<unsafe extern "C" fn(*mut c_void)>,
    public_key: Option<unsafe extern "C" fn(*mut c_void, *const u8, *mut u8) -> bool>,
    agree:
        Option<unsafe extern "C" fn(*mut c_void, *const u8, *const u8, *const u8, *mut u8) -> bool>,
    hardware: u8,
}

#[repr(C)]
struct TestExtensions {
    size: usize,
    context: *mut c_void,
    retain: Option<unsafe extern "C" fn(*mut c_void)>,
    release: Option<unsafe extern "C" fn(*mut c_void)>,
    load: Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> i64>,
    commit: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> bool>,
    allow: Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, u8) -> bool>,
    load_directory: Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> i64>,
    commit_directory: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> bool>,
}

#[test]
fn c_abi_fault_injecting_callbacks_fail_closed_and_balance_refcounts() {
    assert_eq!(
        std::mem::size_of::<TestKeyStore>(),
        std::mem::size_of::<LeyNetKeyStore>()
    );
    assert_eq!(
        std::mem::size_of::<TestExtensions>(),
        std::mem::size_of::<LeyNetExtensions>()
    );

    let acc_ptr = CallbackAccounting::new();
    let acc = unsafe { &*acc_ptr };

    unsafe {
        // 0) Wrong struct sizes fail closed with InvalidArgument and zero retain calls.
        let bad_size_ks = TestKeyStore {
            size: 0,
            context: acc_ptr as *mut c_void,
            retain: Some(acc_retain),
            release: Some(acc_release),
            public_key: Some(bad_ks_pubkey),
            agree: Some(fail_ks_agree),
            hardware: 1,
        };
        assert_eq!(
            leynet_key_store_check(
                (&raw const bad_size_ks).cast::<LeyNetKeyStore>(),
                ptr::null(),
                0
            ),
            LeyNetStatus::InvalidArgument
        );
        assert_eq!(acc.retains.load(Ordering::SeqCst), 0);

        // 1) KeyStore returning all-zero key or false fails closed in leynet_key_store_check.
        let zero_ks = TestKeyStore {
            size: std::mem::size_of::<TestKeyStore>(),
            context: acc_ptr as *mut c_void,
            retain: Some(acc_retain),
            release: Some(acc_release),
            public_key: Some(bad_ks_pubkey),
            agree: Some(fail_ks_agree),
            hardware: 1,
        };
        assert_ne!(
            leynet_key_store_check(
                (&raw const zero_ks).cast::<LeyNetKeyStore>(),
                ptr::null(),
                0
            ),
            LeyNetStatus::Ok
        );
        assert_eq!(
            acc.retains.load(Ordering::SeqCst),
            acc.releases.load(Ordering::SeqCst),
            "key_store_check leaked context retain"
        );

        let fail_ks = TestKeyStore {
            size: std::mem::size_of::<TestKeyStore>(),
            context: acc_ptr as *mut c_void,
            retain: Some(acc_retain),
            release: Some(acc_release),
            public_key: Some(fail_ks_pubkey),
            agree: Some(fail_ks_agree),
            hardware: 0,
        };
        assert_ne!(
            leynet_key_store_check(
                (&raw const fail_ks).cast::<LeyNetKeyStore>(),
                ptr::null(),
                0
            ),
            LeyNetStatus::Ok
        );
        assert_eq!(
            acc.retains.load(Ordering::SeqCst),
            acc.releases.load(Ordering::SeqCst)
        );

        // 2) Extensions with wrong size or missing retain fail closed BEFORE acquiring anything.
        let bad_ext = TestExtensions {
            size: std::mem::size_of::<TestExtensions>() + 8,
            context: acc_ptr as *mut c_void,
            retain: Some(acc_retain),
            release: Some(acc_release),
            load: Some(acc_load),
            commit: Some(acc_commit),
            allow: None,
            load_directory: None,
            commit_directory: None,
        };
        let ns = CString::new("com.example.ffi.fault").unwrap();
        let secret = [0x22u8; 32];
        let mut opts = default_opts(&secret, &ns);
        opts.extensions = (&raw const bad_ext).cast::<LeyNetExtensions>();
        let mut net: *mut LeyNetNetwork = ptr::null_mut();
        assert_eq!(
            leynet_network_create(&opts, &mut net),
            LeyNetStatus::InvalidArgument
        );
        assert!(net.is_null());

        // Extensions whose load() returns -1 fails network creation cleanly AND balances retain/release.
        acc.fail_load.store(true, Ordering::SeqCst);
        let ext = TestExtensions {
            size: std::mem::size_of::<TestExtensions>(),
            context: acc_ptr as *mut c_void,
            retain: Some(acc_retain),
            release: Some(acc_release),
            load: Some(acc_load),
            commit: Some(acc_commit),
            allow: None,
            load_directory: None,
            commit_directory: None,
        };
        opts.extensions = (&raw const ext).cast::<LeyNetExtensions>();
        assert_ne!(leynet_network_create(&opts, &mut net), LeyNetStatus::Ok);
        assert!(net.is_null());
        assert_eq!(
            acc.retains.load(Ordering::SeqCst),
            acc.releases.load(Ordering::SeqCst),
            "failed create with failing load() leaked extension retain"
        );

        // 3) Extensions whose commit() fails during invite fails closed cleanly.
        acc.fail_load.store(false, Ordering::SeqCst);
        acc.fail_commit.store(true, Ordering::SeqCst);
        assert_eq!(leynet_network_create(&opts, &mut net), LeyNetStatus::Ok);
        assert!(!net.is_null());

        let mut code_ptr: *mut c_char = ptr::null_mut();
        assert_ne!(
            leynet_network_invite(net, 0, &mut code_ptr),
            LeyNetStatus::Ok
        );
        assert!(code_ptr.is_null());

        assert_eq!(leynet_network_shutdown(net), LeyNetStatus::Ok);
        leynet_network_free(net);

        assert_eq!(
            acc.retains.load(Ordering::SeqCst),
            acc.releases.load(Ordering::SeqCst),
            "extension retain/release imbalance after free"
        );
        drop(Box::from_raw(acc_ptr));
    }
}

struct SendPtr<T>(*mut T);
impl<T> SendPtr<T> {
    fn ptr(&self) -> *mut T {
        self.0
    }
}
unsafe impl<T> Send for SendPtr<T> {}
unsafe impl<T> Sync for SendPtr<T> {}

/// Pairs two networks across two threads. Returns the IDs of owner and guest.
unsafe fn pair(owner: *mut LeyNetNetwork, guest: *mut LeyNetNetwork) -> (CString, CString) {
    unsafe {
        let mut code: *mut c_char = ptr::null_mut();
        assert_eq!(leynet_network_invite(owner, 0, &mut code), LeyNetStatus::Ok);
        let owner = SendPtr(owner);
        let accept = thread::spawn(move || {
            let mut id: *mut c_char = ptr::null_mut();
            assert_eq!(
                leynet_network_accept(owner.ptr(), &mut id),
                LeyNetStatus::Ok
            );
            let text = CStr::from_ptr(id).to_owned();
            leynet_string_free(id);
            text
        });
        let mut id: *mut c_char = ptr::null_mut();
        assert_eq!(leynet_network_pair(guest, code, &mut id), LeyNetStatus::Ok);
        let owner_id = CStr::from_ptr(id).to_owned();
        leynet_string_free(id);
        leynet_code_free(code);
        (owner_id, accept.join().unwrap())
    }
}

/// Opens one end of a channel on another thread.
fn open_end(
    network: *mut LeyNetNetwork,
    peer: &CStr,
    name: &str,
) -> thread::JoinHandle<SendPtr<LeyNetMessages>> {
    let (network, peer) = (SendPtr(network), peer.to_owned());
    let name = CString::new(name).unwrap();
    thread::spawn(move || {
        let options = LeyNetChannelOptions {
            size: std::mem::size_of::<LeyNetChannelOptions>(),
            peer: peer.as_ptr(),
            name: name.as_ptr(),
            stream: 0,
            ttl_ms: 0,
            timeout_ms: 15_000,
            mode: 0,
            priority: 0,
            service: 0,
            passive: 0,
        };
        let mut out: *mut LeyNetMessages = ptr::null_mut();
        let status = unsafe { leynet_messages_open(network.ptr(), &options, &mut out) };
        assert_eq!(status, LeyNetStatus::Ok);
        SendPtr(out)
    })
}

/// Opens a channel between networks that `pair` has paired. Returns both ends.
fn connect(
    owner: *mut LeyNetNetwork,
    guest: *mut LeyNetNetwork,
    (owner_id, guest_id): &(CString, CString),
    name: &str,
) -> (*mut LeyNetMessages, *mut LeyNetMessages) {
    let ends = [
        open_end(owner, guest_id, name),
        open_end(guest, owner_id, name),
    ];
    let [owner, guest] = ends.map(|end| end.join().unwrap().0);
    (owner, guest)
}

#[test]
fn c_abi_multithreaded_concurrency_and_shutdown_unblocks_waiters() {
    let ns = CString::new("com.example.ffi.mt").unwrap();
    let s1 = [0x51u8; 32];
    let s2 = [0x52u8; 32];
    let opts1 = default_opts(&s1, &ns);
    let opts2 = default_opts(&s2, &ns);

    let mut owner: *mut LeyNetNetwork = ptr::null_mut();
    let mut guest: *mut LeyNetNetwork = ptr::null_mut();
    unsafe {
        assert_eq!(leynet_network_create(&opts1, &mut owner), LeyNetStatus::Ok);
        assert_eq!(leynet_network_create(&opts2, &mut guest), LeyNetStatus::Ok);

        let ids = pair(owner, guest);
        let (ch_owner, ch_guest) = connect(owner, guest, &ids, "mt-chan");

        // 1) Hammer shared owner handle concurrently from 6 threads while exchanging data!
        let done = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for tid in 0..4usize {
            let sp = SendPtr(owner);
            let done_bg = done.clone();
            workers.push(thread::spawn(move || {
                for step in 0..15u32 {
                    let mut json_ptr: *mut c_char = ptr::null_mut();
                    match (tid + step as usize) % 5 {
                        0 => {
                            assert_eq!(
                                leynet_network_health(sp.ptr(), &mut json_ptr),
                                LeyNetStatus::Ok
                            );
                            leynet_string_free(json_ptr);
                        }
                        1 => {
                            assert_eq!(
                                leynet_network_snapshot(sp.ptr(), &mut json_ptr),
                                LeyNetStatus::Ok
                            );
                            leynet_string_free(json_ptr);
                        }
                        2 => {
                            assert_eq!(
                                leynet_network_inventory(sp.ptr(), &mut json_ptr),
                                LeyNetStatus::Ok
                            );
                            leynet_string_free(json_ptr);
                        }
                        3 => {
                            assert_eq!(
                                leynet_network_resources(sp.ptr(), &mut json_ptr),
                                LeyNetStatus::Ok
                            );
                            leynet_string_free(json_ptr);
                        }
                        _ => {
                            assert_eq!(
                                leynet_network_archive_limit(sp.ptr(), 4 + (step % 16)),
                                LeyNetStatus::Ok
                            );
                        }
                    }
                }
                done_bg.fetch_add(1, Ordering::SeqCst);
            }));
        }

        // Concurrently send 20 messages of 16 KiB over ch_owner -> ch_guest.
        let ch_owner_sp = SendPtr(ch_owner);
        let ch_guest_sp = SendPtr(ch_guest);
        let sender = thread::spawn(move || {
            for i in 0..20u8 {
                let payload = vec![i.wrapping_add(1); 16 * 1024];
                assert_eq!(
                    leynet_messages_send(
                        ch_owner_sp.ptr(),
                        1,
                        payload.as_ptr(),
                        payload.len(),
                        15_000
                    ),
                    LeyNetStatus::Ok
                );
            }
        });
        let receiver = thread::spawn(move || {
            for i in 0..20u8 {
                let mut stream = 0u32;
                let mut data: *mut u8 = ptr::null_mut();
                let mut len = 0usize;
                assert_eq!(
                    leynet_messages_receive(
                        ch_guest_sp.ptr(),
                        15_000,
                        &mut stream,
                        &mut data,
                        &mut len
                    ),
                    LeyNetStatus::Ok
                );
                assert_eq!(stream, 1);
                assert_eq!(len, 16 * 1024);
                let slice = std::slice::from_raw_parts(data, len);
                assert!(slice.iter().all(|&b| b == i.wrapping_add(1)));
                leynet_bytes_free(data, len);
            }
        });

        for w in workers {
            w.join().unwrap();
        }
        sender.join().unwrap();
        receiver.join().unwrap();
        assert_eq!(done.load(Ordering::SeqCst), 4);

        // 2) Park blocking waiters on events_next + listener_accept + messages_receive,
        //    then call shutdown() and verify EVERY waiter wakes promptly (<< 30s timeout).
        let mut events: *mut LeyNetEvents = ptr::null_mut();
        assert_eq!(leynet_events_open(owner, &mut events), LeyNetStatus::Ok);
        let lst_name = CString::new("wait-lst").unwrap();
        let mut listener: *mut LeyNetListener = ptr::null_mut();
        assert_eq!(
            leynet_listener_open(owner, lst_name.as_ptr(), ptr::null(), &mut listener),
            LeyNetStatus::Ok
        );

        let ev_sp = SendPtr(events);
        let ev_waiter = thread::spawn(move || {
            loop {
                let mut out: *mut c_char = ptr::null_mut();
                let st = leynet_events_next(ev_sp.ptr(), 30_000, &mut out);
                if !out.is_null() {
                    leynet_string_free(out);
                }
                if st != LeyNetStatus::Ok {
                    return st;
                }
            }
        });
        let lst_sp = SendPtr(listener);
        let lst_waiter = thread::spawn(move || {
            let mut out: *mut LeyNetMessages = ptr::null_mut();
            let st = leynet_listener_accept(lst_sp.ptr(), true, 30_000, &mut out);
            if !out.is_null() {
                leynet_messages_free(out);
            }
            st
        });
        let rx_sp = SendPtr(ch_owner);
        let rx_waiter = thread::spawn(move || {
            let mut stream = 0u32;
            let mut data: *mut u8 = ptr::null_mut();
            let mut len = 0usize;
            let st = leynet_messages_receive(rx_sp.ptr(), 30_000, &mut stream, &mut data, &mut len);
            if !data.is_null() {
                leynet_bytes_free(data, len);
            }
            st
        });

        thread::sleep(Duration::from_millis(100));
        let t0 = Instant::now();
        assert_eq!(leynet_network_shutdown(owner), LeyNetStatus::Ok);

        let ev_st = ev_waiter.join().unwrap();
        let lst_st = lst_waiter.join().unwrap();
        let rx_st = rx_waiter.join().unwrap();
        assert_ne!(ev_st, LeyNetStatus::Timeout, "events_next hung on shutdown");
        assert_ne!(
            lst_st,
            LeyNetStatus::Timeout,
            "listener_accept hung on shutdown"
        );
        assert_ne!(
            rx_st,
            LeyNetStatus::Timeout,
            "messages_receive hung on shutdown"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "shutdown took {:?} to wake blocked waiters",
            t0.elapsed()
        );

        // Clean teardown in reverse dependency order.
        leynet_messages_free(ch_owner);
        leynet_messages_free(ch_guest);
        leynet_listener_free(listener);
        leynet_events_free(events);
        assert_eq!(leynet_network_shutdown(guest), LeyNetStatus::Ok);
        leynet_network_free(owner);
        leynet_network_free(guest);
    }
}

/// Callbacks of a runtime like JavaScript: one thread answers them, and only
/// between its calls or while one of them waits.
struct OneThread {
    /// Until this is set, any thread may answer.
    alone: AtomicBool,
    asked: AtomicBool,
    answered: AtomicBool,
}

unsafe extern "C" fn keep(_ctx: *mut c_void) {}

unsafe extern "C" fn nothing_saved(_ctx: *mut c_void, _out: *mut u8, _cap: usize) -> i64 {
    0
}

unsafe extern "C" fn commit_there(ctx: *mut c_void, _data: *const u8, _len: usize) -> bool {
    let thread = unsafe { &*(ctx as *const OneThread) };
    if thread.alone.load(Ordering::SeqCst) {
        thread.asked.store(true, Ordering::SeqCst);
        while !thread.answered.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(1));
        }
    }
    true
}

unsafe extern "C" fn answer(ctx: *mut c_void) -> bool {
    let thread = unsafe { &*(ctx as *const OneThread) };
    if thread.asked.load(Ordering::SeqCst) {
        thread.answered.store(true, Ordering::SeqCst);
    }
    thread::sleep(Duration::from_millis(1));
    true
}

#[test]
fn c_abi_topic_calls_answer_callbacks_while_they_wait() {
    // Lives as long as the threads that a failure leaves behind.
    let one: &'static OneThread = Box::leak(Box::new(OneThread {
        alone: AtomicBool::new(false),
        asked: AtomicBool::new(false),
        answered: AtomicBool::new(false),
    }));
    let context = (&raw const *one).cast_mut().cast::<c_void>();
    let extensions = TestExtensions {
        size: std::mem::size_of::<TestExtensions>(),
        context,
        retain: Some(keep),
        release: Some(keep),
        load: Some(nothing_saved),
        commit: Some(commit_there),
        allow: None,
        load_directory: None,
        commit_directory: None,
    };
    let ns = CString::new("com.example.ffi.topic").unwrap();
    let (s1, s2) = ([0x61u8; 32], [0x62u8; 32]);
    let mut opts = default_opts(&s1, &ns);
    opts.extensions = (&raw const extensions).cast::<LeyNetExtensions>();
    let folder = std::env::temp_dir().join(format!("leynet-ffi-topic-{}", std::process::id()));
    let folder_c = CString::new(folder.to_str().unwrap()).unwrap();
    let name = CString::new("log").unwrap();

    let mut owner: *mut LeyNetNetwork = ptr::null_mut();
    let mut guest: *mut LeyNetNetwork = ptr::null_mut();
    let mut topic: *mut LeyNetTopic = ptr::null_mut();
    unsafe {
        assert_eq!(leynet_network_create(&opts, &mut owner), LeyNetStatus::Ok);
        assert_eq!(
            leynet_network_create(&default_opts(&s2, &ns), &mut guest),
            LeyNetStatus::Ok
        );
        let (_, reader) = pair(owner, guest);
        assert_eq!(
            leynet_topic_start(
                owner,
                reader.as_ptr(),
                name.as_ptr(),
                1,
                folder_c.as_ptr(),
                &mut topic
            ),
            LeyNetStatus::Ok
        );

        // This change holds LeyNet's lock until commit() has its answer.
        one.alone.store(true, Ordering::SeqCst);
        let (net, id) = (SendPtr(owner), reader.clone());
        let change = thread::spawn(move || {
            let name = CString::new("Laptop").unwrap();
            leynet_network_set_member(net.ptr(), id.as_ptr(), name.as_ptr(), 0)
        });
        let limit = Instant::now() + Duration::from_secs(60);
        while !one.asked.load(Ordering::SeqCst) {
            assert!(Instant::now() < limit, "the change was never saved");
            thread::sleep(Duration::from_millis(1));
        }
        // This one gets the topic, and then waits for that lock.
        let (log, id) = (SendPtr(topic), reader.clone());
        let advance = thread::spawn(move || {
            let mut epoch = 0;
            let status = leynet_topic_advance(log.ptr(), id.as_ptr(), 0, &mut epoch);
            (status, epoch)
        });
        // Only this thread can answer, and it asks for the topic all the time.
        let (log, context) = (SendPtr(topic), SendPtr(context));
        let (done, finished) = std::sync::mpsc::channel();
        thread::spawn(move || {
            leynet_thread_serve(Some(answer), context.ptr());
            while !one.answered.load(Ordering::SeqCst) {
                let mut lag: *mut c_char = ptr::null_mut();
                leynet_topic_lag(log.ptr(), &mut lag);
                leynet_string_free(lag);
            }
            leynet_thread_serve(None, ptr::null_mut());
            done.send(()).unwrap();
        });
        assert!(
            finished.recv_timeout(Duration::from_secs(60)).is_ok(),
            "the only thread that can answer went silent"
        );
        assert_eq!(change.join().unwrap(), LeyNetStatus::Ok);
        assert_eq!(advance.join().unwrap(), (LeyNetStatus::Ok, 2));

        leynet_topic_free(topic);
        leynet_network_free(guest);
        leynet_network_free(owner);
    }
    let _ = std::fs::remove_dir_all(folder);
}

/// Takes the text that a call returns.
unsafe fn text(
    call: impl FnOnce(*mut *mut c_char) -> LeyNetStatus,
) -> Result<String, LeyNetStatus> {
    let mut out: *mut c_char = ptr::null_mut();
    match call(&mut out) {
        LeyNetStatus::Ok => unsafe {
            let text = CStr::from_ptr(out).to_str().unwrap().to_owned();
            leynet_string_free(out);
            Ok(text)
        },
        status => Err(status),
    }
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let limit = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < limit, "{what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The device behind a channel goes away, and its end of the channel stays open.
/// Until this end has noticed, a message can still set out.
unsafe fn leave(guest: *mut LeyNetNetwork, channel: *const LeyNetMessages) {
    unsafe {
        assert_eq!(leynet_network_shutdown(guest), LeyNetStatus::Ok);
        wait_until("the device never went away", || {
            text(|out| leynet_messages_stats(channel, out))
                .unwrap()
                .contains(r#""ready":false"#)
        });
    }
}

/// Every call that waits on a channel, with a limit that no test reaches.
const WAITS: [unsafe fn(*const LeyNetMessages) -> LeyNetStatus; 4] = [
    |ch| unsafe { leynet_messages_send(ch, 1, b"x".as_ptr(), 1, 0) },
    |ch| unsafe { leynet_messages_flush(ch, 0) },
    |ch| loop {
        // There is room for some at first.
        let status = unsafe { leynet_messages_queue(ch, 1, b"x".as_ptr(), 1) };
        if status != LeyNetStatus::Ok {
            return status;
        }
    },
    |ch| unsafe {
        let (mut stream, mut data, mut len) = (0, ptr::null_mut(), 0);
        leynet_messages_receive(ch, u32::MAX, &mut stream, &mut data, &mut len)
    },
];

#[test]
fn c_abi_cancel_ends_every_call_on_a_channel_for_good() {
    let ns = CString::new("com.example.ffi.cancel").unwrap();
    let (s1, s2) = ([0x71u8; 32], [0x72u8; 32]);
    let mut owner: *mut LeyNetNetwork = ptr::null_mut();
    let mut guest: *mut LeyNetNetwork = ptr::null_mut();
    unsafe {
        assert_eq!(
            leynet_network_create(&default_opts(&s1, &ns), &mut owner),
            LeyNetStatus::Ok
        );
        assert_eq!(
            leynet_network_create(&default_opts(&s2, &ns), &mut guest),
            LeyNetStatus::Ok
        );
        let ids = pair(owner, guest);
        let (channel, far) = connect(owner, guest, &ids, "cancel");

        leave(guest, channel);
        assert_eq!(
            leynet_messages_queue(channel, 1, b"x".as_ptr(), 1),
            LeyNetStatus::Ok
        );
        let (done, ended) = std::sync::mpsc::channel();
        for wait in WAITS {
            let (channel, done) = (SendPtr(channel), done.clone());
            thread::spawn(move || done.send(wait(channel.ptr())));
        }
        thread::sleep(Duration::from_millis(300));
        assert!(ended.try_recv().is_err(), "a call did not wait");

        let again = SendPtr(channel);
        let again = thread::spawn(move || leynet_messages_cancel(again.ptr()));
        assert_eq!(leynet_messages_cancel(channel), LeyNetStatus::Ok);
        assert_eq!(again.join().unwrap(), LeyNetStatus::Ok);
        for _ in WAITS {
            assert_eq!(
                ended.recv_timeout(Duration::from_secs(60)),
                Ok(LeyNetStatus::Cancelled)
            );
        }
        // One that begins now does not wait at all.
        for wait in WAITS {
            assert_eq!(wait(channel), LeyNetStatus::Cancelled);
        }

        leynet_messages_free(channel);
        leynet_messages_free(far);
        leynet_network_free(guest);
        leynet_network_free(owner);
    }
}

#[test]
fn c_abi_cancel_ends_every_call_on_a_group_for_good() {
    let ns = CString::new("com.example.ffi.group").unwrap();
    let (s1, s2) = ([0x81u8; 32], [0x82u8; 32]);
    let (news, begun, later) = (c"news", c"begun", c"later");
    let mut owner: *mut LeyNetNetwork = ptr::null_mut();
    let mut guest: *mut LeyNetNetwork = ptr::null_mut();
    let mut group: *mut LeyNetGroup = ptr::null_mut();
    unsafe {
        assert_eq!(
            leynet_network_create(&default_opts(&s1, &ns), &mut owner),
            LeyNetStatus::Ok
        );
        assert_eq!(
            leynet_network_create(&default_opts(&s2, &ns), &mut guest),
            LeyNetStatus::Ok
        );
        let ids = pair(owner, guest);
        let (channel, far) = connect(owner, guest, &ids, "notice");
        let member = open_end(guest, &ids.0, "news");
        assert_eq!(
            leynet_group_open(owner, ids.1.as_ptr(), news.as_ptr(), &mut group),
            LeyNetStatus::Ok
        );
        let member = member.join().unwrap().0;
        for key in [begun, later] {
            assert_eq!(
                leynet_recovery_stage(
                    owner,
                    key.as_ptr(),
                    ids.1.as_ptr(),
                    news.as_ptr(),
                    b"x".as_ptr(),
                    1
                ),
                LeyNetStatus::Ok
            );
        }
        leave(guest, channel);

        let send = |group| text(|out| leynet_group_send(group, b"x".as_ptr(), 1, out));
        let deliver = |network, key: &CStr, group| {
            text(|out| leynet_recovery_deliver(network, key.as_ptr(), group, out))
        };
        let (done, ended) = std::sync::mpsc::channel();
        let (network, members, sent) = (SendPtr(owner), SendPtr(group), done.clone());
        thread::spawn(move || sent.send(deliver(network.ptr(), begun, members.ptr())));
        let members = SendPtr(group);
        thread::spawn(move || done.send(send(members.ptr())));
        wait_until("the delivery never began", || {
            text(|out| leynet_network_inventory(owner, out))
                .unwrap()
                .contains(r#""uncertain""#)
        });
        thread::sleep(Duration::from_millis(300));
        assert!(ended.try_recv().is_err(), "a call did not wait");

        assert_eq!(leynet_group_cancel(group), LeyNetStatus::Ok);
        assert_eq!(leynet_group_cancel(group), LeyNetStatus::Ok);
        for _ in 0..2 {
            assert_eq!(
                ended.recv_timeout(Duration::from_secs(60)),
                Ok(Err(LeyNetStatus::Cancelled))
            );
        }
        // Calls that begin now do not wait, and leave a publication as it was.
        assert_eq!(send(group), Err(LeyNetStatus::Cancelled));
        assert_eq!(deliver(owner, later, group), Err(LeyNetStatus::Cancelled));
        for (key, state) in [(begun, "uncertain"), (later, "pending")] {
            let receipt = deliver(owner, key, ptr::null_mut()).unwrap();
            assert!(receipt.contains(state), "{key:?}: {receipt}");
        }

        leynet_group_free(group);
        leynet_messages_free(member);
        leynet_messages_free(channel);
        leynet_messages_free(far);
        leynet_network_free(guest);
        leynet_network_free(owner);
    }
}

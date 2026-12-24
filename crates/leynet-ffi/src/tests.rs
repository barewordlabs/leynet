//! Unit tests for the C ABI (`leynet_host_*`, `leynet_network_*`, status mapping, and `NetworkIo`).

use super::*;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

unsafe extern "C" fn count_ip_packet(user_data: *mut c_void, _data: *const u8, len: usize) -> bool {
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

#[test]
fn ffi_status_mapping_last_error_and_shutdown() {
    unsafe {
        assert_eq!(
            LeyNetStatus::from(Error::CodeExpired),
            LeyNetStatus::Expired
        );
        assert!(
            CStr::from_ptr(leynet_last_error())
                .to_str()
                .unwrap()
                .contains("expired")
        );
        assert_eq!(
            LeyNetStatus::from(Error::CodeUnavailable),
            LeyNetStatus::Unavailable
        );
        assert!(
            !CStr::from_ptr(leynet_last_error())
                .to_str()
                .unwrap()
                .is_empty()
        );

        // Bad config_json surfaces exact field name without leaking secrets.
        let secret = [77u8; 32];
        let bad_cfg = CString::new(r#"{"unknown_setting":true}"#).unwrap();
        let ns = CString::new("com.example.diag").unwrap();
        let mut net: *mut LeyNetNetwork = ptr::null_mut();
        let opts = LeyNetOptions {
            size: size_of::<LeyNetOptions>(),
            secret32: secret.as_ptr(),
            keys: ptr::null(),
            app_namespace: ns.as_ptr(),
            directory: ptr::null(),
            meeting: ptr::null(),
            config_json: bad_cfg.as_ptr(),
            extensions: ptr::null(),
            network_io: ptr::null(),
            profile: 0,
            wrapped: 0,
            require_protection: 0,
        };
        assert_eq!(
            leynet_network_create(&opts, &mut net),
            LeyNetStatus::Configuration
        );
        let msg = CStr::from_ptr(leynet_last_error()).to_str().unwrap();
        assert!(msg.contains("unknown_setting"), "unexpected detail: {msg}");

        // Wrong struct size gives a clear error.
        let mut bad_size = opts;
        bad_size.size = 1;
        assert_eq!(
            leynet_network_create(&bad_size, &mut net),
            LeyNetStatus::InvalidArgument
        );
        assert!(
            CStr::from_ptr(leynet_last_error())
                .to_str()
                .unwrap()
                .contains("size")
        );

        // Success clears last_error, and leynet_network_shutdown is idempotent.
        let mut good = opts;
        good.config_json = ptr::null();
        assert_eq!(leynet_network_create(&good, &mut net), LeyNetStatus::Ok);
        assert_eq!(CStr::from_ptr(leynet_last_error()).to_str().unwrap(), "");

        // Invalid invitation must never leak the raw secret string into last_error.
        let bogus_code = CString::new("lyn1/meet.example.com/secret98765432").unwrap();
        let mut peer: *mut c_char = ptr::null_mut();
        assert_eq!(
            leynet_network_pair(net, bogus_code.as_ptr(), &mut peer),
            LeyNetStatus::Authentication
        );
        let detail = CStr::from_ptr(leynet_last_error()).to_str().unwrap();
        assert!(!detail.is_empty() && !detail.contains("98765432"));

        assert_eq!(leynet_network_shutdown(net), LeyNetStatus::Ok);
        assert_eq!(leynet_network_shutdown(net), LeyNetStatus::Ok);
        assert_eq!(CStr::from_ptr(leynet_last_error()).to_str().unwrap(), "");
        leynet_network_free(net);

        // Verify LeyNetNetworkIo lifecycle and retain/release accounting.
        unsafe extern "C" fn io_retain(ctx: *mut c_void) {
            unsafe { &*(ctx as *const AtomicUsize) }.fetch_add(1, Ordering::SeqCst);
        }
        unsafe extern "C" fn io_release(ctx: *mut c_void) {
            unsafe { &*(ctx as *const AtomicUsize) }.fetch_sub(1, Ordering::SeqCst);
        }
        unsafe extern "C" fn io_valid(_ctx: *mut c_void) -> bool {
            true
        }
        unsafe extern "C" fn io_resolve(
            _ctx: *mut c_void,
            _host: *const c_char,
            port: u16,
            out: *mut c_char,
            cap: usize,
        ) -> i64 {
            let text = format!("127.0.0.1:{port}\n");
            if text.len() > cap {
                return -1;
            }
            unsafe { ptr::copy_nonoverlapping(text.as_ptr(), out.cast(), text.len()) };
            text.len() as i64
        }
        unsafe extern "C" fn io_bind_udp(_ctx: *mut c_void, _addr: *const c_char) -> isize {
            -1
        }
        unsafe extern "C" fn io_connect_tcp(
            _ctx: *mut c_void,
            _addr: *const c_char,
            _ms: u32,
        ) -> isize {
            -1
        }
        let refs = Box::new(AtomicUsize::new(0));
        let io = LeyNetNetworkIo {
            size: size_of::<LeyNetNetworkIo>(),
            context: (&*refs as *const AtomicUsize).cast_mut().cast(),
            retain: Some(io_retain),
            release: Some(io_release),
            valid: Some(io_valid),
            resolve: Some(io_resolve),
            bind_udp: Some(io_bind_udp),
            connect_tcp: Some(io_connect_tcp),
            local_ipv4: None,
            local_ipv6: None,
        };
        let mut io_opts = good;
        io_opts.network_io = &io;
        let mut io_net: *mut LeyNetNetwork = ptr::null_mut();
        assert_eq!(
            leynet_network_create(&io_opts, &mut io_net),
            LeyNetStatus::Ok
        );
        assert_eq!(refs.load(Ordering::SeqCst), 1);
        assert_eq!(leynet_network_migrate(io_net, &io), LeyNetStatus::Ok);
        assert_eq!(refs.load(Ordering::SeqCst), 1);
        assert_eq!(leynet_network_shutdown(io_net), LeyNetStatus::Ok);
        leynet_network_free(io_net);
        assert_eq!(refs.load(Ordering::SeqCst), 0);

        // Stale last_error must never leak across subsequent InvalidArgument or Ok calls.
        assert_eq!(
            leynet_network_create(&opts, &mut net),
            LeyNetStatus::Configuration
        );
        assert!(
            CStr::from_ptr(leynet_last_error())
                .to_str()
                .unwrap()
                .contains("unknown_setting")
        );
        assert_eq!(
            leynet_network_set_on_demand(ptr::null(), 9),
            LeyNetStatus::InvalidArgument
        );
        let err_after_invalid = CStr::from_ptr(leynet_last_error()).to_str().unwrap();
        assert!(!err_after_invalid.contains("unknown_setting"));
        assert!(!err_after_invalid.is_empty());

        let ctrl = leynet_transfer_create();
        assert!(!ctrl.is_null());
        assert_eq!(leynet_transfer_command(ctrl, 0), LeyNetStatus::Ok);
        assert_eq!(CStr::from_ptr(leynet_last_error()).to_str().unwrap(), "");
        leynet_transfer_free(ctrl);
    }
}

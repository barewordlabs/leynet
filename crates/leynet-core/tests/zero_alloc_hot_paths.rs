//! Deterministic zero-allocation hot-path verification and O(1) large-mesh
//! routing regression tests for `leynet-core`.
//!
//! Each hot-path section resets a process-wide counting `#[global_allocator]`
//! and asserts **exact 0 allocations** (`alloc + realloc == 0`) on steady-state
//! wire operations (`LNC1`, `LNE1`, `LNM1` Noise KK seal/open, and idle ticks).
#![cfg(feature = "channel")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use leynet_core::channel::named::{Binding, Channel, ChannelKind, MAX_MESSAGE, Output, Step};
use leynet_core::channel::routed::{Datagram as RoutedDatagram, Exchange, MAX_ENCODED_PACKET};
use leynet_core::channel::{
    AppScope, ChannelEvent, ChannelFrame, ChannelFrameRef, ChannelProfile, ChannelSession,
    ChannelStepEvent, FLAG_FIN_MESSAGE, FrameKind, HEADER_LEN, MAX_ENCODED_FRAME,
    MAX_FRAME_PAYLOAD, VERSION,
};
use leynet_core::config::MeshConfig;
use leynet_core::identity::{Identity, format_contact_card};
use leynet_core::mesh::{Access, Action, Contact, DATAGRAM, Layer, Mesh, ReceivedAction};

struct CountingAlloc;

thread_local! {
    static TRACK_THIS_THREAD: Cell<bool> = const { Cell::new(false) };
}

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static REALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
/// Serialize allocator-counting tests so parallel test threads never perturb counts.
static ALLOC_TEST_GUARD: Mutex<()> = Mutex::new(());

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[inline]
fn tracking_active() -> bool {
    TRACK_THIS_THREAD.try_with(Cell::get).unwrap_or(false)
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if tracking_active() {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if tracking_active() {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if tracking_active() {
            REALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn measure_allocs<F: FnOnce()>(f: F) -> (u64, u64, u64) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            let _ = TRACK_THIS_THREAD.try_with(|c| c.set(false));
        }
    }
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    REALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    TRACK_THIS_THREAD.with(|c| c.set(true));
    let _reset = Reset;
    f();
    drop(_reset);
    (
        ALLOC_COUNT.load(Ordering::SeqCst),
        REALLOC_COUNT.load(Ordering::SeqCst),
        ALLOC_BYTES.load(Ordering::SeqCst),
    )
}

fn deterministic_identity(seed: u32) -> Identity {
    let mut secret = [0u8; 32];
    for (i, chunk) in secret.chunks_exact_mut(4).enumerate() {
        let mixed = seed
            .wrapping_mul(0x9E37_79B9)
            .wrapping_add((i as u32).wrapping_mul(0x85EB_CA6B))
            ^ 0xC2B2_AE35;
        chunk.copy_from_slice(&mixed.to_be_bytes());
    }
    Identity::from_secret(secret).expect("valid deterministic secret")
}

fn pair_direct_meshes(
    seed_a: u32,
    seed_b: u32,
    now: Instant,
) -> (Identity, Identity, Mesh, Mesh, SocketAddr, SocketAddr) {
    let id_a = deterministic_identity(seed_a);
    let id_b = deterministic_identity(seed_b);
    let addr_a: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:42002".parse().unwrap();

    let contact_b = Contact {
        name: "peer-b".into(),
        card: format_contact_card(&id_b.public_key()),
        access: Access::Full,
        automatic: false,
        endpoint: Some(addr_b),
        via: None,
        meet: None,
    };
    let contact_a = Contact {
        name: "peer-a".into(),
        card: format_contact_card(&id_a.public_key()),
        access: Access::Full,
        automatic: false,
        endpoint: Some(addr_a),
        via: None,
        meet: None,
    };

    let mut mesh_a = Mesh::new(
        deterministic_identity(seed_a),
        vec![contact_b],
        MeshConfig::default(),
    )
    .unwrap();
    let mut mesh_b = Mesh::new(
        deterministic_identity(seed_b),
        vec![contact_a],
        MeshConfig::default(),
    )
    .unwrap();

    for d in mesh_a.tick(now) {
        if let Action::Send(reply) = mesh_b.receive(addr_a, &d.1, now).unwrap() {
            mesh_a.receive(addr_b, &reply.1, now).unwrap();
        }
    }
    for d in mesh_b.tick(now) {
        if let Action::Send(reply) = mesh_a.receive(addr_b, &d.1, now).unwrap() {
            mesh_b.receive(addr_a, &reply.1, now).unwrap();
        }
    }
    let t1 = now + Duration::from_secs(1);
    for d in mesh_a.tick(t1) {
        mesh_b.receive(addr_a, &d.1, t1).unwrap();
    }
    for d in mesh_b.tick(t1) {
        mesh_a.receive(addr_b, &d.1, t1).unwrap();
    }
    assert!(mesh_a.is_peer_live(id_b.id, t1));
    assert!(mesh_b.is_peer_live(id_a.id, t1));
    (id_a, id_b, mesh_a, mesh_b, addr_a, addr_b)
}

#[test]
fn channel_frame_and_routed_hot_paths_are_strictly_zero_alloc() {
    let _guard = ALLOC_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let payload = [0xA5u8; MAX_FRAME_PAYLOAD];
    let frame_ref = ChannelFrameRef {
        version: VERSION,
        kind: FrameKind::Data,
        flags: FLAG_FIN_MESSAGE,
        channel_id: 99,
        stream_id: 1,
        seq: 42,
        ack_seq: 41,
        credit: 256,
        payload: &payload,
    };
    let owned_frame = frame_ref.to_owned();
    let mut wire_buf = Vec::with_capacity(MAX_ENCODED_FRAME);

    // Pair an LNE1 Exchange so encode_frame_into is active.
    let now = Instant::now();
    let route = [7u8; 16];
    let mut ex_a = Exchange::new(route).unwrap();
    let mut ex_b = Exchange::new(route).unwrap();
    let hello_a = ex_a.poll(now).unwrap();
    let leynet_core::channel::routed::Event::Reply(reply_b) = ex_b.receive(&hello_a, now).unwrap()
    else {
        panic!("expected reply");
    };
    let leynet_core::channel::routed::Event::Established(confirm_a) =
        ex_a.receive(&reply_b, now).unwrap()
    else {
        panic!("expected established");
    };
    let leynet_core::channel::routed::Event::Established(_) =
        ex_b.receive(&confirm_a, now).unwrap()
    else {
        panic!("expected established on b");
    };

    let mut routed_buf = [0u8; MAX_ENCODED_PACKET];
    let mut dgram_buf = [0u8; 20 + MAX_FRAME_PAYLOAD];

    let (allocs, reallocs, bytes) = measure_allocs(|| {
        for _ in 0..200 {
            frame_ref.encode_into(&mut wire_buf).unwrap();
            let decoded = ChannelFrameRef::decode(&wire_buf).unwrap();
            assert_eq!(decoded, frame_ref);

            owned_frame.encode_into(&mut wire_buf).unwrap();
            let n = ex_a.encode_frame_into(&wire_buf, &mut routed_buf).unwrap();
            let leynet_core::channel::routed::Event::Frame(inner) =
                ex_b.receive(&routed_buf[..n], now).unwrap()
            else {
                panic!("expected frame");
            };
            assert_eq!(inner, wire_buf.as_slice());

            let dn = RoutedDatagram {
                sequence: 1,
                expires_ms: 0,
                payload: &payload[..512],
            }
            .encode_to_slice(&mut dgram_buf)
            .unwrap();
            let dd = RoutedDatagram::decode(&dgram_buf[..dn]).unwrap();
            assert_eq!(dd.payload.len(), 512);
        }
    });
    assert_eq!(
        (allocs, reallocs, bytes),
        (0, 0, 0),
        "LNC1/LNE1 hot path must perform zero heap allocations"
    );
}

#[test]
fn channel_ack_and_sack_processing_is_strictly_zero_alloc() {
    let _guard = ALLOC_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    let scope = AppScope::try_new(3).unwrap();
    let profile = ChannelProfile {
        max_message_bytes: 65536,
        initial_credit: 64,
        max_outbound_queue: 256,
        retransmit_interval: Duration::from_millis(250),
        max_retransmits: 8,
    };
    let peer_a = deterministic_identity(11).id;
    let peer_b = deterministic_identity(12).id;
    let mut sender = ChannelSession::new(peer_b, scope, 1, 77, profile)
        .unwrap()
        .with_congestion_control();
    let mut receiver = ChannelSession::new(peer_a, scope, 1, 77, profile)
        .unwrap()
        .with_congestion_control();

    let open = sender.open_frame().unwrap();
    let ChannelEvent::Opened { ack_frame } = receiver.receive_frame(&open, 1, now).unwrap() else {
        panic!("expected Opened");
    };
    sender.receive_frame(&ack_frame, 1, now).unwrap();

    // Grow CUBIC cwnd past 6 with two tiny acknowledged messages so all 6
    // fragments of the next message enter inflight together.
    for _ in 0..2 {
        let warmup = sender.send_message(1, b"w", false, now).unwrap();
        let ChannelEvent::Messages { ack_frame, .. } =
            receiver.receive_frame(&warmup[0], 1, now).unwrap()
        else {
            panic!("expected warmup message");
        };
        sender.receive_frame(&ack_frame, 1, now).unwrap();
    }

    // Send 6 frames (seq 3..=8); deliver seq 4, 5, 6, 7 out of order (gap at seq 3)!
    let frames = sender
        .send_message(1, &[0x42u8; MAX_FRAME_PAYLOAD * 5 + 10], false, now)
        .unwrap();
    assert_eq!(frames.len(), 6);
    for f in &frames[1..5] {
        receiver.receive_frame(f, 1, now).unwrap();
    }

    let mut ack_buf = Vec::with_capacity(HEADER_LEN + 128);
    let mut out_seqs = Vec::with_capacity(32);

    // Build populated SACK ACK and process it on sender via receive_frame_step: ZERO allocs!
    let (allocs, reallocs, bytes) = measure_allocs(|| {
        receiver.build_ack_frame_into(&mut ack_buf).unwrap();
        let decoded = ChannelFrameRef::decode(&ack_buf).unwrap();
        assert_eq!(decoded.kind, FrameKind::Ack);
        let ev = sender
            .receive_frame_step(decoded, 1, now + Duration::from_millis(20), &mut out_seqs)
            .unwrap();
        assert_eq!(ev, ChannelStepEvent::Acked);
    });
    assert_eq!(
        (allocs, reallocs, bytes),
        (0, 0, 0),
        "SACK build + receive_frame_step must perform zero heap allocations"
    );
    // Fast-retransmit must have spotted the gap at seq 3 (3+ SACKed frames after seq 3)!
    assert_eq!(out_seqs, vec![(3, frames[0].len())]);
    assert_eq!(sender.fast_retransmits(), 1);

    // Now deliver seq 1 and seq 6, then verify clean cumulative ACK via receive_frame is ZERO allocs!
    receiver.receive_frame(&frames[0], 1, now).unwrap();
    receiver.receive_frame(&frames[5], 1, now).unwrap();
    receiver.build_ack_frame_into(&mut ack_buf).unwrap();

    let (allocs, reallocs, bytes) = measure_allocs(|| {
        let ev = sender
            .receive_frame(&ack_buf, 1, now + Duration::from_millis(40))
            .unwrap();
        assert_eq!(ev, ChannelEvent::OutboundReady { frames: Vec::new() });
    });
    assert_eq!(
        (allocs, reallocs, bytes),
        (0, 0, 0),
        "Cumulative ACK receive_frame must perform zero heap allocations"
    );
}

#[test]
fn noise_kk_seal_and_receive_into_are_strictly_zero_alloc_direct_and_relayed() {
    let _guard = ALLOC_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    let (id_a, id_b, mut mesh_a, mut mesh_b, addr_a, addr_b) = pair_direct_meshes(21, 22, now);
    let t1 = now + Duration::from_secs(2);
    let scope = AppScope::try_new(9).unwrap();
    mesh_a.grant_app_scope(id_b.id, scope).unwrap();
    mesh_b.grant_app_scope(id_a.id, scope).unwrap();

    let frame = ChannelFrame {
        version: VERSION,
        kind: FrameKind::Data,
        flags: FLAG_FIN_MESSAGE,
        channel_id: 1,
        stream_id: 1,
        seq: 1,
        ack_seq: 0,
        credit: 32,
        payload: vec![0x7Eu8; 1024],
    }
    .encode()
    .unwrap();

    let mut wire_buf = [0u8; DATAGRAM];
    let mut recv_buf = Vec::with_capacity(DATAGRAM);

    let (allocs, reallocs, bytes) = measure_allocs(|| {
        for _ in 0..500 {
            let (dest, rev, len) = mesh_a
                .send_channel_frame_into(id_b.id, scope, &frame, t1, &mut wire_buf)
                .unwrap();
            assert_eq!(dest, addr_b);
            assert_eq!(rev, 0);
            let act = mesh_b
                .receive_into(addr_a, &wire_buf[..len], t1, &mut recv_buf)
                .unwrap();
            assert_eq!(
                act,
                ReceivedAction::Channel {
                    from: id_a.id,
                    scope,
                    path_revision: 0,
                }
            );
            assert_eq!(recv_buf, frame);
        }
    });
    assert_eq!(
        (allocs, reallocs, bytes),
        (0, 0, 0),
        "Noise KK send_channel_frame_into + receive_into must perform zero heap allocations"
    );

    // Also prove 1-hop relayed (`via`) send_channel_frame_into is strictly zero-alloc!
    let id_r = deterministic_identity(30);
    let id_x = deterministic_identity(31);
    let id_y = deterministic_identity(32);
    let addr_r: SocketAddr = "127.0.0.1:42030".parse().unwrap();
    let addr_x: SocketAddr = "127.0.0.1:42031".parse().unwrap();
    let addr_y: SocketAddr = "127.0.0.1:42032".parse().unwrap();
    let relay_cfg = MeshConfig {
        relay: true,
        ..Default::default()
    };
    let mut mesh_r = Mesh::new(
        deterministic_identity(30),
        vec![
            Contact {
                name: "x".into(),
                card: format_contact_card(&id_x.public_key()),
                access: Access::Full,
                automatic: false,
                endpoint: Some(addr_x),
                via: None,
                meet: None,
            },
            Contact {
                name: "y".into(),
                card: format_contact_card(&id_y.public_key()),
                access: Access::Full,
                automatic: false,
                endpoint: Some(addr_y),
                via: None,
                meet: None,
            },
        ],
        relay_cfg,
    )
    .unwrap();
    let mut mesh_x = Mesh::new(
        deterministic_identity(31),
        vec![
            Contact {
                name: "r".into(),
                card: format_contact_card(&id_r.public_key()),
                access: Access::Full,
                automatic: false,
                endpoint: Some(addr_r),
                via: None,
                meet: None,
            },
            Contact {
                name: "y".into(),
                card: format_contact_card(&id_y.public_key()),
                access: Access::Full,
                automatic: false,
                endpoint: None,
                via: Some(id_r.id.text()),
                meet: None,
            },
        ],
        MeshConfig::default(),
    )
    .unwrap();
    let mut mesh_y = Mesh::new(
        deterministic_identity(32),
        vec![
            Contact {
                name: "r".into(),
                card: format_contact_card(&id_r.public_key()),
                access: Access::Full,
                automatic: false,
                endpoint: Some(addr_r),
                via: None,
                meet: None,
            },
            Contact {
                name: "x".into(),
                card: format_contact_card(&id_x.public_key()),
                access: Access::Full,
                automatic: false,
                endpoint: None,
                via: Some(id_r.id.text()),
                meet: None,
            },
        ],
        MeshConfig::default(),
    )
    .unwrap();

    // Drive handshake rounds through the relay until x <-> y are mutually live.
    let mut tr = now;
    for _ in 0..20 {
        let mut queue = Vec::new();
        for d in mesh_r.tick(tr) {
            queue.push((addr_r, d));
        }
        for d in mesh_x.tick(tr) {
            queue.push((addr_x, d));
        }
        for d in mesh_y.tick(tr) {
            queue.push((addr_y, d));
        }
        while let Some((src, d)) = queue.pop() {
            let act = if d.0 == addr_r {
                mesh_r.receive(src, &d.1, tr)
            } else if d.0 == addr_x {
                mesh_x.receive(src, &d.1, tr)
            } else {
                mesh_y.receive(src, &d.1, tr)
            };
            if let Ok(Action::Send(next)) = act {
                queue.push((d.0, next));
            }
        }
        if mesh_x.is_peer_live(id_y.id, tr) && mesh_y.is_peer_live(id_x.id, tr) {
            break;
        }
        tr += Duration::from_millis(500);
    }
    assert!(mesh_x.is_peer_live(id_y.id, tr));
    assert!(mesh_y.is_peer_live(id_x.id, tr));
    mesh_x.grant_app_scope(id_y.id, scope).unwrap();
    mesh_y.grant_app_scope(id_x.id, scope).unwrap();

    let mut relay_buf = Vec::with_capacity(DATAGRAM);
    let (allocs, reallocs, bytes) = measure_allocs(|| {
        for _ in 0..100 {
            let (dest, _, len) = mesh_x
                .send_channel_frame_into(id_y.id, scope, &frame, tr, &mut wire_buf)
                .unwrap();
            assert_eq!(dest, addr_r);
            let ReceivedAction::Send(packet) = mesh_r
                .receive_into(addr_x, &wire_buf[..len], tr, &mut relay_buf)
                .unwrap()
            else {
                panic!("missing forwarded packet")
            };
            assert_eq!(packet.0, addr_y);
            assert!(relay_buf.is_empty());
            let delivered = mesh_y
                .receive_into(addr_r, &packet.1, tr, &mut recv_buf)
                .unwrap();
            assert!(matches!(delivered, ReceivedAction::Channel { from, .. } if from == id_x.id));
            assert_eq!(recv_buf, frame);
            relay_buf = packet.1;
        }
    });
    assert_eq!(
        (allocs, reallocs, bytes),
        (0, 0, 0),
        "Relayed 1-hop Noise KK send_channel_frame_into must perform zero heap allocations"
    );
}

#[test]
fn large_mesh_o1_unicast_routing_idle_tick_zero_alloc_and_churn_consistency() {
    let _guard = ALLOC_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    let id_a = deterministic_identity(100);
    let id_b = deterministic_identity(101);
    let id_c = deterministic_identity(102);
    let addr_a: SocketAddr = "127.0.0.1:43001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:43002".parse().unwrap();
    let addr_c: SocketAddr = "127.0.0.1:43003".parse().unwrap();
    let plan = MeshConfig::default().address_plan;

    let mut contacts = Vec::with_capacity(1500);
    let mut used_v4 = HashSet::from([plan.ipv4_of(id_a.id), plan.ipv4_of(id_b.id)]);
    let mut used_mac = HashSet::from([plan.mac_of(id_a.id), plan.mac_of(id_b.id)]);
    contacts.push(Contact {
        name: "peer-b".into(),
        card: format_contact_card(&id_b.public_key()),
        access: Access::Full,
        automatic: false,
        endpoint: Some(addr_b),
        via: None,
        meet: None,
    });
    let mut seed = 1000u32;
    while contacts.len() < 1500 {
        let id = deterministic_identity(seed);
        seed += 1;
        let v4 = plan.ipv4_of(id.id);
        let mac = plan.mac_of(id.id);
        if id.id == id_c.id
            || v4 == plan.ipv4_of(id_c.id)
            || mac == plan.mac_of(id_c.id)
            || !used_v4.insert(v4)
            || !used_mac.insert(mac)
        {
            continue;
        }
        contacts.push(Contact {
            name: format!("node-{seed}"),
            card: format_contact_card(&id.public_key()),
            access: Access::Full,
            automatic: false,
            endpoint: Some(SocketAddr::from((
                [198, 51, 100, (seed % 250 + 1) as u8],
                40000 + (seed % 10000) as u16,
            ))),
            via: None,
            meet: None,
        });
    }

    let mut mesh_a =
        Mesh::new(deterministic_identity(100), contacts, MeshConfig::default()).unwrap();
    let mut mesh_b = Mesh::new(
        deterministic_identity(101),
        vec![Contact {
            name: "peer-a".into(),
            card: format_contact_card(&id_a.public_key()),
            access: Access::Full,
            automatic: false,
            endpoint: Some(addr_a),
            via: None,
            meet: None,
        }],
        MeshConfig::default(),
    )
    .unwrap();

    for d in mesh_a.tick(now) {
        if d.0 == addr_b
            && let Action::Send(reply) = mesh_b.receive(addr_a, &d.1, now).unwrap()
        {
            mesh_a.receive(addr_b, &reply.1, now).unwrap();
        }
    }
    for d in mesh_b.tick(now) {
        if let Action::Send(reply) = mesh_a.receive(addr_b, &d.1, now).unwrap() {
            mesh_b.receive(addr_a, &reply.1, now).unwrap();
        }
    }
    let t1 = now + Duration::from_secs(1);
    for d in mesh_a.tick(t1) {
        if d.0 == addr_b {
            mesh_b.receive(addr_a, &d.1, t1).unwrap();
        }
    }
    for d in mesh_b.tick(t1) {
        mesh_a.receive(addr_b, &d.1, t1).unwrap();
    }

    // Idle tick across all 1,500 peers must perform ZERO heap allocations!
    let t_idle = t1 + Duration::from_millis(50);
    let (allocs, reallocs, bytes) = measure_allocs(|| {
        let out = mesh_a.tick(t_idle);
        assert!(out.is_empty());
    });
    assert_eq!(
        (allocs, reallocs, bytes),
        (0, 0, 0),
        "Idle Mesh::tick across 1,500 peers must perform zero heap allocations"
    );

    // Unicast IPv4, IPv6, and Ethernet routing all hit peer-b via O(1) indexes.
    let mut v4_pkt = vec![0u8; 64];
    v4_pkt[0] = 0x45;
    v4_pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
    v4_pkt[12..16].copy_from_slice(&plan.ipv4_of(id_a.id).octets());
    v4_pkt[16..20].copy_from_slice(&plan.ipv4_of(id_b.id).octets());
    let dgrams = mesh_a.transmit(Layer::Ip, &v4_pkt, t_idle);
    assert_eq!(dgrams.len(), 1);
    assert_eq!(dgrams[0].0, addr_b);
    let Action::Frame(Layer::Ip, got_v4) = mesh_b.receive(addr_a, &dgrams[0].1, t_idle).unwrap()
    else {
        panic!("expected IPv4 frame");
    };
    assert_eq!(got_v4, v4_pkt);

    let mut v6_pkt = vec![0u8; 64];
    v6_pkt[0] = 0x60;
    v6_pkt[4..6].copy_from_slice(&24u16.to_be_bytes());
    v6_pkt[8..24].copy_from_slice(&plan.ipv6_of(id_a.id).octets());
    v6_pkt[24..40].copy_from_slice(&plan.ipv6_of(id_b.id).octets());
    let dgrams = mesh_a.transmit(Layer::Ip, &v6_pkt, t_idle);
    assert_eq!(dgrams.len(), 1);
    let Action::Frame(Layer::Ip, got_v6) = mesh_b.receive(addr_a, &dgrams[0].1, t_idle).unwrap()
    else {
        panic!("expected IPv6 frame");
    };
    assert_eq!(got_v6, v6_pkt);

    let mut eth_pkt = vec![0u8; 60];
    eth_pkt[..6].copy_from_slice(&plan.mac_of(id_b.id));
    eth_pkt[6..12].copy_from_slice(&plan.mac_of(id_a.id));
    eth_pkt[12..14].copy_from_slice(&[0x88, 0xb5]); // non-IP custom EtherType
    let dgrams = mesh_a.transmit(Layer::Ethernet, &eth_pkt, t_idle);
    assert_eq!(dgrams.len(), 1);
    let Action::Frame(Layer::Ethernet, got_eth) =
        mesh_b.receive(addr_a, &dgrams[0].1, t_idle).unwrap()
    else {
        panic!("expected Ethernet frame");
    };
    assert_eq!(got_eth, eth_pkt);

    // Negative lookalike cases: unknown destination IP, spoofed source IP, truncated packet.
    let mut unknown_v4 = v4_pkt.clone();
    unknown_v4[16..20].copy_from_slice(&plan.ipv4_of(id_c.id).octets());
    assert!(mesh_a.transmit(Layer::Ip, &unknown_v4, t_idle).is_empty());

    let mut spoofed_src = v4_pkt.clone();
    spoofed_src[12..16].copy_from_slice(&plan.ipv4_of(id_b.id).octets());
    assert!(mesh_a.transmit(Layer::Ip, &spoofed_src, t_idle).is_empty());
    assert!(mesh_a.transmit(Layer::Ip, &v4_pkt[..10], t_idle).is_empty());
    assert!(
        mesh_a
            .transmit(Layer::Ethernet, &eth_pkt[..10], t_idle)
            .is_empty()
    );

    // Broadcast IPv4 still reaches live peers via multicast/broadcast path.
    let mut bcast_v4 = v4_pkt.clone();
    bcast_v4[16..20].copy_from_slice(&plan.ipv4_broadcast().octets());
    assert_eq!(mesh_a.transmit(Layer::Ip, &bcast_v4, t_idle).len(), 1);

    // Dynamic churn: upsert id_c, then remove id_b -> index stays fail-closed!
    mesh_a
        .upsert_contact(Contact {
            name: "peer-c".into(),
            card: format_contact_card(&id_c.public_key()),
            access: Access::Full,
            automatic: false,
            endpoint: Some(addr_c),
            via: None,
            meet: None,
        })
        .unwrap();
    assert!(mesh_a.remove_contact(id_b.id).unwrap());
    assert!(mesh_a.transmit(Layer::Ip, &v4_pkt, t_idle).is_empty());
    assert!(mesh_a.transmit(Layer::Ip, &v6_pkt, t_idle).is_empty());
    assert!(
        mesh_a
            .transmit(Layer::Ethernet, &eth_pkt, t_idle)
            .is_empty()
    );
}

/// A whole message, from the sender's queue to the receiver's hands. The only
/// buffer that a steady stream needs is the one the receiver keeps.
#[test]
fn a_steady_stream_allocates_only_the_delivered_messages() {
    let _guard = ALLOC_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    let scope = AppScope::try_new(3).unwrap();
    let profile = ChannelProfile {
        max_message_bytes: 65536,
        initial_credit: 256,
        max_outbound_queue: 512,
        retransmit_interval: Duration::from_millis(250),
        max_retransmits: 8,
    };
    let peers = [deterministic_identity(41).id, deterministic_identity(42).id];
    let session = |peer| {
        ChannelSession::new(peer, scope, 1, 78, profile)
            .unwrap()
            .with_congestion_control()
    };
    let (mut sender, mut receiver) = (session(peers[1]), session(peers[0]));
    let open = sender.open_frame().unwrap();
    let ChannelEvent::Opened { ack_frame } = receiver.receive_frame(&open, 1, now).unwrap() else {
        panic!("expected Opened");
    };
    sender.receive_frame(&ack_frame, 1, now).unwrap();

    let message = vec![0x5A; 65536];
    let mut wire = Vec::with_capacity(MAX_ENCODED_FRAME);
    let mut ack = Vec::with_capacity(HEADER_LEN + 128);
    let mut ready = Vec::with_capacity(512);
    let mut unused = Vec::with_capacity(8);
    let mut deliver = |count: usize| {
        let mut delivered = 0;
        for _ in 0..count {
            sender
                .enqueue_message_seqs(1, &message, false, now, &mut ready)
                .unwrap();
            while !ready.is_empty() {
                let mut batch = std::mem::take(&mut ready);
                for (seq, len) in batch.drain(..) {
                    wire.clear();
                    wire.extend_from_slice(sender.take_for_transmit(seq, now).unwrap());
                    assert_eq!(wire.len(), len);
                    let frame = ChannelFrameRef::decode(&wire).unwrap();
                    let step = receiver.receive_frame_step(frame, 1, now, &mut unused);
                    let ChannelStepEvent::Data { messages } = step.unwrap() else {
                        panic!("expected Data");
                    };
                    for done in messages {
                        assert_eq!(done.payload, message);
                        delivered += 1;
                    }
                }
                ready = batch;
                receiver.build_ack_frame_into(&mut ack).unwrap();
                let frame = ChannelFrameRef::decode(&ack).unwrap();
                sender
                    .receive_frame_step(frame, 1, now, &mut ready)
                    .unwrap();
            }
        }
        assert_eq!(delivered, count);
    };
    deliver(8);
    let (allocs, reallocs, bytes) = measure_allocs(|| deliver(50));
    // The message itself, the list it arrives in and its open assembly.
    assert!(
        reallocs == 0 && allocs <= 50 * 3 && bytes < 50 * (65536 + 1024),
        "{allocs} allocations, {reallocs} reallocations, {bytes} bytes for 50 messages"
    );
}

/// Two ends of a named channel, and the packets that one step leaves behind.
struct NamedPair {
    ends: [Channel; 2],
    out: Output,
    packet: [u8; MAX_ENCODED_PACKET],
    now: Instant,
}

impl NamedPair {
    fn ready(kind: ChannelKind) -> Self {
        let ids = [deterministic_identity(51).id, deterministic_identity(52).id];
        let binding = Binding::new(kind, "documents", None).unwrap();
        let end = |at: usize| {
            Channel::new(ids[at], ids[1 - at], 1, binding.clone(), 1024, false).unwrap()
        };
        let mut pair = Self {
            ends: [end(0), end(1)],
            out: Output::default(),
            packet: [0; MAX_ENCODED_PACKET],
            now: Instant::now(),
        };
        for _ in 0..4 {
            for from in 0..2 {
                if let Some(hello) = pair.ends[from].probe(pair.now) {
                    pair.settle(1 - from, hello);
                }
                if let Some(open) = pair.ends[from].tick(pair.now, &mut pair.out).unwrap() {
                    pair.settle(1 - from, open);
                }
            }
            pair.now += Duration::from_millis(300);
        }
        assert!(pair.ends.iter().all(Channel::ready));
        pair
    }

    /// Passes a packet on, with every answer to it.
    fn settle(&mut self, to: usize, packet: Vec<u8>) {
        let mut flying = std::collections::VecDeque::from([(to, packet)]);
        while let Some((to, packet)) = flying.pop_front() {
            let end = &mut self.ends[to];
            let step = end.receive(&packet, 1, self.now, || Ok(0), 1024, &mut self.out);
            match step.unwrap() {
                Step::Reply(reply) | Step::Paired(reply) => flying.push_back((1 - to, reply)),
                Step::Frame { acknowledge, .. } => {
                    if acknowledge {
                        let length = end.acknowledge_into(&mut self.packet).unwrap();
                        flying.push_back((1 - to, self.packet[..length].to_vec()));
                    }
                    for (sequence, _) in self.out.frames.drain(..) {
                        let length = end.transmit_into(sequence, self.now, &mut self.packet);
                        let length = length.unwrap().unwrap();
                        flying.push_back((1 - to, self.packet[..length].to_vec()));
                    }
                }
                _ => {}
            }
        }
    }
}

#[test]
fn a_named_channel_allocates_only_the_delivered_messages() {
    let _guard = ALLOC_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut pair = NamedPair::ready(ChannelKind::Messages);
    let message = vec![0x5A; MAX_MESSAGE];
    let mut ready = Vec::with_capacity(2048);
    let mut deliver = |count: usize, reorder: bool| {
        let now = pair.now;
        let [sender, receiver] = &mut pair.ends;
        let (out, packet) = (&mut pair.out, &mut pair.packet);
        let mut delivered = 0;
        let mut received = 0;
        for _ in 0..count {
            sender.send(1, &message, now, out).unwrap();
            ready.append(&mut out.frames);
            if !reorder {
                ready.reverse();
            }
            while let Some((sequence, _)) = ready.pop() {
                let length = sender.transmit_into(sequence, now, packet).unwrap();
                let step = receiver.receive(
                    &packet[..length.unwrap()],
                    1,
                    now,
                    || Ok(0),
                    usize::MAX,
                    out,
                );
                assert!(matches!(
                    step,
                    Ok(Step::Frame {
                        acknowledge: true,
                        ..
                    })
                ));
                for done in out.messages.drain(..) {
                    assert_eq!(done.payload, message);
                    received += 1;
                }
                let length = receiver.acknowledge_into(packet).unwrap();
                let step = sender.receive(&packet[..length], 1, now, || Ok(0), usize::MAX, out);
                let Ok(Step::Frame {
                    delivered: done, ..
                }) = step
                else {
                    panic!("expected an acknowledgement");
                };
                delivered += done;
                ready.append(&mut out.frames);
                // After the initial packet, deliver the rest in order.
                ready.sort_unstable_by(|a, b| b.cmp(a));
            }
        }
        assert_eq!((received, delivered, sender.uncertain()), (count, count, 0));
    };
    deliver(8, false);
    assert_eq!(
        measure_allocs(|| deliver(50, false)),
        (50, 0, 50 * MAX_MESSAGE as u64),
        "only the owned payload should allocate in order"
    );
    deliver(8, true);
    let (allocs, reallocs, bytes) = measure_allocs(|| deliver(50, true));
    let tail = MAX_MESSAGE % MAX_FRAME_PAYLOAD;
    assert!(
        reallocs == 0 && allocs <= 100 && bytes <= 50 * (MAX_MESSAGE + tail) as u64,
        "{allocs} allocations, {reallocs} reallocations, {bytes} bytes for 50 reordered messages"
    );
}

#[test]
fn refused_envelopes_allocate_nothing() {
    let _guard = ALLOC_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut pair = NamedPair::ready(ChannelKind::Messages);
    pair.ends[0]
        .send(1, b"a real message", pair.now, &mut pair.out)
        .unwrap();
    let (sequence, _) = pair.out.frames[0];
    let length = pair.ends[0]
        .transmit_into(sequence, pair.now, &mut pair.packet)
        .unwrap()
        .unwrap();
    let valid = pair.packet[..length].to_vec();
    let change = |at: usize, with: &[u8]| {
        let mut packet = valid.clone();
        packet[at..at + with.len()].copy_from_slice(with);
        packet
    };
    let longer = |by: usize| [valid.as_slice(), &vec![0; by]].concat();
    let mut hostile: Vec<Vec<u8>> = (0..36 + HEADER_LEN)
        .filter(|&length| length != 36 && length != 37)
        .map(|length| valid[..length].to_vec())
        .collect();
    hostile.extend([
        change(0, b"LNE2"),
        change(20, &[0; 8]),                 // no source
        change(28, &[0; 8]),                 // an opening with a body
        change(36, b"LNC2"),                 // an unknown body
        change(36, b"LND1\0\0\0\0\0\0\0\0"), // an update without a number
        change(40, &[2]),                    // another version
        change(41, &[7]),                    // an unknown kind
        change(42, &[0x80]),                 // a reserved flag
        longer(MAX_ENCODED_PACKET - length + 1),
        longer(65536),
        longer(1 << 20),
    ]);
    let (other_name, other_open) = (change(4, &[7; 16]), change(28, &[7; 8]));
    let (receiver, out, now) = (&mut pair.ends[1], &mut pair.out, pair.now);
    let (allocs, reallocs, bytes) = measure_allocs(|| {
        for packet in &hostile {
            let step = receiver.receive(packet, 1, now, || Ok(0), 1024, out);
            assert!(step.is_err());
        }
        // Another name, another path, and a frame of an open that is over.
        assert!(
            receiver
                .receive(&other_name, 1, now, || Ok(0), 1024, out)
                .is_err()
        );
        assert!(
            receiver
                .receive(&valid, 2, now, || Ok(0), 1024, out)
                .is_err()
        );
        let step = receiver.receive(&other_open, 1, now, || Ok(0), 1024, out);
        assert!(matches!(step, Ok(Step::Ignored)));
    });
    assert_eq!((allocs, reallocs, bytes), (0, 0, 0));
    // None of it did any harm.
    let step = receiver.receive(&valid, 1, now, || Ok(0), 1024, out);
    assert!(matches!(
        step,
        Ok(Step::Frame {
            acknowledge: true,
            ..
        })
    ));
    assert_eq!(out.messages[0].payload, b"a real message");
}

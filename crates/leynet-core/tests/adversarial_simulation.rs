//! Deterministic multi-seed adversarial simulation, state-machine property
//! tests, and wire-decoder fuzz sweeps for the sans-I/O `leynet-core` stack.
//!
//! Every test uses explicit fixed PRNG seeds so any invariant violation is
//! 100% reproducible from its seed and step index.

#[cfg(any(feature = "psk-rpc", feature = "simulation"))]
use std::net::SocketAddr;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use leynet_core::Instant;
#[cfg(any(feature = "channel", feature = "simulation"))]
use leynet_core::config::MeshConfig;
use leynet_core::identity::{Id, Identity, parse_contact_card};
use leynet_core::join::{CODE, Exchange, HELLO, PROOF, Role};
#[cfg(any(feature = "channel", feature = "simulation"))]
use leynet_core::mesh::{Access, Action, Contact, Datagram, Mesh};
use leynet_core::rendezvous::{
    KIND_DATA, KIND_RENDEZVOUS, ROLE_JOINER, ROLE_OFFERER, ROLE_RESERVE, Registration,
    validate_endpoint,
};
use leynet_core::stream_carrier::{
    LinkArbiter, MAX_QUEUED_RECORDS, MAX_STREAM_RECORD_BYTES, STREAM_RECORD_MAGIC,
    StreamRecordCodec, encode_stream_record,
};
use leynet_core::stun;

/// Deterministic SplitMix64 PRNG (test-only, never used for protocol crypto).
#[derive(Clone, Debug)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0xa076_1d64_78bd_642f)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() % (upper as u64)) as usize
        }
    }

    fn range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        lo + (self.next_u64() % (hi_inclusive - lo + 1))
    }

    #[cfg(any(feature = "channel", feature = "simulation"))]
    fn chance(&mut self, num: u64, den: u64) -> bool {
        (self.next_u64() % den) < num
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut i = 0;
        while i < len {
            let v = self.next_u64().to_le_bytes();
            let take = (len - i).min(8);
            out[i..i + take].copy_from_slice(&v[..take]);
            i += take;
        }
        out
    }
}

#[test]
fn wire_decoders_and_stream_codec_adversarial_fuzz_sweep() {
    let mut rng = Rng::new(0x5eed_cafe_0001);
    let source = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 51820);
    let now = Instant::now();

    // 1) Registration, endpoint, contact card, ID, and STUN decoders never panic
    //    and reject mutated / malformed inputs fail-closed.
    let valid_reg = Registration {
        kind: KIND_DATA,
        role: ROLE_OFFERER,
        purpose: 0,
        app_domain: [0x11; 8],
        room: [0x22; 32],
    }
    .encode()
    .unwrap();
    assert!(Registration::decode(&valid_reg).is_ok());

    let nonce = [0x42u8; 12];
    let valid_stun_req = stun::binding_request(nonce);
    let valid_stun_resp = stun::binding_response(&valid_stun_req, source).unwrap();
    assert!(stun::parse_xor_mapped_ipv4(&valid_stun_resp, nonce).is_some());

    let offerer_id = Identity::from_secret([0x31; 32]).unwrap();
    let joiner_id = Identity::from_secret([0x32; 32]).unwrap();
    let offerer_pk = parse_contact_card(&offerer_id.contact()).unwrap();
    let joiner_pk = parse_contact_card(&joiner_id.contact()).unwrap();
    let code = *b"42918273";

    for iter in 0..2048usize {
        let len = rng.usize(300);
        let raw = rng.bytes(len);

        let _ = Registration::decode(&raw);
        let _ = stun::binding_response(&raw, source);
        let _ = stun::parse_xor_mapped_ipv4(&raw, nonce);
        if let Ok(text) = std::str::from_utf8(&raw) {
            let _ = validate_endpoint(text);
            let _ = parse_contact_card(text);
            let _ = Id::parse(text);
        }

        // Mutate a valid registration frame at a random byte: invalid kind/role/magic must fail.
        let mut mut_reg = valid_reg;
        let idx = rng.usize(mut_reg.len());
        mut_reg[idx] ^= (rng.range(1, 255)) as u8;
        if let Ok(decoded) = Registration::decode(&mut_reg) {
            assert!(matches!(decoded.kind, KIND_DATA | KIND_RENDEZVOUS));
            assert!(matches!(
                decoded.role,
                ROLE_OFFERER | ROLE_JOINER | ROLE_RESERVE
            ));
        }

        // Mutate a valid STUN response: wrong nonce/cookie/length must be rejected.
        let mut mut_stun = valid_stun_resp;
        let sidx = rng.usize(mut_stun.len());
        mut_stun[sidx] ^= (rng.range(1, 255)) as u8;
        if sidx < 20 {
            assert!(
                stun::parse_xor_mapped_ipv4(&mut_stun, nonce).is_none(),
                "mutated STUN header byte {sidx} accepted at iter {iter}"
            );
        }

        // Feed arbitrary bytes to SPAKE2 join exchange (periodically, since curve ops are heavier).
        if iter < 64 {
            let (ex, hello) = Exchange::start(Role::Offerer, &code, &offerer_pk, 2).unwrap();
            let mut bad_hello = [0u8; HELLO];
            let rand_bytes = rng.bytes(HELLO);
            bad_hello.copy_from_slice(&rand_bytes);
            if let Ok((conf, _)) = ex.finish(&bad_hello) {
                let mut bad_proof = [0u8; PROOF];
                bad_proof.copy_from_slice(&rng.bytes(PROOF));
                assert!(conf.verify(&bad_proof).is_err());
            }
            // Role reflection (feeding offerer's own hello back) must always fail.
            let (ex2, _) = Exchange::start(Role::Offerer, &code, &offerer_pk, 2).unwrap();
            assert!(ex2.finish(&hello).is_err());

            // Wrong code must always fail proof verification.
            let wrong_code = *b"42918274";
            let (ex_o, h_o) = Exchange::start(Role::Offerer, &code, &offerer_pk, 2).unwrap();
            let (ex_j, h_j) = Exchange::start(Role::Joiner, &wrong_code, &joiner_pk, 2).unwrap();
            let (conf_o, proof_o) = ex_o.finish(&h_j).unwrap();
            let (conf_j, proof_j) = ex_j.finish(&h_o).unwrap();
            assert!(conf_o.verify(&proof_j).is_err());
            assert!(conf_j.verify(&proof_o).is_err());
        }
    }

    // 2) StreamRecordCodec: arbitrary chunk splits, coalescing, oversized rejection,
    //    queue capacity enforcement, idle expiry, and LinkArbiter exclusivity.
    let mut codec = StreamRecordCodec::new(1, 1, now);
    let mut expected_records = Vec::new();
    let mut wire = Vec::new();
    for i in 0..16 {
        let len = (rng.usize(MAX_STREAM_RECORD_BYTES) + 1).min(MAX_STREAM_RECORD_BYTES);
        let rec = rng.bytes(len);
        wire.extend_from_slice(&encode_stream_record(&rec).unwrap());
        expected_records.push(rec);
        assert!(i < MAX_QUEUED_RECORDS);
    }

    // Feed wire bytes with random tiny splits (1..=13 bytes at a time).
    let mut pos = 0;
    while pos < wire.len() {
        let step = (rng.usize(13) + 1).min(wire.len() - pos);
        codec.push_bytes(&wire[pos..pos + step], now).unwrap();
        pos += step;
    }
    for exp in expected_records {
        assert_eq!(codec.pop_inbound().unwrap(), exp);
    }
    assert!(codec.pop_inbound().is_none());

    // Record exceeding MAX_STREAM_RECORD_BYTES (1691) and 0-length record fail closed immediately.
    let mut oversized_hdr = [0u8; 6];
    oversized_hdr[..4].copy_from_slice(STREAM_RECORD_MAGIC);
    oversized_hdr[4..6].copy_from_slice(&((MAX_STREAM_RECORD_BYTES + 1) as u16).to_be_bytes());
    assert!(codec.push_bytes(&oversized_hdr, now).is_err());

    let mut zero_hdr = [0u8; 6];
    zero_hdr[..4].copy_from_slice(STREAM_RECORD_MAGIC);
    assert!(codec.push_bytes(&zero_hdr, now).is_err());

    // Idle expiry discards buffered state cleanly.
    let valid_frame = encode_stream_record(b"hello").unwrap();
    codec.push_bytes(&valid_frame[..4], now).unwrap();
    let expired = now + Duration::from_secs(60);
    assert!(codec.push_bytes(&valid_frame[4..], expired).is_err());
    codec.reset_for_session(2, 2, expired);
    codec.push_bytes(&valid_frame, expired).unwrap();
    assert_eq!(codec.pop_inbound().unwrap(), b"hello");

    // LinkArbiter enforces exclusive ownership and generation invalidation.
    let mut arbiter = LinkArbiter::<u8>::new(1);
    assert!(arbiter.acquire(1, 0).is_err());
    let tok1 = arbiter.acquire(1, 10).unwrap();
    assert!(arbiter.acquire(2, 11).is_err());
    assert!(arbiter.validate(tok1).is_ok());
    arbiter.on_generation_reset(2);
    assert!(arbiter.validate(tok1).is_err());
    let tok2 = arbiter.acquire(2, 11).unwrap();
    assert_eq!(tok2.generation, 2);
    arbiter.release(tok2);
    assert!(arbiter.active().is_none());

    // Unused CODE constant assertion keeps framing contract pinned.
    assert_eq!(code.len(), CODE);
}

#[cfg(feature = "psk-rpc")]
#[test]
fn psk_rpc_adversarial_fuzz_capacity_and_replay_invariants() {
    use leynet_core::psk_rpc::{
        ExpectedReply, Key, MAX_PAYLOAD, Received, Responder, exchange, parse,
    };

    let mut rng = Rng::new(0x5eed_cafe_0002);
    let secret = [0x77u8; 16];
    let client_key = Key::derive(&secret, b"leynet/adversarial/v1").unwrap();
    let server_key = Key::derive(&secret, b"leynet/adversarial/v1").unwrap();
    let peer: SocketAddr = ([192, 0, 2, 10], 40000).into();
    let now = Instant::now();

    let mut responder = Responder::new(server_key, MAX_PAYLOAD).unwrap();

    // 1,000 arbitrary byte inputs must never panic or yield an authenticated operation.
    for _ in 0..1000 {
        let len = rng.usize(1400);
        let raw = rng.bytes(len);
        let _ = parse(&raw);
        let _ = ExpectedReply::for_request(&raw);
        assert!(responder.receive(peer, &raw, now).is_err());
    }

    // Flood 4 unfinished handshakes (fills CAPACITY = 4); 5th must fail with Capacity.
    let mut hellos = Vec::new();
    for i in 0..5u8 {
        let attacker: SocketAddr = ([192, 0, 2, 20 + i], 50000).into();
        let mut captured_hello = Vec::new();
        let _ = exchange(&client_key, b"never-sent", 64, |pkt| {
            captured_hello = pkt.to_vec();
            Err(leynet_core::Error::Unavailable)
        });
        let res = responder.receive(attacker, &captured_hello, now);
        if i < 4 {
            assert!(matches!(res, Ok(Received::Handshake(_))));
            hellos.push((attacker, captured_hello));
        } else {
            assert!(matches!(res, Err(leynet_core::Error::Capacity)));
        }
    }

    // After 13s expiry, pending slots clear and legitimate exchange succeeds; replay fails.
    let later = now + Duration::from_secs(13);
    let mut op_pkt = Vec::new();
    let reply = exchange(&client_key, b"verified-body", 256, |pkt| {
        if pkt[12] == 2 {
            op_pkt = pkt.to_vec();
        }
        match responder.receive(peer, pkt, later)? {
            Received::Handshake(h) => Ok(h),
            Received::Operation(op) => {
                assert_eq!(op.body(), b"verified-body");
                op.respond(b"ok-reply")
            }
        }
    })
    .unwrap();
    assert_eq!(reply, b"ok-reply");
    assert!(responder.receive(peer, &op_pkt, later).is_err());
}

#[cfg(feature = "channel")]
#[test]
fn channel_session_randomized_state_machine_invariants() {
    use leynet_core::channel::{
        AppScope, ChannelEvent, ChannelFrame, ChannelProfile, ChannelSession,
    };

    let scope = AppScope::try_new(11).unwrap();

    // 1) Decoder fuzz sweep (2,000 inputs): zero panics, bounded decode.
    let mut fuzz_rng = Rng::new(0x5eed_cafe_0003);
    for _ in 0..2000 {
        let len = fuzz_rng.usize(1600);
        let raw = fuzz_rng.bytes(len);
        let _ = ChannelFrame::decode(&raw);
    }

    // 2) 32 deterministic seeds x 220 randomized steps testing BOTH raw and CUBIC
    //    congestion-controlled sessions under loss, reordering, duplication,
    //    path movement, stream cancellation, and hostile frame injection.
    for seed in 0..32u64 {
        let mut rng = Rng::new(0x1000_0000 + seed);
        let hostile_mode = seed % 4 == 3;
        let use_cc = seed % 2 == 0;
        let max_msg = 24 * 1024;
        let init_credit = rng.range(2, 24) as u16;
        let max_outbound = 128;

        let profile = ChannelProfile {
            max_message_bytes: max_msg,
            initial_credit: init_credit,
            max_outbound_queue: max_outbound,
            retransmit_interval: Duration::from_millis(120),
            max_retransmits: 60,
        };

        let mut now = Instant::now();
        let make_end = |byte: u8| {
            let s = ChannelSession::new(Id::from_bytes([byte; 8]), scope, 7, 42, profile).unwrap();
            if use_cc {
                s.with_congestion_control()
            } else {
                s
            }
        };

        let mut sessions = [make_end(1), make_end(2)];
        let mut wires: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
        let mut sent: [Vec<(u32, bool, Vec<u8>)>; 2] = [Vec::new(), Vec::new()];
        let mut recvd: [Vec<(u32, bool, Vec<u8>)>; 2] = [Vec::new(), Vec::new()];
        let mut alive = true;

        let deliver_one = |sessions: &mut [ChannelSession; 2],
                           wires: &mut [Vec<Vec<u8>>; 2],
                           recvd: &mut [Vec<(u32, bool, Vec<u8>)>; 2],
                           side: usize,
                           frame: &[u8],
                           now: Instant|
         -> bool {
            match sessions[side].receive_frame(frame, 7, now) {
                Ok(ChannelEvent::Opened { ack_frame } | ChannelEvent::AckOnly { ack_frame }) => {
                    wires[1 - side].push(ack_frame);
                    true
                }
                Ok(ChannelEvent::Messages {
                    messages,
                    ack_frame,
                }) => {
                    for msg in messages {
                        assert!(
                            msg.payload.len() <= max_msg,
                            "seed={seed}: message exceeded cap"
                        );
                        recvd[side].push((msg.stream_id, msg.is_mutation, msg.payload));
                    }
                    wires[1 - side].push(ack_frame);
                    true
                }
                Ok(ChannelEvent::OutboundReady { frames }) => {
                    wires[1 - side].extend(frames);
                    true
                }
                Ok(ChannelEvent::StreamCancelled { .. }) => true,
                Ok(
                    ChannelEvent::Closed
                    | ChannelEvent::RemoteError { .. }
                    | ChannelEvent::ChannelReset(_),
                ) => false,
                Err(_) => true,
            }
        };

        // Open handshake.
        let open_a = sessions[0].open_frame().unwrap();
        wires[1].push(open_a);
        for _ in 0..8 {
            for side in 0..2 {
                for f in std::mem::take(&mut wires[side]) {
                    alive &= deliver_one(&mut sessions, &mut wires, &mut recvd, side, &f, now);
                }
            }
        }
        assert!(alive, "seed={seed}: open handshake failed");

        for step in 0..220usize {
            let op = rng.usize(100);
            let side = rng.usize(2);

            if op < 30 && alive {
                // Send random message (including 0-byte and multi-fragment payloads).
                let size = match rng.usize(5) {
                    0 => 0,
                    1 => rng.usize(64),
                    2 => rng.usize(1500),
                    3 => rng.usize(8192),
                    _ => rng.usize(max_msg + 1),
                };
                let stream_id = (rng.usize(4) as u32) + 1;
                let is_mutation = rng.chance(1, 3);
                let payload = rng.bytes(size);
                if let Ok(frames) =
                    sessions[side].send_message(stream_id, &payload, is_mutation, now)
                {
                    sent[side].push((stream_id, is_mutation, payload));
                    wires[1 - side].extend(frames);
                }
            } else if op < 65 {
                // Deliver random frame (reordering + optional duplication).
                if !wires[side].is_empty() {
                    let idx = rng.usize(wires[side].len());
                    let duplicate = rng.chance(1, 5);
                    let frame = if duplicate {
                        wires[side][idx].clone()
                    } else {
                        wires[side].remove(idx)
                    };
                    alive &= deliver_one(&mut sessions, &mut wires, &mut recvd, side, &frame, now);
                }
            } else if op < 78 {
                // Drop a frame in flight.
                if !wires[side].is_empty() {
                    let idx = rng.usize(wires[side].len());
                    wires[side].swap_remove(idx);
                }
            } else if op < 90 {
                // Advance virtual clock and poll retransmits.
                now += Duration::from_millis(rng.range(15, 220));
                for s in 0..2 {
                    match sessions[s].poll_retransmits(now) {
                        Ok(frames) => wires[1 - s].extend(frames),
                        Err(_) => alive = false,
                    }
                }
            } else if op < 95 && alive {
                // Simulate route change (path_moved) without breaking session.
                sessions[side].path_moved(now);
            } else if hostile_mode {
                // Inject forged or bit-flipped frames.
                let bad = if rng.chance(1, 2) && !wires[side].is_empty() {
                    let idx = rng.usize(wires[side].len());
                    let mut f = wires[side][idx].clone();
                    if !f.is_empty() {
                        let b = rng.usize(f.len());
                        f[b] ^= rng.range(1, 255) as u8;
                    }
                    f
                } else {
                    let len = rng.usize(1500);
                    rng.bytes(len)
                };
                alive &= deliver_one(&mut sessions, &mut wires, &mut recvd, side, &bad, now);
            }

            // Memory/queue invariants MUST hold at every single step, hostile or honest!
            for s in 0..2 {
                assert!(
                    sessions[s].queued_count() <= max_outbound,
                    "seed={seed} step={step}: queued_count {} exceeded cap {max_outbound}",
                    sessions[s].queued_count()
                );
                assert!(
                    sessions[s].inflight_count() <= usize::from(init_credit),
                    "seed={seed} step={step}: inflight_count {} exceeded credit {init_credit}",
                    sessions[s].inflight_count()
                );
                wires[s].truncate(2048);
            }

            if !hostile_mode {
                // Prefix invariant: everything delivered so far must be an exact prefix of sent.
                for s in 0..2 {
                    assert!(
                        sent[1 - s].starts_with(&recvd[s]),
                        "seed={seed} step={step}: side {s} delivery diverged from sent order/bytes"
                    );
                }
            }
        }

        if !hostile_mode {
            // Once loss stops, every accepted message must deliver cleanly.
            for _ in 0..800 {
                if !alive || (0..2).all(|s| sent[1 - s].len() == recvd[s].len()) {
                    break;
                }
                now += Duration::from_millis(80);
                for s in 0..2 {
                    match sessions[s].poll_retransmits(now) {
                        Ok(frames) => wires[1 - s].extend(frames),
                        Err(_) => alive = false,
                    }
                    for f in std::mem::take(&mut wires[s]) {
                        alive &= deliver_one(&mut sessions, &mut wires, &mut recvd, s, &f, now);
                    }
                }
            }
            assert!(alive, "seed={seed}: honest session stalled unexpectedly");
            assert_eq!(sent[0], recvd[1], "seed={seed}: 0->1 messages mismatched");
            assert_eq!(sent[1], recvd[0], "seed={seed}: 1->0 messages mismatched");

            // Now queue an unacked mutation + non-mutation and assert path_revision fencing
            // accurately reports all in-flight streams and terminates the session.
            let _ = sessions[0].send_message(99, b"mut-in-flight", true, now);
            let _ = sessions[0].send_message(100, b"read-in-flight", false, now);
            let reset = sessions[0]
                .on_path_revision(8)
                .expect("advancing path_revision must return ChannelResetInfo");
            assert_eq!(reset.old_revision, 7);
            assert_eq!(reset.new_revision, 8);
            assert!(
                reset
                    .inflight_streams
                    .iter()
                    .any(|s| s.stream_id == 99 && s.is_mutation),
                "seed={seed}: missing in-flight mutation stream in reset info"
            );
            assert!(
                reset
                    .inflight_streams
                    .iter()
                    .any(|s| s.stream_id == 100 && !s.is_mutation),
                "seed={seed}: missing in-flight read stream in reset info"
            );
            assert!(!sessions[0].is_active());
            assert!(
                sessions[0]
                    .send_message(101, b"after-reset", false, now)
                    .is_err()
            );
        }
    }
}

#[cfg(feature = "channel")]
#[test]
fn unmanaged_roster_churn_preserves_unrelated_sessions_and_monotonic_revisions() {
    use leynet_core::channel::AppScope;

    let scope = AppScope::try_new(5).unwrap();
    let cfg = MeshConfig::default();
    let marker = cfg.port_plan.switch_marker();

    for seed in 0..12u64 {
        let mut rng = Rng::new(0x2000_0000 + seed);
        let secrets: [[u8; 32]; 5] = std::array::from_fn(|i| {
            [((seed as u8).wrapping_mul(7)).wrapping_add(10 + i as u8); 32]
        });
        let ids: Vec<Identity> = secrets
            .iter()
            .map(|s| Identity::from_secret(*s).unwrap())
            .collect();

        let mk_contact = |idx: usize, name: &str, access: Access| Contact {
            name: name.into(),
            card: ids[idx].contact(),
            access,
            automatic: false,
            endpoint: Some(marker),
            via: None,
            meet: None,
        };

        let mut alice = Mesh::new(
            Identity::from_secret(secrets[0]).unwrap(),
            vec![mk_contact(1, "Bob", Access::Full)],
            cfg.clone(),
        )
        .unwrap();
        let mut bob = Mesh::new(
            Identity::from_secret(secrets[1]).unwrap(),
            vec![mk_contact(0, "Alice", Access::Full)],
            cfg.clone(),
        )
        .unwrap();
        alice.grant_app_scope(ids[1].id, scope).unwrap();
        bob.grant_app_scope(ids[0].id, scope).unwrap();

        let mut now = Instant::now();
        let pump = |alice: &mut Mesh, bob: &mut Mesh, now: &mut Instant| {
            for _ in 0..10 {
                let mut moved = false;
                for Datagram(_, pkt) in alice.tick(*now) {
                    if leynet_core::mesh::packet_destination(&pkt).ok() == Some(bob.id()) {
                        moved = true;
                        if let Ok(Action::Send(Datagram(_, reply))) =
                            bob.receive(marker, &pkt, *now)
                        {
                            let _ = alice.receive(marker, &reply, *now);
                        }
                    }
                }
                for Datagram(_, pkt) in bob.tick(*now) {
                    if leynet_core::mesh::packet_destination(&pkt).ok() == Some(alice.id()) {
                        moved = true;
                        if let Ok(Action::Send(Datagram(_, reply))) =
                            alice.receive(marker, &pkt, *now)
                        {
                            let _ = bob.receive(marker, &reply, *now);
                        }
                    }
                }
                *now += Duration::from_millis(50);
                if !moved {
                    break;
                }
            }
        };

        pump(&mut alice, &mut bob, &mut now);
        assert!(
            alice.is_peer_live(bob.id(), now),
            "seed={seed}: bob not live"
        );
        let bob_rev_initial = alice.peer_path_revision(bob.id()).unwrap();

        // Track highest observed path_revision per dynamic peer (indices 2..5).
        let mut max_rev = [0u64; 5];
        max_rev[1] = bob_rev_initial;

        for step in 0..60usize {
            let target = 2 + rng.usize(3); // Only churn peers 2, 3, 4 (unrelated to Bob).
            match rng.usize(5) {
                0 => {
                    let access = match rng.usize(3) {
                        0 => Access::Full,
                        1 => Access::Services,
                        _ => Access::Packets,
                    };
                    let name = format!("Peer-{target}-{step}");
                    alice
                        .upsert_contact(mk_contact(target, &name, access))
                        .unwrap();
                    let rev = alice.peer_path_revision(ids[target].id).unwrap();
                    assert!(
                        rev >= max_rev[target],
                        "seed={seed} step={step}: peer {target} revision regressed {rev} < {}",
                        max_rev[target]
                    );
                    max_rev[target] = rev;
                }
                1 => {
                    let _ = alice.remove_contact(ids[target].id).unwrap();
                }
                2 => {
                    // Rename-only update on Bob must preserve Bob's live session & revision.
                    alice
                        .upsert_contact(mk_contact(1, &format!("Bob-{step}"), Access::Full))
                        .unwrap();
                }
                3 => {
                    let _ = alice.grant_app_scope(ids[target].id, scope);
                }
                _ => {
                    alice.revoke_app_scope(ids[target].id, scope);
                    assert!(!alice.has_app_scope(ids[target].id, scope));
                }
            }

            // Invariant: Bob remains live at unchanged revision and receives channel frames!
            assert!(
                alice.is_peer_live(bob.id(), now),
                "seed={seed} step={step}: unrelated churn dropped Bob's session"
            );
            assert_eq!(
                alice.peer_path_revision(bob.id()),
                Some(bob_rev_initial),
                "seed={seed} step={step}: unrelated churn altered Bob's revision"
            );

            let tag = format!("msg-{seed}-{step}");
            let (Datagram(_, pkt), rev) = alice
                .send_channel_frame(bob.id(), scope, tag.as_bytes(), now)
                .unwrap();
            assert_eq!(rev, bob_rev_initial);
            match bob.receive(marker, &pkt, now).unwrap() {
                Action::Channel {
                    from,
                    scope: rx_scope,
                    body,
                    ..
                } => {
                    assert_eq!(from, alice.id());
                    assert_eq!(rx_scope, scope);
                    assert_eq!(body, tag.as_bytes());
                }
                other => panic!("seed={seed} step={step}: expected Channel action, got {other:?}"),
            }
            now += Duration::from_millis(25);
        }

        // Revoking Bob's AppScope must immediately fail closed on send_channel_frame.
        alice.revoke_app_scope(bob.id(), scope);
        assert!(matches!(
            alice.send_channel_frame(bob.id(), scope, b"blocked", now),
            Err(leynet_core::Error::Denied)
        ));
    }
}

#[cfg(feature = "simulation")]
#[test]
fn impaired_fleet_convergence_revocation_and_partition_survival_across_seeds() {
    use leynet_core::mesh::packet_destination;
    use leynet_core::simulation::{Link, Network};

    for seed in 0..12u64 {
        let mut rng = Rng::new(0x3000_0000 + seed);
        let cfg = MeshConfig {
            relay: true,
            offline_window: Duration::from_secs(120),
            ..MeshConfig::default()
        };
        let marker = cfg.port_plan.switch_marker();

        let secrets: [[u8; 32]; 4] = std::array::from_fn(|i| {
            [((seed as u8).wrapping_mul(11)).wrapping_add(40 + i as u8); 32]
        });
        let keys: [Identity; 4] =
            std::array::from_fn(|i| Identity::from_secret(secrets[i]).unwrap());
        let ids: [Id; 4] = std::array::from_fn(|i| keys[i].id);
        let direct_addr = |idx: usize| SocketAddr::from(([93, 184, 216, 10 + idx as u8], 41000));
        let mk_contact = |idx: usize, name: &str| Contact {
            name: name.into(),
            card: keys[idx].contact(),
            access: Access::Full,
            automatic: false,
            endpoint: Some(marker),
            via: None,
            meet: None,
        };

        let mut owner = Mesh::new(
            Identity::from_secret(secrets[0]).unwrap(),
            vec![
                mk_contact(1, "Member1"),
                mk_contact(2, "Member2"),
                mk_contact(3, "RevokedMember"),
            ],
            cfg.clone(),
        )
        .unwrap();
        owner.set_managed_owner().unwrap();

        let make_member = |idx: usize| {
            let mut m = Mesh::new(
                Identity::from_secret(secrets[idx]).unwrap(),
                vec![mk_contact(0, "Owner")],
                cfg.clone(),
            )
            .unwrap();
            m.set_managed_member(ids[0]).unwrap();
            m
        };
        let mut nodes = [owner, make_member(1), make_member(2), make_member(3)];

        let mut net: Network<(SocketAddr, Vec<u8>)> = Network::new(4, 16_384, seed + 1).unwrap();
        // Configure impaired links including slow links (>1s direct RTT and >2s
        // 4-hop relayed RTT under jitter, loss, and duplication).
        let base_delay_ms = match seed % 4 {
            0 => 20,
            1 => 120,
            2 => 320,
            _ => 520,
        };
        let jitter_ms = rng.range(5, 180) as u32;
        let loss = rng.range(0, 120) as u16; // up to 12%
        let dup = rng.range(0, 80) as u16; // up to 8%
        for a in 0..4 {
            for b in 0..4 {
                if a != b {
                    net.link(
                        a,
                        b,
                        Link {
                            delay: Duration::from_millis(base_delay_ms),
                            jitter_ms,
                            loss_per_mille: loss,
                            duplicate_per_mille: dup,
                        },
                    )
                    .unwrap();
                }
            }
        }

        let start = Instant::now();
        let mut max_revs = [[0u64; 4]; 4];

        let run_for = |nodes: &mut [Mesh; 4],
                       net: &mut Network<(SocketAddr, Vec<u8>)>,
                       max_revs: &mut [[u64; 4]; 4],
                       duration: Duration,
                       allow_direct: bool| {
            let end = net.now() + duration;
            while net.now() < end {
                let now = start + net.now();
                for from in 0..4 {
                    if allow_direct {
                        let ip = match direct_addr(from) {
                            SocketAddr::V4(v4) => *v4.ip(),
                            SocketAddr::V6(_) => unreachable!(),
                        };
                        let mut hints = [0u8; 12];
                        hints[6..].copy_from_slice(&stun::encode_ipv4_hint(ip, 41000));
                        nodes[from].set_udp_hints(hints);
                    }
                    for Datagram(to_addr, bytes) in nodes[from].tick(now) {
                        if let Ok(dst_id) = packet_destination(&bytes)
                            && let Some(to) = ids.iter().position(|i| *i == dst_id)
                        {
                            let src = if to_addr == marker {
                                marker
                            } else {
                                direct_addr(from)
                            };
                            let _ = net.send(from, to, (src, bytes));
                        }
                    }
                    // Assert strictly monotonic path_revision for every observed peer.
                    for peer_idx in 0..4 {
                        if peer_idx != from
                            && let Some(rev) = nodes[from].peer_path_revision(ids[peer_idx])
                        {
                            assert!(
                                rev >= max_revs[from][peer_idx],
                                "seed={seed}: node {from} revision for {peer_idx} regressed {rev} < {}",
                                max_revs[from][peer_idx]
                            );
                            max_revs[from][peer_idx] = rev;
                        }
                    }
                }
                while let Some(delivery) = net.pop() {
                    let now = start + delivery.at;
                    let (src, bytes) = delivery.payload;
                    let to = delivery.to;
                    match nodes[to].receive(src, &bytes, now) {
                        Ok(Action::Send(Datagram(to_addr, reply))) => {
                            if let Ok(dst_id) = packet_destination(&reply)
                                && let Some(dst) = ids.iter().position(|i| *i == dst_id)
                            {
                                let rsrc = if to_addr == marker {
                                    marker
                                } else {
                                    direct_addr(to)
                                };
                                let _ = net.send(to, dst, (rsrc, reply));
                            }
                        }
                        Ok(Action::Introduce(a, b)) => {
                            for Datagram(to_addr, pkt) in [a, b] {
                                if let Ok(dst_id) = packet_destination(&pkt)
                                    && let Some(dst) = ids.iter().position(|i| *i == dst_id)
                                {
                                    let rsrc = if to_addr == marker {
                                        marker
                                    } else {
                                        direct_addr(to)
                                    };
                                    let _ = net.send(to, dst, (rsrc, pkt));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                net.advance(Duration::from_millis(200)).unwrap();
            }
        };

        let verify_service = |nodes: &mut [Mesh; 4],
                              a: usize,
                              b: usize,
                              msg: &[u8],
                              now: Instant| {
            let Datagram(mut to_addr, mut pkt) = nodes[a]
                .seal_service_request(ids[b], msg, now)
                .unwrap_or_else(|e| panic!("seed={seed}: {a}->{b} failed to seal: {e:?}"));
            let mut from = a;
            for _hop in 0..3 {
                let dst_id = packet_destination(&pkt).expect("valid destination");
                let dst = ids
                    .iter()
                    .position(|i| *i == dst_id)
                    .expect("known destination");
                let src = if to_addr == marker {
                    marker
                } else {
                    direct_addr(from)
                };
                match nodes[dst].receive(src, &pkt, now) {
                    Ok(Action::Service {
                        from: sender,
                        ref body,
                        ..
                    }) => {
                        assert_eq!(dst, b, "seed={seed}: delivered to wrong node");
                        assert_eq!(sender, ids[a], "seed={seed}: wrong sender");
                        assert_eq!(body.as_slice(), msg, "seed={seed}: body mismatch");
                        return;
                    }
                    Ok(Action::Send(Datagram(next_addr, next_pkt))) => {
                        from = dst;
                        to_addr = next_addr;
                        pkt = next_pkt;
                    }
                    other => panic!(
                        "seed={seed}: {a}->{b} service packet failed at hop dst={dst}: {other:?}"
                    ),
                }
            }
            panic!("seed={seed}: {a}->{b} service packet exceeded hop budget");
        };

        // Phase 1: Full fleet converges under impaired network conditions.
        run_for(
            &mut nodes,
            &mut net,
            &mut max_revs,
            Duration::from_secs(35),
            true,
        );
        let now = start + net.now();
        for (a, b) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
            assert!(
                nodes[a].is_peer_live(ids[b], now),
                "seed={seed}: {a}->{b} failed to converge (base_delay={base_delay_ms}ms loss={loss}); a.status={:?} b.status={:?}",
                nodes[a].status(now),
                nodes[b].status(now),
            );
            verify_service(&mut nodes, a, b, b"phase1-ok", now);
        }

        // Phase 2: Revoke member 3; honest nodes evict it and reject its traffic.
        let mut next_owner = Mesh::new(
            Identity::from_secret(secrets[0]).unwrap(),
            vec![mk_contact(1, "Member1"), mk_contact(2, "Member2")],
            cfg.clone(),
        )
        .unwrap();
        next_owner.set_managed_owner().unwrap();
        nodes[0].replace_members(next_owner).unwrap();
        run_for(
            &mut nodes,
            &mut net,
            &mut max_revs,
            Duration::from_secs(25),
            true,
        );
        let now = start + net.now();
        for honest in [0, 1, 2] {
            assert!(
                !nodes[honest]
                    .status(now)
                    .iter()
                    .any(|p| p.id == ids[3].text()),
                "seed={seed}: honest node {honest} failed to evict revoked member 3"
            );
            if let Ok(Datagram(_, forged)) =
                nodes[3].seal_service_request(ids[honest], b"post-revoke", now)
            {
                assert!(
                    !matches!(
                        nodes[honest].receive(marker, &forged, now),
                        Ok(Action::Service { .. })
                    ),
                    "seed={seed}: honest node {honest} accepted revoked member traffic"
                );
            }
        }

        // Phase 3: Partition owner from members 1 & 2; members must stay alive through outage.
        net.partition(&[0], &[1, 2]).unwrap();
        run_for(
            &mut nodes,
            &mut net,
            &mut max_revs,
            Duration::from_secs(12),
            true,
        );
        let now = start + net.now();
        assert!(
            nodes[1].is_peer_live(ids[2], now) && nodes[2].is_peer_live(ids[1], now),
            "seed={seed}: members lost connectivity during owner outage"
        );

        // Phase 4: Heal partition -> full fleet reconverges cleanly.
        net.reset_links();
        for a in 0..3 {
            for b in 0..3 {
                if a != b {
                    net.link(
                        a,
                        b,
                        Link {
                            delay: Duration::from_millis(base_delay_ms),
                            jitter_ms,
                            loss_per_mille: loss / 2,
                            duplicate_per_mille: dup / 2,
                        },
                    )
                    .unwrap();
                }
            }
        }
        run_for(
            &mut nodes,
            &mut net,
            &mut max_revs,
            Duration::from_secs(30),
            true,
        );
        let now = start + net.now();
        for (a, b) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
            assert!(
                nodes[a].is_peer_live(ids[b], now),
                "seed={seed}: {a}->{b} failed to recover after partition heal"
            );
        }
    }
}

#[cfg(feature = "channel")]
#[test]
fn add_channel_peer_monotonic_path_revision_after_remove_and_readd() {
    use leynet_core::channel::AppScope;

    let cfg = MeshConfig::default();
    let scope = AppScope::try_new(3).unwrap();
    let alice_id = Identity::from_secret([41u8; 32]).unwrap();
    let bob_id = Identity::from_secret([42u8; 32]).unwrap();
    let bob_card = bob_id.contact();

    let mut mesh = Mesh::new(alice_id, vec![], cfg).unwrap();
    let id1 = mesh
        .add_channel_peer("Bob".into(), &bob_card, scope)
        .unwrap();
    let rev1 = mesh.peer_path_revision(id1).unwrap();
    assert!(mesh.remove_contact(bob_id.id).unwrap());
    let id2 = mesh
        .add_channel_peer("Bob".into(), &bob_card, scope)
        .unwrap();
    let rev2 = mesh.peer_path_revision(id2).unwrap();
    assert!(
        rev2 > rev1,
        "add_channel_peer must never rewind path_revision across remove/readd: {rev2} <= {rev1}"
    );
}
